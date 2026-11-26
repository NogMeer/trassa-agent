// SPDX-License-Identifier: AGPL-3.0-only

package certrenewal

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
	"github.com/NogMeer/trassa-agent/internal/fsutil"
)

// ValidateAutorenew — cert.autorenew: certbot по имени линии или acme.sh по домену.
func ValidateAutorenew(p *agentv1.CertAutorenewParams) error {
	switch p.GetManager() {
	case agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CERTBOT:
		if len(p.GetName()) > 253 || !CertNameRe.MatchString(p.GetName()) {
			return fmt.Errorf("name %q: имя сертификата certbot", p.GetName())
		}
	case agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_ACME_SH:
		if len(p.GetName()) > 253 || !AcmeNameRe.MatchString(p.GetName()) {
			return fmt.Errorf("name %q: домен acme.sh", p.GetName())
		}
	default:
		return errors.New("manager: CERTBOT или ACME_SH")
	}
	return nil
}

// Log — строка в журнал шагов операции.
type Log func(format string, args ...any)

// certbotBins — где искать certbot для файла cron (полный путь: в cron свой PATH).
var certbotBins = []string{"/usr/bin/certbot", "/usr/local/bin/certbot", "/snap/bin/certbot"}

// AutorenewPlan — что сделает cert.autorenew (предпросмотр); ошибка — цели нет или ей нельзя управлять.
func (e *Env) AutorenewPlan(ctx context.Context, p *agentv1.CertAutorenewParams) (scheduler string, already bool, err error) {
	switch p.GetManager() {
	case agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CERTBOT:
		if _, err := e.renewalConf(p.GetName()); err != nil {
			return "", false, fmt.Errorf("%w: нет настроек продления certbot %s", ErrNotFound, p.GetName())
		}
		if s := e.certbotScheduler(ctx); s != "" {
			return s, true, nil
		}
		for _, u := range e.timers(ctx) {
			if u.LoadState == "loaded" {
				return u.ID, false, nil
			}
		}
		if _, err := e.certbotBin(); err != nil {
			return "", false, err
		}
		return cronTrassa, false, nil
	case agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_ACME_SH:
		l, err := e.acmeRoot(p.GetName())
		if err != nil {
			return "", false, err
		}
		if s := e.acmeCron(l.User); s != "" {
			return s, true, nil
		}
		return "crontab root", false, nil
	}
	return "", false, ErrUnsupported
}

func (e *Env) certbotBin() (string, error) {
	for _, b := range certbotBins {
		if st, err := os.Stat(e.path(b)); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return b, nil
		}
	}
	return "", fmt.Errorf("%w: программа certbot не найдена", ErrUnsupported)
}

// acmeRoot — линия acme.sh в /root, которой можно управлять (root, без записи чужим).
func (e *Env) acmeRoot(name string) (AcmeLineage, error) {
	l, ok := e.findAcme([]string{name}, true)
	if !ok {
		if _, other := e.findAcme([]string{name}, false); other {
			return l, fmt.Errorf("%w: acme.sh не в /root — продлите от имени владельца", ErrUnsupported)
		}
		return l, fmt.Errorf("%w: acme.sh %s", ErrNotFound, name)
	}
	if !e.acmeManaged(l) {
		return l, fmt.Errorf("%w: файлы /root/.acme.sh не принадлежат root или доступны на запись другим", ErrUnsupported)
	}
	return l, nil
}

// EnableAutorenew — cert.autorenew. certbot: сначала `certbot renew --dry-run --cert-name <имя>` (не прошла —
// ничего не меняется, ошибка в итоге), затем таймер `enable --now` или файл cron Trassa; acme.sh в /root —
// `acme.sh --install-cronjob`. Уже включённое не трогается. Итог проверяется повторным чтением.
func (e *Env) EnableAutorenew(ctx context.Context, p *agentv1.CertAutorenewParams, log Log) (*agentv1.CertAutorenewResult, error) {
	res := &agentv1.CertAutorenewResult{Manager: p.GetManager()}
	scheduler, already, err := e.AutorenewPlan(ctx, p)
	if err != nil {
		return res, err
	}
	switch p.GetManager() {
	case agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CERTBOT:
		log("certbot renew --dry-run --cert-name %s", p.GetName())
		out, err := e.run(ctx, "certbot", "renew", "--dry-run", "--cert-name", p.GetName(), "--non-interactive")
		if err != nil {
			return res, fmt.Errorf("%w: %v\n%s", ErrDryRun, err, tailText(out))
		}
		res.DryRunOk = true
		log("Пробное продление прошло")
		if already {
			res.Scheduler, res.AlreadyEnabled = scheduler, true
			log("Продление уже запускает %s", scheduler)
			return res, nil
		}
		if scheduler == cronTrassa {
			bin, err := e.certbotBin()
			if err != nil {
				return res, err
			}
			if st, err := os.Lstat(e.path(cronTrassa)); err == nil && !st.Mode().IsRegular() {
				return res, fmt.Errorf("%w: %s не обычный файл", ErrAutorenew, cronTrassa)
			}
			body := "# Trassa: автопродление certbot (cert.autorenew). Дважды в сутки, certbot продлевает за 30 дней до конца.\n" +
				"SHELL=/bin/sh\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\n17 3,15 * * * root " + bin + " -q renew\n"
			log("Запись %s", cronTrassa)
			if err := fsutil.WriteFileAtomic(e.path(cronTrassa), []byte(body), 0o644, fsutil.Keep); err != nil {
				return res, fmt.Errorf("%w: %v", ErrAutorenew, err)
			}
		} else {
			log("systemctl enable --now %s", scheduler)
			if out, err := e.run(ctx, "systemctl", "enable", "--now", scheduler); err != nil {
				return res, fmt.Errorf("%w: %v %s", ErrAutorenew, err, tailText(out))
			}
		}
		if got := e.certbotScheduler(ctx); got == "" {
			return res, fmt.Errorf("%w: после включения продление ничто не запускает", ErrAutorenew)
		} else {
			res.Scheduler = got
		}
	case agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_ACME_SH:
		if already {
			res.Scheduler, res.AlreadyEnabled = scheduler, true
			log("Продление уже запускает %s", scheduler)
			return res, nil
		}
		script := filepath.Join(acmeRootHome, "acme.sh")
		log("%s --install-cronjob --home %s", script, acmeRootHome)
		if out, err := e.run(ctx, script, "--install-cronjob", "--home", acmeRootHome); err != nil {
			return res, fmt.Errorf("%w: %v %s", ErrAutorenew, err, tailText(out))
		}
		if res.Scheduler = e.acmeCron("root"); res.Scheduler == "" {
			return res, fmt.Errorf("%w: строки acme.sh --cron в crontab root нет", ErrAutorenew)
		}
	}
	log("Продление запускает %s", res.Scheduler)
	return res, nil
}

// AcmeFiles — файлы сертификата acme.sh в /root для точки отката (те, что есть).
func (e *Env) AcmeFiles(name string) ([]string, error) {
	l, err := e.acmeRoot(name)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range []string{l.Name + ".conf", l.Name + ".cer", l.Name + ".key", "fullchain.cer", "ca.cer"} {
		p := filepath.Join(l.Dir, f)
		if st, err := os.Lstat(e.path(p)); err == nil && st.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	return out, nil
}

// AcmeNotAfter — срок текущего сертификата acme.sh.
func (e *Env) AcmeNotAfter(name string) (time.Time, string, error) {
	l, err := e.acmeRoot(name)
	if err != nil {
		return time.Time{}, "", err
	}
	c, err := e.readCert(filepath.Join(l.Dir, l.Name+".cer"))
	if err != nil {
		return time.Time{}, "", fmt.Errorf("%w: %v", ErrNotFound, err)
	}
	return c.NotAfter, issuerOrg(c), nil
}

// RenewAcme — `acme.sh --renew -d <домен>` (с --ecc для каталога _ecc) без --force; успех — срок стал позже.
// acme.sh возвращает ненулевой код и когда продлевать рано, поэтому итог — по сроку файла.
func (e *Env) RenewAcme(ctx context.Context, name string, log Log) (*agentv1.CertRenewResult, error) {
	l, err := e.acmeRoot(name)
	if err != nil {
		return nil, err
	}
	before, _, err := e.AcmeNotAfter(name)
	if err != nil {
		return nil, err
	}
	res := &agentv1.CertRenewResult{NotAfterBeforeMs: before.UnixMilli(), Manager: "acme.sh"}
	args := []string{"--renew", "-d", l.Name, "--home", acmeRootHome}
	if l.ECC {
		args = append(args, "--ecc")
	}
	script := filepath.Join(acmeRootHome, "acme.sh")
	log("%s %s", script, strings.Join(args, " "))
	out, runErr := e.run(ctx, script, args...)
	after, issuer, err := e.AcmeNotAfter(name)
	if err != nil {
		return res, err
	}
	res.NotAfterMs, res.Issuer = after.UnixMilli(), issuer
	if after.After(before) {
		return res, nil
	}
	if runErr != nil && !strings.Contains(string(out), "Skip") {
		return res, fmt.Errorf("%w: %v\n%s", ErrRenewFailed, runErr, tailText(out))
	}
	return res, fmt.Errorf("%w: acme.sh не продлил %s (срок до %s)", ErrNotDue, name, before.UTC().Format(time.DateOnly))
}

// ReloadNginx — после продления: nginx уверенно использует один из файлов (`nginx -T`), служба работает, `nginx -t`
// проходит — `systemctl reload nginx`. Возвращает "nginx" или пусто и пояснение.
func (e *Env) ReloadNginx(ctx context.Context, files []string, log Log) (string, string) {
	if e.nginxUses(ctx, files) == "" {
		return "", "веб-сервер, использующий этот файл, не определён — перезагрузка не делалась"
	}
	if out, err := e.run(ctx, "systemctl", "is-active", "nginx"); err != nil || strings.TrimSpace(string(out)) != "active" {
		return "", "служба nginx не запущена — перезагрузка не делалась"
	}
	log("nginx -t")
	if out, err := e.run(ctx, "nginx", "-t"); err != nil {
		return "", clip("nginx -t не прошёл, перезагрузка не делалась: " + lastLine(out, err))
	}
	log("systemctl reload nginx")
	if out, err := e.run(ctx, "systemctl", "reload", "nginx"); err != nil {
		return "", clip("systemctl reload nginx: " + lastLine(out, err))
	}
	return "nginx", ""
}

// CertbotFiles — пути линии certbot для ReloadNginx.
func CertbotFiles(name string) []string {
	return certbotFiles(CertbotCert{Name: name})
}

// AcmeReloadFiles — пути сертификата acme.sh (установленные --install-cert и в каталоге) для ReloadNginx.
func (e *Env) AcmeReloadFiles(name string) []string {
	l, err := e.acmeRoot(name)
	if err != nil {
		return nil
	}
	var files []string
	for _, k := range []string{"Le_RealFullChainPath", "Le_RealCertPath"} {
		if v := l.Conf[k]; strings.HasPrefix(v, "/") {
			files = append(files, filepath.Clean(v))
		}
	}
	return append(files, filepath.Join(l.Dir, "fullchain.cer"), filepath.Join(l.Dir, l.Name+".cer"))
}

func lastLine(out []byte, err error) string {
	s := strings.TrimSpace(string(out))
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if s == "" && err != nil {
		s = err.Error()
	}
	return s
}
