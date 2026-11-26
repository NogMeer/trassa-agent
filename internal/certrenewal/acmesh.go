// SPDX-License-Identifier: AGPL-3.0-only

package certrenewal

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
)

// acmeRootHome — acme.sh, которым помощник управляет кнопкой: только у root (запуск чужого скрипта от root был бы
// повышением прав его владельца).
const acmeRootHome = "/root/.acme.sh"

// AcmeLineage — сертификат acme.sh: каталог <домен> или <домен>_ecc в ~/.acme.sh.
type AcmeLineage struct {
	Home string // ~/.acme.sh
	User string
	Dir  string // каталог сертификата
	Name string
	ECC  bool
	Conf map[string]string
}

// ParseAcmeConf — строки Le_*='значение' файла <домен>.conf.
func ParseAcmeConf(b []byte) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		kv[k] = strings.Trim(strings.TrimSpace(v), `'"`)
	}
	return kv
}

// acmeHomes — ~/.acme.sh у root и пользователей /home (не больше 50).
func (e *Env) acmeHomes() []struct{ home, user string } {
	out := []struct{ home, user string }{{acmeRootHome, "root"}}
	ents, err := os.ReadDir(e.path("/home"))
	if err != nil {
		return out
	}
	for i, d := range ents {
		if i >= maxHomes || !d.IsDir() {
			continue
		}
		out = append(out, struct{ home, user string }{filepath.Join("/home", d.Name(), ".acme.sh"), d.Name()})
	}
	return out
}

// findAcme — линия acme.sh по имени (каталог <имя>_ecc раньше <имя>: acme.sh 3 выпускает ECC по умолчанию).
func (e *Env) findAcme(names []string, onlyRoot bool) (AcmeLineage, bool) {
	for _, h := range e.acmeHomes() {
		if onlyRoot && h.home != acmeRootHome {
			continue
		}
		for _, n := range names {
			if !AcmeNameRe.MatchString(n) {
				continue
			}
			for _, ecc := range []bool{true, false} {
				dir := filepath.Join(h.home, n)
				if ecc {
					dir += "_ecc"
				}
				b, err := e.readSmall(filepath.Join(dir, n+".conf"), maxConf)
				if err != nil {
					continue
				}
				return AcmeLineage{Home: h.home, User: h.user, Dir: dir, Name: n, ECC: ecc, Conf: ParseAcmeConf(b)}, true
			}
		}
	}
	return AcmeLineage{}, false
}

// acmeCron — crontab пользователя со строкой `acme.sh --cron` (Debian — crontabs/<имя>, RHEL — cron/<имя>).
func (e *Env) acmeCron(user string) string {
	for _, f := range []string{"/var/spool/cron/crontabs/" + user, "/var/spool/cron/" + user} {
		b, err := e.readSmall(f, maxConf)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "#") && strings.Contains(line, "acme.sh") && strings.Contains(line, "--cron") {
				return "crontab " + user
			}
		}
	}
	return ""
}

// trusted — файл или каталог принадлежит root и не доступен на запись группе и остальным, без ссылки.
func (e *Env) trusted(p string) bool {
	st, err := os.Lstat(e.path(p))
	if err != nil || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0o022 != 0 {
		return false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == e.RootUID
}

// acmeManaged — acme.sh в /root, каталог, скрипт и каталог сертификата — root, без записи чужим.
func (e *Env) acmeManaged(l AcmeLineage) bool {
	return l.Home == acmeRootHome && e.trusted("/root") && e.trusted(l.Home) && e.trusted(filepath.Join(l.Home, "acme.sh")) && e.trusted(l.Dir)
}

func unixMs(v string) int64 {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n * 1000
}

// detectAcme — сертификат acme.sh: cron, срок следующего продления, журнал acme.sh.log (если включён).
func (e *Env) detectAcme(ctx context.Context, t Target, info *agentv1.CertRenewalInfo) bool {
	l, ok := e.findAcme(t.Names, false)
	if !ok {
		return false
	}
	info.Manager, info.Name = agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_ACME_SH, l.Name
	info.Scheduler = e.acmeCron(l.User)
	if ms := unixMs(l.Conf["Le_CertCreateTime"]); ms > 0 {
		info.LastRenewalMs = ms
	}
	if c, err := e.readCert(filepath.Join(l.Dir, l.Name+".cer")); err == nil && t.Cert != nil && c.NotAfter.After(t.Cert.NotAfter.Add(time.Hour)) {
		info.ServedStale = true
	}
	next := unixMs(l.Conf["Le_NextRenewTime"])
	overdue := next > 0 && e.now().UnixMilli() > next+24*3600_000 && !info.ServedStale
	info.Actionable = e.acmeManaged(l)
	switch {
	case info.Scheduler == "":
		info.Status = agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_NOT_CONFIGURED
	case overdue:
		info.Status = agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_FAILING
		info.LastAttemptMs = next
		if info.LastError = e.acmeLogError(l.Home); info.LastError == "" {
			info.LastError = clip("продление должно было пройти " + time.UnixMilli(next).UTC().Format(time.DateOnly) + ", но сертификат прежний")
		}
	default:
		info.Status = agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_ACTIVE
	}
	if !info.Actionable && l.Home != acmeRootHome {
		info.Note = clip("acme.sh пользователя " + l.User + ": Trassa управляет только acme.sh в /root, продлите от его имени")
	}
	if strings.Contains(strings.ToLower(t.Process), "nginx") {
		var files []string
		for _, k := range []string{"Le_RealFullChainPath", "Le_RealCertPath"} {
			if v := l.Conf[k]; strings.HasPrefix(v, "/") {
				files = append(files, filepath.Clean(v))
			}
		}
		files = append(files, filepath.Join(l.Dir, "fullchain.cer"), filepath.Join(l.Dir, l.Name+".cer"))
		info.Reload = e.nginxUses(ctx, files)
	}
	return true
}

// acmeLogError — последняя строка с ошибкой из acme.sh.log (журнал пишется, только если его включили).
func (e *Env) acmeLogError(home string) string {
	b, err := e.readSmall(filepath.Join(home, "acme.sh.log"), maxLog)
	if err != nil {
		return ""
	}
	lines := strings.Split(string(b), "\n")
	for i := len(lines) - 1; i >= 0 && i >= len(lines)-500; i-- {
		if strings.Contains(strings.ToLower(lines[i]), "error") {
			return clip(lines[i])
		}
	}
	return ""
}
