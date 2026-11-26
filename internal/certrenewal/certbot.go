// SPDX-License-Identifier: AGPL-3.0-only

package certrenewal

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
)

const (
	leDir     = "/etc/letsencrypt"
	leRenewal = leDir + "/renewal"
	leLogDir  = "/var/log/letsencrypt"
	// cronTrassa — файл cron, который ставит cert.autorenew, когда таймера certbot нет.
	cronTrassa = "/etc/cron.d/trassa-certbot"
)

// CertbotTimers — таймеры certbot: пакет Debian/Ubuntu и snap.
var CertbotTimers = []string{"certbot.timer", "snap.certbot.renew.timer"}

// certbotCron — файлы cron, где может стоять `certbot renew`.
var certbotCron = []string{"/etc/cron.d/certbot", cronTrassa, "/etc/crontab", "/var/spool/cron/crontabs/root", "/var/spool/cron/root"}

// CertbotCert — блок вывода `certbot certificates`.
type CertbotCert struct {
	Name    string
	Serial  string
	Domains []string
	Expiry  time.Time
	Path    string
}

var expiryRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})([+-]\d{2}:\d{2})`)

// ParseCertbotCertificates — разбор `certbot certificates`: «Certificate Name:» открывает блок; имена — строка
// «Identifiers:» (certbot 4+) или «Domains:» (раньше); серийный номер — шестнадцатеричный без нулей впереди.
func ParseCertbotCertificates(out []byte) []CertbotCert {
	var certs []CertbotCert
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if k == "Certificate Name" {
			if CertNameRe.MatchString(v) {
				certs = append(certs, CertbotCert{Name: v})
			} else {
				certs = append(certs, CertbotCert{}) // чужое имя: блок пропускается целиком
			}
			continue
		}
		if len(certs) == 0 || certs[len(certs)-1].Name == "" {
			continue
		}
		c := &certs[len(certs)-1]
		switch k {
		case "Serial Number":
			c.Serial = strings.ToLower(v)
		case "Domains", "Identifiers":
			c.Domains = strings.Fields(strings.ToLower(v))
		case "Expiry Date":
			if m := expiryRe.FindStringSubmatch(v); m != nil {
				if t, err := time.Parse("2006-01-02 15:04:05-07:00", m[1]+m[2]); err == nil {
					c.Expiry = t
				}
			}
		case "Certificate Path":
			c.Path = v
		}
	}
	out2 := certs[:0]
	for _, c := range certs {
		if c.Name != "" {
			out2 = append(out2, c)
		}
	}
	return out2
}

// matchCertbot — линия certbot для цели: по серийному номеру отдаваемого сертификата (точно тот же файл), затем по
// известному имени, затем по первому имени сертификата среди доменов линии.
func matchCertbot(certs []CertbotCert, t Target) (CertbotCert, bool) {
	if t.Cert != nil {
		serial := strings.ToLower(t.Cert.SerialNumber.Text(16))
		for _, c := range certs {
			if c.Serial == serial {
				return c, true
			}
		}
	}
	if t.CertbotName != "" {
		for _, c := range certs {
			if c.Name == t.CertbotName {
				return c, true
			}
		}
	}
	if len(t.Names) > 0 {
		for _, c := range certs {
			for _, d := range c.Domains {
				if d == t.Names[0] {
					return c, true
				}
			}
		}
	}
	return CertbotCert{}, false
}

// UnitState — строка `systemctl show` таймера.
type UnitState struct {
	ID, LoadState, ActiveState, UnitFileState string
}

// ParseSystemctlShow — блоки «ключ=значение», разделённые пустой строкой.
func ParseSystemctlShow(out []byte) []UnitState {
	var res []UnitState
	cur := UnitState{}
	flush := func() {
		if cur.ID != "" {
			res = append(res, cur)
		}
		cur = UnitState{}
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			flush()
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "Id":
			cur.ID = v
		case "LoadState":
			cur.LoadState = v
		case "ActiveState":
			cur.ActiveState = v
		case "UnitFileState":
			cur.UnitFileState = v
		}
	}
	flush()
	return res
}

func (e *Env) timers(ctx context.Context) []UnitState {
	args := append([]string{"show", "-p", "Id", "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState"}, CertbotTimers...)
	out, err := e.run(ctx, "systemctl", args...)
	if err != nil && len(out) == 0 {
		return nil
	}
	return ParseSystemctlShow(out)
}

// cronRenews — строка файла cron запускает `certbot renew` (не комментарий). Строка пакета Debian
// «test … -a \! -d /run/systemd/system && … certbot -q renew» при работающем systemd ничего не делает: продление там
// за таймером.
func cronRenews(data []byte, systemd bool) bool {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !(strings.Contains(line, "certbot") || strings.Contains(line, "letsencrypt")) || !strings.Contains(line, "renew") {
			continue
		}
		if systemd && strings.Contains(line, "-d /run/systemd/system") && strings.Contains(line, "!") {
			continue
		}
		return true
	}
	return false
}

// certbotScheduler — что запускает продление certbot: активный таймер или cron; пусто — ничего.
func (e *Env) certbotScheduler(ctx context.Context) string {
	for _, u := range e.timers(ctx) {
		if u.LoadState == "loaded" && u.ActiveState == "active" {
			return u.ID
		}
	}
	_, err := os.Stat(e.path("/run/systemd/system"))
	systemd := err == nil
	for _, f := range certbotCron {
		if b, err := e.readSmall(f, maxConf); err == nil && cronRenews(b, systemd) {
			return f
		}
	}
	return ""
}

// renewalConf — значения файла renewal/<имя>.conf (только ключи renewalparams, которые нужны).
func (e *Env) renewalConf(name string) (map[string]string, error) {
	b, err := e.readSmall(filepath.Join(leRenewal, name+".conf"), maxConf)
	if err != nil {
		return nil, err
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return kv, nil
}

var failRe = regexp.MustCompile(`Failed to renew certificate (\S+) with error: (.+)$`)
var unexpectedRe = regexp.MustCompile(`\(cert: (\S+)\) produced an unexpected error: (.+)$`)

// Attempt — последняя попытка продления по журналу certbot.
type Attempt struct {
	At    time.Time
	Error string
}

// lastAttempt — журналы /var/log/letsencrypt/letsencrypt.log[.N]: certbot пишет новый файл на каждый запуск, поэтому
// самый свежий файл, где есть продление этой линии (её renewal/<имя>.conf и строка renewal certbot), — последняя
// попытка. Ошибка — строка «Failed to renew certificate <имя> with error: …» (certbot/_internal/renewal.py).
func (e *Env) lastAttempt(name string) (Attempt, bool) {
	ents, err := os.ReadDir(e.path(leLogDir))
	if err != nil {
		return Attempt{}, false
	}
	type file struct {
		name string
		mod  time.Time
	}
	var files []file
	for _, d := range ents {
		if !strings.HasPrefix(d.Name(), "letsencrypt.log") || !d.Type().IsRegular() {
			continue
		}
		if st, err := d.Info(); err == nil {
			files = append(files, file{d.Name(), st.ModTime()})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.After(files[j].mod) })
	if len(files) > maxLogs {
		files = files[:maxLogs]
	}
	conf := "renewal/" + name + ".conf"
	for _, f := range files {
		b, err := e.readSmall(filepath.Join(leLogDir, f.name), maxLog)
		if err != nil {
			continue
		}
		text := string(b)
		if !strings.Contains(text, conf) {
			continue
		}
		var msg string
		renewRun := false
		for _, line := range strings.Split(text, "\n") {
			if m := failRe.FindStringSubmatch(line); m != nil && m[1] == name {
				msg, renewRun = m[2], true
			} else if m := unexpectedRe.FindStringSubmatch(line); m != nil && m[1] == name {
				msg, renewRun = m[2], true
			} else if strings.Contains(line, "Certificate is due for renewal") || strings.Contains(line, "simulating renewal") {
				renewRun = true
			}
		}
		if renewRun {
			return Attempt{At: f.mod, Error: clip(msg)}, true
		}
	}
	return Attempt{}, false
}

// detectCertbot — сертификат из линии certbot: таймер или cron, способ проверки, последняя попытка.
func (e *Env) detectCertbot(ctx context.Context, t Target, info *agentv1.CertRenewalInfo) bool {
	if st, err := os.Lstat(e.path(leRenewal)); err != nil || !st.IsDir() {
		return false
	}
	out, err := e.certbotList(ctx)
	certs := ParseCertbotCertificates(out)
	c, ok := matchCertbot(certs, t)
	if !ok {
		// Без вывода certbot (не установлен, ошибка) — по файлу renewal/<имя>.conf с именем сертификата.
		name := t.CertbotName
		if name == "" && len(t.Names) > 0 {
			name = t.Names[0]
		}
		if !CertNameRe.MatchString(name) {
			return false
		}
		if _, cerr := e.renewalConf(name); cerr != nil {
			return false
		}
		c = CertbotCert{Name: name, Path: filepath.Join(leDir, "live", name, "fullchain.pem")}
		if err != nil {
			info.Note = clip("certbot certificates: " + firstLine(out, err))
		}
	}
	info.Manager, info.Name = agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CERTBOT, c.Name
	info.Scheduler = e.certbotScheduler(ctx)
	if t.Cert != nil && !c.Expiry.IsZero() && c.Expiry.After(t.Cert.NotAfter.Add(time.Hour)) {
		info.ServedStale = true
	}
	conf, cerr := e.renewalConf(c.Name)
	if a, ok := e.lastAttempt(c.Name); ok {
		info.LastAttemptMs = a.At.UnixMilli()
		info.LastError = a.Error
	}
	info.Actionable = cerr == nil
	switch {
	case cerr != nil:
		info.Status = agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_NOT_CONFIGURED
		info.Note = clip("нет настроек продления renewal/" + c.Name + ".conf")
	case conf["authenticator"] == "manual" && conf["manual_auth_hook"] == "":
		info.Status = agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_NOT_CONFIGURED
		info.Note = "выпущен с проверкой manual без хука: certbot не продлит его сам, нужен перевыпуск с webroot, nginx или DNS-плагином"
		info.Actionable = false
	case info.Scheduler == "":
		info.Status = agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_NOT_CONFIGURED
	case info.LastError != "" && info.LastAttemptMs > info.LastRenewalMs:
		info.Status = agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_FAILING
	default:
		info.Status = agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_ACTIVE
	}
	if strings.Contains(strings.ToLower(t.Process), "nginx") {
		info.Reload = e.nginxUses(ctx, certbotFiles(c))
	}
	return true
}

// certbotFiles — пути, которыми веб-сервер может ссылаться на сертификат линии.
func certbotFiles(c CertbotCert) []string {
	live := filepath.Join(leDir, "live", c.Name)
	out := []string{filepath.Join(live, "fullchain.pem"), filepath.Join(live, "cert.pem")}
	if c.Path != "" && c.Path != out[0] {
		out = append(out, c.Path)
	}
	return out
}

func firstLine(out []byte, err error) string {
	s := strings.TrimSpace(string(out))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if s == "" && err != nil {
		s = err.Error()
	}
	return s
}

var sslCertRe = regexp.MustCompile(`(?m)^\s*ssl_certificate\s+"?([^";\s]+)"?\s*;`)

// nginxUses — "nginx", если в действующей конфигурации (`nginx -T`) ssl_certificate ссылается на один из файлов;
// иначе пусто — перезагрузка не делается (решение: только уверенно определённый веб-сервер).
func (e *Env) nginxUses(ctx context.Context, files []string) string {
	out, err := e.run(ctx, "nginx", "-T")
	if err != nil {
		return ""
	}
	for _, m := range sslCertRe.FindAllSubmatch(out, -1) {
		for _, f := range files {
			if string(m[1]) == f {
				return "nginx"
			}
		}
	}
	return ""
}

// certbotList — `certbot certificates` (с кэшем на минуту).
func (e *Env) certbotList(ctx context.Context) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.listAt.IsZero() && e.now().Sub(e.listAt) < time.Minute {
		return e.listOut, e.listErr
	}
	e.listOut, e.listErr = e.run(ctx, "certbot", "certificates")
	e.listAt = e.now()
	return e.listOut, e.listErr
}
