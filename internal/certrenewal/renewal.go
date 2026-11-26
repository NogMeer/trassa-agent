// SPDX-License-Identifier: AGPL-3.0-only

// Package certrenewal — кто продлевает TLS-сертификат сервера и в каком состоянии продление (E10, находки
// CERT_EXPIRING и CERT_EXPIRED, событие cert.expiring), и исправления: включить автопродление (cert.autorenew),
// продлить acme.sh и перечитать сертификат nginx (cert.renew). Определение — только чтение: файлы certbot и acme.sh,
// `systemctl show`, `certbot certificates`, `nginx -T`. Решения — docs/plan/decisions/E10-cert-renewal.md панели.
package certrenewal

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
	"github.com/NogMeer/trassa-agent/internal/fsutil"
	"github.com/NogMeer/trassa-agent/internal/redact"
)

// Коды итога операций (имена ошибок — коды панели).
var (
	ErrNotFound    = errors.New("CERT_NOT_FOUND")
	ErrUnsupported = errors.New("CERT_RENEW_UNSUPPORTED")
	ErrDryRun      = errors.New("CERT_DRY_RUN_FAILED")
	ErrAutorenew   = errors.New("CERT_AUTORENEW_FAILED")
	ErrRenewFailed = errors.New("CERT_RENEW_FAILED")
	ErrNotDue      = errors.New("CERT_NOT_DUE")
)

// Codes — все коды пакета.
var Codes = []error{ErrNotFound, ErrUnsupported, ErrDryRun, ErrAutorenew, ErrRenewFailed, ErrNotDue}

// CertNameRe — имя сертификата certbot (имя хоста, certbot дописывает -0001 и т. п.).
var CertNameRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

// AcmeNameRe — домен acme.sh: имя хоста, можно с «*.» в начале.
var AcmeNameRe = regexp.MustCompile(`^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

const (
	maxNote  = 300
	maxCert  = 64 << 10
	maxConf  = 64 << 10
	maxLog   = 2 << 20
	maxLogs  = 30
	maxHomes = 50
)

// Env — зависимости. Run возвращает объединённый вывод (stdout и stderr); в тестах — подменённые команды.
type Env struct {
	Root string // "/" на сервере
	Run  func(ctx context.Context, name string, args ...string) ([]byte, error)
	Now  func() time.Time
	// ProxyHosts — имена, сертификаты которых выпускает Caddy Trassa.
	ProxyHosts func() []string
	// RootUID — владелец файлов, которым доверяет помощник: 0, в тестах — uid того, кто запускает тест.
	RootUID int

	// Вывод `certbot certificates` на минуту: скан проверяет несколько портов, а certbot думает секунды.
	mu      sync.Mutex
	listAt  time.Time
	listOut []byte
	listErr error
}

func (e *Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e *Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Env) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if e.Run == nil {
		return nil, fmt.Errorf("%s: запуск программ недоступен", name)
	}
	return e.Run(ctx, name, args...)
}

// Target — сертификат, для которого ищется продление.
type Target struct {
	// Names — имена сертификата (SAN, затем CN), в нижнем регистре.
	Names []string
	// Cert — сертификат, который сервер отдаёт (или файл certbot); nil — неизвестен.
	Cert *x509.Certificate
	// Process, Container — кто слушает порт (из списка слушающих сокетов).
	Process, Container string
	// CertbotName — известное имя линии certbot (событие cert.expiring берёт сертификаты из live/<имя>).
	CertbotName string
}

// TargetOf — цель по сертификату и слушателю.
func TargetOf(c *x509.Certificate, process, container string) Target {
	t := Target{Cert: c, Process: process, Container: container}
	if c == nil {
		return t
	}
	seen := map[string]bool{}
	for _, n := range append(append([]string{}, c.DNSNames...), c.Subject.CommonName) {
		n = strings.ToLower(strings.TrimSpace(n))
		if n != "" && !seen[n] {
			seen[n] = true
			t.Names = append(t.Names, n)
		}
	}
	return t
}

// Detect — кто продлевает сертификат. Ошибки чтения не валят результат: итог — «не удалось определить» с пояснением.
func (e *Env) Detect(ctx context.Context, t Target) *agentv1.CertRenewalInfo {
	info := &agentv1.CertRenewalInfo{}
	if t.Cert != nil {
		info.Issuer = clip(issuerOrg(t.Cert))
		info.LastRenewalMs = t.Cert.NotBefore.UnixMilli()
	}
	if e.proxyManaged(t.Names) {
		info.Manager, info.Status = agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_TRASSA_PROXY, agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_ACTIVE
		info.Note = "сертификат выпускает и продлевает прокси Trassa"
		return info
	}
	if e.detectCertbot(ctx, t, info) || e.detectAcme(ctx, t, info) || e.detectBuiltin(t, info) {
		return info
	}
	if t.Cert != nil && !acmeIssuer(t.Cert) {
		info.Manager, info.Status = agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_MANUAL, agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_MANUAL
		if bytes.Equal(t.Cert.RawIssuer, t.Cert.RawSubject) {
			info.Note = "самоподписанный сертификат"
		} else {
			info.Note = clip("издатель " + issuerOrg(t.Cert) + " не выдаёт сертификаты автоматически")
		}
		return info
	}
	info.Note = "сертификат не найден ни у certbot, ни у acme.sh, ни у Caddy или Traefik"
	return info
}

func (e *Env) proxyManaged(names []string) bool {
	if e.ProxyHosts == nil {
		return false
	}
	hosts := e.ProxyHosts()
	for _, n := range names {
		for _, h := range hosts {
			if h == n || (strings.HasPrefix(h, "*.") && strings.HasSuffix(n, h[1:])) {
				return true
			}
		}
	}
	return false
}

func issuerOrg(c *x509.Certificate) string {
	if len(c.Issuer.Organization) > 0 {
		return c.Issuer.Organization[0]
	}
	return c.Issuer.CommonName
}

// acmeOrgs — организации издателей, выдающих сертификаты по ACME бесплатно (их продлевает программа на сервере).
var acmeOrgs = []string{"let's encrypt", "zerossl", "buypass", "google trust services"}

func acmeIssuer(c *x509.Certificate) bool {
	org := strings.ToLower(issuerOrg(c))
	for _, a := range acmeOrgs {
		if strings.Contains(org, a) {
			return true
		}
	}
	return false
}

// detectBuiltin — Caddy и Traefik со встроенным ACME (служба или контейнер на порту).
func (e *Env) detectBuiltin(t Target, info *agentv1.CertRenewalInfo) bool {
	who := strings.ToLower(t.Process + " " + t.Container)
	switch {
	case strings.Contains(who, "caddy"):
		info.Manager = agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CADDY
		for _, n := range t.Names {
			if e.caddyStored(n) {
				info.Status, info.Scheduler = agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_ACTIVE, "caddy"
				info.Note = "продлевает сам Caddy; ошибки продления — в журнале Caddy"
				return true
			}
		}
		info.Note = "порт слушает Caddy, но сертификата нет в его хранилище: возможно, файл задан вручную (tls cert key)"
		return true
	case strings.Contains(who, "traefik"):
		info.Manager = agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_TRAEFIK
		info.Note = "порт слушает Traefik: он продлевает сам, если сертификат выпущен его ACME (хранилище не проверялось)"
		return true
	}
	return false
}

// caddyRoots — хранилища Caddy, установленного пакетом (пользователь caddy) и запущенного от root.
var caddyRoots = []string{"/var/lib/caddy/.local/share/caddy/certificates", "/root/.local/share/caddy/certificates"}

func (e *Env) caddyStored(name string) bool {
	if !AcmeNameRe.MatchString(name) {
		return false
	}
	file := strings.ReplaceAll(name, "*", "wildcard_")
	for _, root := range caddyRoots {
		cas, err := os.ReadDir(e.path(root))
		if err != nil {
			continue
		}
		for _, ca := range cas {
			if st, err := os.Lstat(e.path(filepath.Join(root, ca.Name(), file, file+".crt"))); err == nil && st.Mode().IsRegular() {
				return true
			}
		}
	}
	return false
}

// readCert — первый сертификат PEM-файла, без следования по ссылкам.
func (e *Env) readCert(p string) (*x509.Certificate, error) {
	f, err := fsutil.OpenNoFollow(e.path(p), os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCert))
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: не PEM", p)
	}
	return x509.ParseCertificate(b.Bytes)
}

// readSmall — обычный файл до max байт, без следования по ссылкам.
func (e *Env) readSmall(p string, max int64) ([]byte, error) {
	f, err := fsutil.OpenNoFollow(e.path(p), os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: не обычный файл", p)
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// clip — одна строка для человека: без управляющих символов, через фильтр секретов, до 300 знаков.
func clip(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(redact.String(s))
	if r := []rune(s); len(r) > maxNote {
		s = string(r[:maxNote-1]) + "…"
	}
	return s
}

// tailText — хвост вывода программы для журнала операции: до 20 строк через фильтр секретов.
func tailText(b []byte) string {
	lines := strings.Split(strings.TrimSpace(strings.ToValidUTF8(string(b), "")), "\n")
	if len(lines) > 20 {
		lines = lines[len(lines)-20:]
	}
	for i, l := range lines {
		if r := []rune(l); len(r) > 300 {
			l = string(r[:300])
		}
		lines[i] = redact.String(l)
	}
	return strings.Join(lines, "\n")
}

// binPaths — где ищутся программы (snap ставит certbot в /snap/bin).
var binPaths = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"}

// Exec — запуск на сервере: без оболочки, чистое окружение, полный путь из системных каталогов, вывод stdout и
// stderr вместе до 1 МиБ.
func Exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	bin := name
	if !filepath.IsAbs(name) {
		bin = ""
		for _, d := range binPaths {
			p := filepath.Join(d, name)
			if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
				bin = p
				break
			}
		}
		if bin == "" {
			return nil, fmt.Errorf("%s: не найден", name)
		}
	}
	c := exec.CommandContext(ctx, bin, args...)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin", "LANG=C", "LC_ALL=C", "HOME=/root"}
	var out limited
	out.max = 1 << 20
	c.Stdout, c.Stderr = &out, &out
	err := c.Run()
	return out.b, err
}

type limited struct {
	b   []byte
	max int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.max - len(l.b); room > 0 {
		l.b = append(l.b, p[:min(len(p), room)]...)
	}
	return len(p), nil
}

// Attrs — сведения для атрибутов события cert.expiring (панель строит по ним текст инцидента).
func Attrs(i *agentv1.CertRenewalInfo) map[string]string {
	if i == nil {
		return nil
	}
	m := map[string]string{
		"renewal_manager": strings.TrimPrefix(i.GetManager().String(), "CERT_RENEWAL_MANAGER_"),
		"renewal_status":  strings.TrimPrefix(i.GetStatus().String(), "CERT_RENEWAL_STATUS_"),
	}
	set := func(k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	set("renewal_name", i.GetName())
	set("renewal_scheduler", i.GetScheduler())
	set("renewal_error", i.GetLastError())
	set("renewal_note", i.GetNote())
	set("renewal_issuer", i.GetIssuer())
	if i.GetLastRenewalMs() > 0 {
		m["renewal_last_ms"] = strconv.FormatInt(i.GetLastRenewalMs(), 10)
	}
	if i.GetLastAttemptMs() > 0 {
		m["renewal_attempt_ms"] = strconv.FormatInt(i.GetLastAttemptMs(), 10)
	}
	if i.GetServedStale() {
		m["renewal_stale"] = "1"
	}
	if i.GetActionable() {
		m["renewal_actionable"] = "1"
	}
	return m
}
