// SPDX-License-Identifier: AGPL-3.0-only

package certrenewal

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
)

var now = time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)

// fakeRun — подменённые команды: ответ по префиксу командной строки, журнал вызовов.
type fakeRun struct {
	calls []string
	resp  map[string]func() ([]byte, error)
}

func (f *fakeRun) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, line)
	best := ""
	for k := range f.resp {
		if strings.HasPrefix(line, k) && len(k) > len(best) {
			best = k
		}
	}
	if best == "" {
		return nil, errors.New(name + ": не найден")
	}
	return f.resp[best]()
}

func (f *fakeRun) on(prefix, out string, err error) {
	if f.resp == nil {
		f.resp = map[string]func() ([]byte, error){}
	}
	f.resp[prefix] = func() ([]byte, error) { return []byte(out), err }
}

func (f *fakeRun) called(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func newEnv(t *testing.T) (*Env, *fakeRun) {
	t.Helper()
	// Без ссылок в пути (на macOS /var — ссылка): чтение идёт без следования по ссылкам.
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"/root", "/run/systemd/system", "/var/spool/cron/crontabs", "/etc/cron.d"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f := &fakeRun{}
	return &Env{Root: root, Run: f.run, Now: func() time.Time { return now }, RootUID: os.Getuid()}, f
}

func write(t *testing.T, e *Env, p, body string) {
	t.Helper()
	full := e.path(p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// issue — сертификат name от издателя org (org == "" — самоподписанный).
func issue(t *testing.T, name, org string, serial int64, notBefore, notAfter time.Time) (*x509.Certificate, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: notBefore, NotAfter: notAfter}
	parent, pkey := leaf, key
	if org != "" {
		caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		parent = &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "R11", Organization: []string{org}},
			NotBefore: notBefore, NotAfter: notAfter.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		pkey = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, &key.PublicKey, pkey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

const certbotList = `Saving debug log to /var/log/letsencrypt/letsencrypt.log

Found the following certs:
  Certificate Name: example.com
    Serial Number: 3039
    Key Type: ECDSA
    Identifiers: example.com www.example.com
    Expiry Date: 2026-12-08 10:00:00+00:00 (VALID: 11 days)
    Certificate Path: /etc/letsencrypt/live/example.com/fullchain.pem
    Private Key Path: /etc/letsencrypt/live/example.com/privkey.pem
  Certificate Name: old.example.org-0001
    Serial Number: fa
    Domains: old.example.org
    Expiry Date: 2027-02-01 00:00:00+00:00 (VALID: 66 days)
    Certificate Path: /etc/letsencrypt/live/old.example.org-0001/fullchain.pem
    Private Key Path: /etc/letsencrypt/live/old.example.org-0001/privkey.pem
  Certificate Name: ../../evil
    Serial Number: 1
    Domains: evil.example
`

func TestParseCertbotCertificates(t *testing.T) {
	got := ParseCertbotCertificates([]byte(certbotList))
	if len(got) != 2 {
		t.Fatalf("блоков %d: %+v", len(got), got)
	}
	a, b := got[0], got[1]
	if a.Name != "example.com" || a.Serial != "3039" || strings.Join(a.Domains, ",") != "example.com,www.example.com" ||
		a.Path != "/etc/letsencrypt/live/example.com/fullchain.pem" || !a.Expiry.Equal(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("certbot 4 (Identifiers): %+v", a)
	}
	if b.Name != "old.example.org-0001" || strings.Join(b.Domains, ",") != "old.example.org" || b.Serial != "fa" {
		t.Errorf("certbot до 4 (Domains): %+v", b)
	}
}

func TestParseSystemctlShow(t *testing.T) {
	got := ParseSystemctlShow([]byte("Id=certbot.timer\nLoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n\nId=snap.certbot.renew.timer\nLoadState=not-found\nActiveState=inactive\nUnitFileState=\n"))
	if len(got) != 2 || got[0] != (UnitState{"certbot.timer", "loaded", "inactive", "disabled"}) || got[1].LoadState != "not-found" {
		t.Fatalf("%+v", got)
	}
}

func TestCronRenews(t *testing.T) {
	debian := "SHELL=/bin/sh\n0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && perl -e 'sleep int(rand(43200))' && certbot -q renew\n"
	if cronRenews([]byte(debian), true) {
		t.Error("строка пакета Debian при systemd ничего не запускает")
	}
	if !cronRenews([]byte(debian), false) {
		t.Error("без systemd строка Debian продлевает")
	}
	if cronRenews([]byte("# 0 3 * * * certbot renew\n"), true) {
		t.Error("комментарий")
	}
	if !cronRenews([]byte("0 3 * * * /usr/bin/certbot renew --quiet\n"), true) {
		t.Error("своя строка root")
	}
}

// certbotServer — сервер с линией example.com (серийный 0x3039) и выводом certbot certificates.
func certbotServer(t *testing.T, timerActive string, conf string) (*Env, *fakeRun, *x509.Certificate) {
	e, f := newEnv(t)
	write(t, e, "/etc/letsencrypt/renewal/example.com.conf", conf)
	f.on("certbot certificates", certbotList, nil)
	f.on("systemctl show", "Id=certbot.timer\nLoadState=loaded\nActiveState="+timerActive+"\nUnitFileState=disabled\n\nId=snap.certbot.renew.timer\nLoadState=not-found\nActiveState=inactive\n", nil)
	c, _ := issue(t, "example.com", "Let's Encrypt", 0x3039, now.Add(-79*24*time.Hour), now.Add(11*24*time.Hour))
	return e, f, c
}

const webrootConf = "version = 2.9.0\n[renewalparams]\nauthenticator = webroot\n"

func TestDetectCertbotTimerOff(t *testing.T) {
	e, _, c := certbotServer(t, "inactive", webrootConf)
	i := e.Detect(context.Background(), TargetOf(c, "nginx", ""))
	if i.GetManager() != agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CERTBOT || i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_NOT_CONFIGURED ||
		i.GetName() != "example.com" || i.GetScheduler() != "" || !i.GetActionable() || i.GetIssuer() != "Let's Encrypt" {
		t.Fatalf("%+v", i)
	}
	if i.GetLastRenewalMs() != c.NotBefore.UnixMilli() {
		t.Errorf("последнее продление — NotBefore: %d", i.GetLastRenewalMs())
	}
}

func TestDetectCertbotFailing(t *testing.T) {
	e, f, c := certbotServer(t, "active", webrootConf)
	old := "2026-11-01 03:00:00,000:DEBUG:certbot._internal.renewal:Processing /etc/letsencrypt/renewal/example.com.conf\n" +
		"2026-11-01 03:00:01,000:INFO:certbot._internal.renewal:Certificate is due for renewal, auto-renewing...\n"
	last := "2026-11-26 03:00:00,000:DEBUG:certbot._internal.main:Arguments: ['-q']\n" +
		"2026-11-26 03:00:01,000:INFO:certbot._internal.renewal:Certificate is due for renewal, auto-renewing...\n" +
		"/etc/letsencrypt/renewal/example.com.conf\n" +
		"2026-11-26 03:00:09,000:ERROR:certbot._internal.renewal:Failed to renew certificate example.com with error: Some challenges have failed. token=AAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
	listing := "2026-11-27 11:00:00,000:DEBUG:certbot._internal.main:Arguments: []\n/etc/letsencrypt/renewal/example.com.conf\n"
	write(t, e, "/var/log/letsencrypt/letsencrypt.log.2", old)
	write(t, e, "/var/log/letsencrypt/letsencrypt.log.1", last)
	write(t, e, "/var/log/letsencrypt/letsencrypt.log", listing)
	_ = os.Chtimes(e.path("/var/log/letsencrypt/letsencrypt.log.2"), now.Add(-26*24*time.Hour), now.Add(-26*24*time.Hour))
	_ = os.Chtimes(e.path("/var/log/letsencrypt/letsencrypt.log.1"), now.Add(-33*time.Hour), now.Add(-33*time.Hour))
	_ = os.Chtimes(e.path("/var/log/letsencrypt/letsencrypt.log"), now.Add(-time.Hour), now.Add(-time.Hour))
	f.on("nginx -T", "server {\n    ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;\n}\n", nil)
	i := e.Detect(context.Background(), TargetOf(c, "nginx", ""))
	if i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_FAILING || i.GetScheduler() != "certbot.timer" {
		t.Fatalf("%+v", i)
	}
	if !strings.HasPrefix(i.GetLastError(), "Some challenges have failed.") || i.GetLastAttemptMs() != now.Add(-33*time.Hour).UnixMilli() {
		t.Errorf("последняя попытка — журнал продления, не листинг: %q %d", i.GetLastError(), i.GetLastAttemptMs())
	}
	if i.GetReload() != "nginx" {
		t.Errorf("nginx использует файл линии: %q", i.GetReload())
	}
	if a := Attrs(i); a["renewal_status"] != "FAILING" || a["renewal_manager"] != "CERTBOT" || a["renewal_scheduler"] != "certbot.timer" || a["renewal_error"] == "" || a["renewal_actionable"] != "1" {
		t.Errorf("атрибуты события: %v", a)
	}
}

func TestDetectCertbotActiveStaleAndManual(t *testing.T) {
	e, _, _ := certbotServer(t, "active", webrootConf)
	// Сервер отдаёт прежний сертификат (другой серийный), у линии срок позже — веб-сервер не перечитал файл.
	served, _ := issue(t, "old.example.org", "Let's Encrypt", 0x99, now.Add(-85*24*time.Hour), now.Add(5*24*time.Hour))
	write(t, e, "/etc/letsencrypt/renewal/old.example.org-0001.conf", webrootConf)
	i := e.Detect(context.Background(), TargetOf(served, "", ""))
	if i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_ACTIVE || i.GetName() != "old.example.org-0001" || !i.GetServedStale() {
		t.Fatalf("%+v", i)
	}
	if i.GetReload() != "" {
		t.Error("без nginx на порту перезагрузки нет")
	}

	e2, _, c := certbotServer(t, "active", "[renewalparams]\nauthenticator = manual\n")
	i = e2.Detect(context.Background(), TargetOf(c, "", ""))
	if i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_NOT_CONFIGURED || i.GetActionable() || !strings.Contains(i.GetNote(), "manual") {
		t.Fatalf("manual без хука: %+v", i)
	}
}

func TestDetectAcme(t *testing.T) {
	e, _ := newEnv(t)
	c, pemBytes := issue(t, "shop.example.net", "ZeroSSL", 7, now.Add(-50*24*time.Hour), now.Add(10*24*time.Hour))
	dir := "/root/.acme.sh/shop.example.net_ecc"
	write(t, e, "/root/.acme.sh/acme.sh", "#!/bin/sh\n")
	write(t, e, dir+"/shop.example.net.conf", "Le_Domain='shop.example.net'\nLe_CertCreateTime='1780000000'\nLe_NextRenewTime='"+
		big.NewInt(now.Add(-3*24*time.Hour).Unix()).String()+"'\n")
	write(t, e, dir+"/shop.example.net.cer", string(pemBytes))
	i := e.Detect(context.Background(), TargetOf(c, "", ""))
	if i.GetManager() != agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_ACME_SH || i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_NOT_CONFIGURED ||
		!i.GetActionable() || i.GetLastRenewalMs() != 1780000000000 {
		t.Fatalf("без cron: %+v", i)
	}
	write(t, e, "/var/spool/cron/crontabs/root", `5 0 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null`+"\n")
	i = e.Detect(context.Background(), TargetOf(c, "", ""))
	if i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_FAILING || i.GetScheduler() != "crontab root" || !strings.Contains(i.GetLastError(), "должно было пройти") {
		t.Fatalf("продление просрочено: %+v", i)
	}

	// acme.sh пользователя — только сведения, кнопок нет.
	e2, _ := newEnv(t)
	write(t, e2, "/home/deploy/.acme.sh/shop.example.net/shop.example.net.conf", "Le_Domain='shop.example.net'\n")
	write(t, e2, "/var/spool/cron/crontabs/deploy", "5 0 * * * /home/deploy/.acme.sh/acme.sh --cron\n")
	i = e2.Detect(context.Background(), TargetOf(c, "", ""))
	if i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_ACTIVE || i.GetActionable() || !strings.Contains(i.GetNote(), "deploy") {
		t.Fatalf("acme.sh пользователя: %+v", i)
	}
}

func TestDetectOthers(t *testing.T) {
	e, _ := newEnv(t)
	paid, _ := issue(t, "bank.example", "Sectigo Limited", 5, now.Add(-300*24*time.Hour), now.Add(9*24*time.Hour))
	if i := e.Detect(context.Background(), TargetOf(paid, "nginx", "")); i.GetManager() != agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_MANUAL ||
		i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_MANUAL || !strings.Contains(i.GetNote(), "Sectigo") {
		t.Errorf("платный: %+v", i)
	}
	self, _ := issue(t, "box.local.example", "", 5, now.Add(-24*time.Hour), now.Add(24*time.Hour))
	if i := e.Detect(context.Background(), TargetOf(self, "", "")); i.GetNote() != "самоподписанный сертификат" {
		t.Errorf("самоподписанный: %+v", i)
	}
	le, _ := issue(t, "site.example", "Let's Encrypt", 5, now.Add(-24*time.Hour), now.Add(24*time.Hour))
	if i := e.Detect(context.Background(), TargetOf(le, "", "")); i.GetManager() != agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_UNSPECIFIED ||
		i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_UNSPECIFIED {
		t.Errorf("не определено: %+v", i)
	}
	write(t, e, "/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/site.example/site.example.crt", "x")
	if i := e.Detect(context.Background(), TargetOf(le, "caddy", "")); i.GetManager() != agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CADDY ||
		i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_ACTIVE {
		t.Errorf("Caddy: %+v", i)
	}
	if i := e.Detect(context.Background(), TargetOf(le, "", "proxy-traefik-1")); i.GetManager() != agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_TRAEFIK ||
		i.GetStatus() != agentv1.CertRenewalStatus_CERT_RENEWAL_STATUS_UNSPECIFIED {
		t.Errorf("Traefik: %+v", i)
	}
	e.ProxyHosts = func() []string { return []string{"*.example"} }
	if i := e.Detect(context.Background(), TargetOf(le, "", "")); i.GetManager() != agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_TRASSA_PROXY {
		t.Errorf("прокси Trassa: %+v", i)
	}
}

func nolog(string, ...any) {}

func TestEnableCertbot(t *testing.T) {
	p := &agentv1.CertAutorenewParams{Manager: agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CERTBOT, Name: "example.com"}
	// Пробное продление не прошло — таймер не включается.
	e, f, _ := certbotServer(t, "inactive", webrootConf)
	f.on("certbot renew --dry-run", "Challenge failed for domain example.com\n", errors.New("exit status 1"))
	if _, err := e.EnableAutorenew(context.Background(), p, nolog); !errors.Is(err, ErrDryRun) || !strings.Contains(err.Error(), "Challenge failed") {
		t.Fatalf("dry-run: %v", err)
	}
	if f.called("systemctl enable") {
		t.Fatal("после неудачной пробы ничего не меняется")
	}
	// Таймер есть, но выключен — enable --now, затем проверка.
	f.on("certbot renew --dry-run", "The dry run was successful.\n", nil)
	enabled := false
	f.resp["systemctl enable --now certbot.timer"] = func() ([]byte, error) { enabled = true; return nil, nil }
	f.resp["systemctl show"] = func() ([]byte, error) {
		st := "inactive"
		if enabled {
			st = "active"
		}
		return []byte("Id=certbot.timer\nLoadState=loaded\nActiveState=" + st + "\n"), nil
	}
	res, err := e.EnableAutorenew(context.Background(), p, nolog)
	if err != nil || res.GetScheduler() != "certbot.timer" || !res.GetDryRunOk() || res.GetAlreadyEnabled() {
		t.Fatalf("включение: %+v %v", res, err)
	}
	// Повтор — уже включено, без команд включения.
	f.calls = nil
	if res, err := e.EnableAutorenew(context.Background(), p, nolog); err != nil || !res.GetAlreadyEnabled() || f.called("systemctl enable") {
		t.Fatalf("повтор: %+v %v", res, err)
	}
	// Таймера нет (certbot из pip) — файл cron Trassa с полным путём certbot.
	e2, f2, _ := certbotServer(t, "inactive", webrootConf)
	f2.on("systemctl show", "Id=certbot.timer\nLoadState=not-found\n\nId=snap.certbot.renew.timer\nLoadState=not-found\n", nil)
	f2.on("certbot renew --dry-run", "ok", nil)
	write(t, e2, "/usr/local/bin/certbot", "#!/bin/sh\n")
	_ = os.Chmod(e2.path("/usr/local/bin/certbot"), 0o755)
	res, err = e2.EnableAutorenew(context.Background(), p, nolog)
	body, _ := os.ReadFile(e2.path(cronTrassa))
	if err != nil || res.GetScheduler() != cronTrassa || !strings.Contains(string(body), "root /usr/local/bin/certbot -q renew") {
		t.Fatalf("cron: %+v %v %s", res, err, body)
	}
	// Чужое имя — CERT_NOT_FOUND.
	if _, err := e2.EnableAutorenew(context.Background(), &agentv1.CertAutorenewParams{Manager: p.Manager, Name: "other.example"}, nolog); !errors.Is(err, ErrNotFound) {
		t.Fatalf("нет линии: %v", err)
	}
}

func TestEnableAcmeAndRenew(t *testing.T) {
	e, f := newEnv(t)
	_, pemOld := issue(t, "shop.example.net", "ZeroSSL", 7, now.Add(-50*24*time.Hour), now.Add(10*24*time.Hour))
	_, pemNew := issue(t, "shop.example.net", "ZeroSSL", 8, now, now.Add(90*24*time.Hour))
	dir := "/root/.acme.sh/shop.example.net"
	write(t, e, "/root/.acme.sh/acme.sh", "#!/bin/sh\n")
	write(t, e, dir+"/shop.example.net.conf", "Le_Domain='shop.example.net'\nLe_RealFullChainPath='/etc/nginx/ssl/shop.pem'\n")
	write(t, e, dir+"/shop.example.net.cer", string(pemOld))
	write(t, e, dir+"/shop.example.net.key", "k")
	script := "/root/.acme.sh/acme.sh"
	f.resp = map[string]func() ([]byte, error){script + " --install-cronjob": func() ([]byte, error) {
		write(t, e, "/var/spool/cron/crontabs/root", "5 0 * * * \"/root/.acme.sh\"/acme.sh --cron --home \"/root/.acme.sh\" > /dev/null\n")
		return nil, nil
	}}
	p := &agentv1.CertAutorenewParams{Manager: agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_ACME_SH, Name: "shop.example.net"}
	res, err := e.EnableAutorenew(context.Background(), p, nolog)
	if err != nil || res.GetScheduler() != "crontab root" || !f.called(script+" --install-cronjob --home /root/.acme.sh") {
		t.Fatalf("acme.sh cron: %+v %v %v", res, err, f.calls)
	}
	files, err := e.AcmeFiles("shop.example.net")
	if err != nil || len(files) != 3 {
		t.Fatalf("файлы точки отката: %v %v", files, err)
	}
	// Рано — acme.sh пропускает, срок прежний.
	f.on(script+" --renew", "Skip, Next renewal time is: ...", errors.New("exit status 2"))
	if _, err := e.RenewAcme(context.Background(), "shop.example.net", nolog); !errors.Is(err, ErrNotDue) {
		t.Fatalf("рано: %v", err)
	}
	f.resp[script+" --renew -d shop.example.net --home /root/.acme.sh"] = func() ([]byte, error) {
		write(t, e, dir+"/shop.example.net.cer", string(pemNew))
		return []byte("Cert success."), nil
	}
	out, err := e.RenewAcme(context.Background(), "shop.example.net", nolog)
	if err != nil || out.GetNotAfterMs() <= out.GetNotAfterBeforeMs() || out.GetManager() != "acme.sh" {
		t.Fatalf("продление: %+v %v", out, err)
	}
	if got := e.AcmeReloadFiles("shop.example.net"); got[0] != "/etc/nginx/ssl/shop.pem" {
		t.Errorf("установленная копия первой: %v", got)
	}
	// acme.sh не в /root — отказ.
	e2, _ := newEnv(t)
	write(t, e2, "/home/deploy/.acme.sh/shop.example.net/shop.example.net.conf", "Le_Domain='shop.example.net'\n")
	if _, err := e2.EnableAutorenew(context.Background(), p, nolog); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("чужой acme.sh: %v", err)
	}
}

func TestReloadNginx(t *testing.T) {
	files := CertbotFiles("example.com")
	e, f := newEnv(t)
	f.on("nginx -T", "ssl_certificate /etc/nginx/other.pem;\n", nil)
	if r, note := e.ReloadNginx(context.Background(), files, nolog); r != "" || note == "" || f.called("systemctl reload") {
		t.Fatalf("чужой файл: %q %q", r, note)
	}
	f.on("nginx -T", "  ssl_certificate \"/etc/letsencrypt/live/example.com/fullchain.pem\";\n", nil)
	f.on("systemctl is-active nginx", "active\n", nil)
	f.on("nginx -t", "nginx: [emerg] unknown directive \"ssl_foo\"\nnginx: configuration file /etc/nginx/nginx.conf test failed\n", errors.New("exit status 1"))
	if r, note := e.ReloadNginx(context.Background(), files, nolog); r != "" || !strings.Contains(note, "nginx -t не прошёл") || f.called("systemctl reload") {
		t.Fatalf("nginx -t: %q %q", r, note)
	}
	f.on("nginx -t", "syntax is ok", nil)
	f.on("systemctl reload nginx", "", nil)
	if r, note := e.ReloadNginx(context.Background(), files, nolog); r != "nginx" || note != "" || !f.called("systemctl reload nginx") {
		t.Fatalf("reload: %q %q", r, note)
	}
}

func TestValidateAutorenew(t *testing.T) {
	ok := []*agentv1.CertAutorenewParams{
		{Manager: agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CERTBOT, Name: "example.com-0001"},
		{Manager: agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_ACME_SH, Name: "*.example.com"},
	}
	for _, p := range ok {
		if err := ValidateAutorenew(p); err != nil {
			t.Errorf("%v: %v", p, err)
		}
	}
	bad := []*agentv1.CertAutorenewParams{
		{Manager: agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CERTBOT, Name: "*.example.com"},
		{Manager: agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CERTBOT, Name: "a.com; rm -rf /"},
		{Manager: agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_ACME_SH, Name: "../etc"},
		{Manager: agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CADDY, Name: "example.com"},
	}
	for _, p := range bad {
		if err := ValidateAutorenew(p); err == nil {
			t.Errorf("%v принят", p)
		}
	}
}
