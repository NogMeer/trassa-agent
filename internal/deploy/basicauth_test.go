// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
	secretkey "github.com/NogMeer/trassa-agent/internal/sealed"
)

const app2 = "01a1f4b6-f2f2-7e66-85b4-8ff5645600a2"

func testHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(h)
}

// routesOf — маршруты документа Caddy: handle каждого маршрута по первому имени.
func routesOf(t *testing.T, st *ProxyState) map[string][]map[string]any {
	t.Helper()
	raw, err := caddyDoc(st)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Match  []struct{ Host []string } `json:"match"`
						Handle []map[string]any          `json:"handle"`
					} `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string][]map[string]any{}
	for _, r := range doc.Apps.HTTP.Servers["trassa"].Routes {
		out[r.Match[0].Host[0]] = r.Handle
	}
	return out
}

func TestCaddyDocBasicAuth(t *testing.T) {
	hash := testHash(t, "correct horse battery")
	auth := &BasicAuthRec{Username: "admin", Hash: hash}
	st := &ProxyState{ACMEEmail: "ops@example.com", Apps: map[string][]RouteRec{app1: {
		{Hosts: []string{"admin.example.com"}, Dial: "127.0.0.1:20001", BasicAuth: auth},
		{Hosts: []string{"www.admin.example.com"}, RedirectTo: "admin.example.com", BasicAuth: auth},
		{Hosts: []string{"open.example.com"}, Dial: "127.0.0.1:20002"},
	}}}
	routes := routesOf(t, st)
	for host, next := range map[string]string{"admin.example.com": "reverse_proxy", "www.admin.example.com": "static_response"} {
		h := routes[host]
		if len(h) != 2 || h[0]["handler"] != "authentication" || h[1]["handler"] != next {
			t.Fatalf("%s: пароль не перед %s: %v", host, next, h)
		}
		basic := h[0]["providers"].(map[string]any)["http_basic"].(map[string]any)
		acct := basic["accounts"].([]any)[0].(map[string]any)
		// Хеш — как есть, без base64: Caddy 2.11.9 так читает пароль, начинающийся с "$".
		if acct["username"] != "admin" || acct["password"] != hash ||
			basic["hash"].(map[string]any)["algorithm"] != "bcrypt" || basic["realm"] != basicRealm || basic["hash_cache"] == nil {
			t.Fatalf("%s: http_basic %v", host, basic)
		}
		if bcrypt.CompareHashAndPassword([]byte(acct["password"].(string)), []byte("correct horse battery")) != nil {
			t.Fatal("хеш в документе не проверяет пароль")
		}
	}
	if h := routes["open.example.com"]; len(h) != 1 || h[0]["handler"] != "reverse_proxy" {
		t.Fatalf("маршрут без пароля: %v", h)
	}
	// Приложение без запущенного контейнера: маршрута нет и с паролем.
	st.Apps[app1][0].Dial = ""
	if _, ok := routesOf(t, st)["admin.example.com"]; ok {
		t.Fatal("маршрут без адреса появился")
	}
}

func TestRoutesHashBasicAuth(t *testing.T) {
	plain := &ProxyState{Apps: map[string][]RouteRec{app1: {{Hosts: []string{"a.example.com"}, Dial: "127.0.0.1:20001"}}}}
	// Маршрут без пароля сериализуется как раньше: хэш у прежних серверов не меняется после обновления агента.
	raw, _ := json.Marshal(plain.Apps[app1][0])
	if strings.Contains(string(raw), "basic_auth") {
		t.Fatalf("пустой пароль в состоянии: %s", raw)
	}
	with := func(h string) string {
		return RoutesHash(&ProxyState{Apps: map[string][]RouteRec{app1: {{Hosts: []string{"a.example.com"},
			BasicAuth: &BasicAuthRec{Username: "admin", Hash: h}}}}})
	}
	h1, h2 := testHash(t, "first-password"), testHash(t, "second-password")
	first := with(h1)
	if first == RoutesHash(plain) || first == with(h2) || first != with(h1) {
		t.Fatal("хэш маршрутов не следует за паролем")
	}
}

func TestValidateBasicAuth(t *testing.T) {
	sealed := &agentv1.SealedSecret{Kid: "k", EncCt: []byte{1}}
	route := func(a *agentv1.RouteBasicAuth) *agentv1.ProxyRouteApplyParams {
		return &agentv1.ProxyRouteApplyParams{Routes: []*agentv1.ProxyRoute{{AppId: app1, Hosts: []string{"admin.example.com"}, BasicAuth: a}}}
	}
	if err := ValidateRouteApply(route(&agentv1.RouteBasicAuth{Username: "админ.ops@team", PasswordHash: sealed})); err != nil {
		t.Fatalf("годный логин: %v", err)
	}
	for name, a := range map[string]*agentv1.RouteBasicAuth{
		"пустой логин":      {PasswordHash: sealed},
		"двоеточие":         {Username: "ad:min", PasswordHash: sealed},
		"управляющий":       {Username: "ad\x01min", PasswordHash: sealed},
		"перевод строки":    {Username: "admin\n", PasswordHash: sealed},
		"заполнитель":       {Username: "{env.SECRET}", PasswordHash: sealed},
		"длинный":           {Username: strings.Repeat("a", 65), PasswordHash: sealed},
		"не UTF-8":          {Username: "\xff", PasswordHash: sealed},
		"без хеша":          {Username: "admin"},
		"пустой шифротекст": {Username: "admin", PasswordHash: &agentv1.SealedSecret{Kid: "k"}},
	} {
		if err := ValidateRouteApply(route(a)); err == nil {
			t.Errorf("%s: принят", name)
		}
	}
}

func TestRouteAuthUnseal(t *testing.T) {
	f := newDeployFixture(t)
	hash := testHash(t, "correct horse battery")
	r := &agentv1.ProxyRoute{AppId: app1, Hosts: []string{"admin.example.com"},
		BasicAuth: &agentv1.RouteBasicAuth{Username: "admin", PasswordHash: f.seal(t, FieldBasicAuth, hash)}}
	open := &Opener{Key: f.key, Body: f.body, App: app1}
	a, err := routeAuth(r, open)
	if err != nil || a.Username != "admin" || a.Hash != hash {
		t.Fatalf("%+v %v", a, err)
	}
	// Запечатанный для другого приложения или поля — не откроется.
	if _, err := routeAuth(r, open.ForApp(app2)); err == nil {
		t.Fatal("хеш другого приложения открыт")
	}
	r.BasicAuth.PasswordHash = f.seal(t, FieldEnv+"X", hash)
	if _, err := routeAuth(r, open); err == nil {
		t.Fatal("хеш из поля env открыт")
	}
	// Не bcrypt: отказ, а не пароль, который Caddy понял бы как base64.
	for _, bad := range []string{"plain-password", "", "$2x$10$" + strings.Repeat("a", 53), strings.TrimSuffix(hash, hash[len(hash)-1:])} {
		r.BasicAuth.PasswordHash = f.seal(t, FieldBasicAuth, bad)
		if _, err := routeAuth(r, open); err == nil {
			t.Errorf("хеш %q принят", bad)
		}
	}
	// Без ключа помощника — отказ.
	r.BasicAuth.PasswordHash = f.seal(t, FieldBasicAuth, hash)
	if _, err := routeAuth(r, nil); err == nil {
		t.Fatal("открыто без ключа")
	}
}

func TestApplyRoutesBasicAuth(t *testing.T) {
	f := newDeployFixture(t)
	f.body.Type = "proxy.route.apply"
	hash := testHash(t, "correct horse battery")
	st, _ := f.e.LoadProxy()
	st.Apps = map[string][]RouteRec{app1: {{Hosts: []string{"admin.example.com"}, Dial: "127.0.0.1:20001"}}}
	if err := f.e.saveProxy(st); err != nil {
		t.Fatal(err)
	}
	base := RoutesHash(st)
	params := func(sealed *agentv1.SealedSecret, base string) *agentv1.ProxyRouteApplyParams {
		return &agentv1.ProxyRouteApplyParams{BaseHash: base, Routes: []*agentv1.ProxyRoute{{AppId: app1,
			Hosts: []string{"admin.example.com"}, BasicAuth: &agentv1.RouteBasicAuth{Username: "admin", PasswordHash: sealed}}}}
	}
	open := &Opener{Key: f.key, Body: f.body}
	// Хеш не открылся — ничего не загружается, состояние прежнее.
	bad, err := secretkey.Seal(f.key.Public(), secretkey.Info(f.body.GetServerId(), secretkey.KeyID(f.key.Public()),
		f.body.GetOperationId(), f.body.GetType(), app2, FieldBasicAuth), []byte(hash))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.e.ApplyRoutes(context.Background(), params(bad, base), open); err == nil || len(f.c.docs) != 0 {
		t.Fatalf("чужой хеш: %v, загрузок %d", err, len(f.c.docs))
	}
	res, err := f.e.ApplyRoutes(context.Background(), params(f.seal(t, FieldBasicAuth, hash), base), open)
	if err != nil || res.GetRoutesHash() == base {
		t.Fatalf("%+v %v", res, err)
	}
	doc, _ := json.Marshal(f.c.docs[0])
	for _, want := range []string{`"handler":"authentication"`, `"password":"` + hash + `"`, `"dial":"127.0.0.1:20001"`} {
		if !strings.Contains(string(doc), want) {
			t.Errorf("нет %s в %s", want, doc)
		}
	}
	st, _ = f.e.LoadProxy()
	if a := st.Apps[app1][0].BasicAuth; a == nil || a.Hash != hash || RoutesHash(st) != res.GetRoutesHash() {
		t.Fatalf("состояние %+v", st.Apps[app1])
	}
	// Снятие пароля: тот же маршрут без basic_auth — без обработчика authentication.
	res2, err := f.e.ApplyRoutes(context.Background(), &agentv1.ProxyRouteApplyParams{BaseHash: res.GetRoutesHash(),
		Routes: []*agentv1.ProxyRoute{{AppId: app1, Hosts: []string{"admin.example.com"}}}}, open)
	if err != nil || res2.GetRoutesHash() != base {
		t.Fatalf("снятие: %+v %v", res2, err)
	}
	doc, _ = json.Marshal(f.c.docs[len(f.c.docs)-1])
	if strings.Contains(string(doc), "authentication") {
		t.Fatalf("пароль остался: %s", doc)
	}
}

func TestReleaseBasicAuth(t *testing.T) {
	f := newDeployFixture(t)
	hash := testHash(t, "correct horse battery")
	p := f.release(t, rel1, digest('a'))
	p.Routes[0].BasicAuth = &agentv1.RouteBasicAuth{Username: "admin", PasswordHash: f.seal(t, FieldBasicAuth, hash)}
	if _, _, err := f.run(p); err != nil {
		t.Fatal(err)
	}
	st, _ := f.e.LoadProxy()
	if a := st.Apps[app1][0].BasicAuth; a == nil || a.Username != "admin" || a.Hash != hash {
		t.Fatalf("маршрут релиза: %+v", st.Apps[app1])
	}
	// Негодный хеш — отказ до скачивания образа: контейнеры и маршрут прежние.
	p2 := f.release(t, rel2, digest('b'))
	p2.Routes[0].BasicAuth = &agentv1.RouteBasicAuth{Username: "admin", PasswordHash: f.seal(t, FieldBasicAuth, "not-bcrypt")}
	pulls := len(f.d.auth)
	if _, _, err := f.run(p2); err == nil || len(f.d.auth) != pulls {
		t.Fatalf("негодный хеш: %v, скачиваний %d → %d", err, pulls, len(f.d.auth))
	}
	if run := f.d.running(app1); len(run) != 1 || run[0].Labels[LabelRelease] != rel1 {
		t.Fatalf("прежний релиз тронут: %+v", run)
	}
}
