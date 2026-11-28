// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"errors"
	"strings"
	"testing"
)

// Нода Remnawave (решение E25-routes-integrations, раздел 6): network_mode: host и cap_add: [NET_ADMIN] — только у
// образа docker.io/remnawave/node и только без своей команды, томов, пользователя, сетей и маршрута.
const rwImage = `"image":"docker.io/remnawave/node@sha256:` + "9d57375a8168d00252f4debe7a6ac29debd8449af60467ab26b4ee212b047525" + `"`

func rwDoc(extra string) string {
	return `{"services":{"node":{` + rwImage + `,"network_mode":"host","restart":"unless-stopped",` +
		`"environment":{"NODE_PORT":"${NODE_PORT}","SECRET_KEY":"${SECRET_KEY}"}` + extra + `}}}`
}

func rwSpec() *composeSpec {
	s := composeSpecFor("NODE_PORT", "SECRET_KEY")
	s.Ports = map[string]int{}
	return s
}

func TestComposeHostNetworkRemnawave(t *testing.T) {
	ok := rwDoc(`,"cap_add":["NET_ADMIN"],"ulimits":{"nofile":{"soft":1048576,"hard":1048576}}`)
	out, images, err := ComposeDoc(ok, rwSpec())
	if err != nil {
		t.Fatalf("нода Remnawave: %v", err)
	}
	if len(images) != 1 || !strings.HasPrefix(images[0], "docker.io/remnawave/node@") {
		t.Fatalf("образы: %v", images)
	}
	s := string(out)
	for _, want := range []string{`"network_mode": "host"`, `"NET_ADMIN"`, `"no-new-privileges:true"`, `${TRASSA_V_SECRET_KEY}`} {
		if !strings.Contains(s, want) {
			t.Errorf("нет %s в %s", want, s)
		}
	}
	if strings.Contains(s, `"ports"`) {
		t.Fatal("порт на 127.0.0.1 у сервиса с сетью хоста")
	}
	if err := CheckNormalized(out, rwSpec()); err != nil {
		t.Fatalf("нормализованный вид: %v", err)
	}
	if _, _, err := ComposeDoc(rwDoc(""), rwSpec()); err != nil {
		t.Fatalf("без cap_add (2.5–2.7): %v", err)
	}
	other := `"image":"docker.io/library/nginx@sha256:` + strings.Repeat("a", 64) + `"`
	for name, doc := range map[string]string{
		"чужой образ":            strings.Replace(ok, rwImage, other, 1),
		"чужой образ, cap_add":   `{"services":{"web":{` + other + `,"cap_add":["NET_ADMIN"]}}}`,
		"cap_add без host":       `{"services":{"node":{` + rwImage + `,"cap_add":["NET_ADMIN"]}}}`,
		"network_mode bridge":    strings.Replace(ok, `"network_mode":"host"`, `"network_mode":"bridge"`, 1),
		"SYS_ADMIN":              strings.Replace(ok, `"NET_ADMIN"`, `"SYS_ADMIN"`, 1),
		"две способности":        strings.Replace(ok, `["NET_ADMIN"]`, `["NET_ADMIN","NET_RAW"]`, 1),
		"command":                rwDoc(`,"command":["sh","-c","id"]`),
		"entrypoint":             rwDoc(`,"entrypoint":"/bin/sh"`),
		"том":                    `{"services":{"node":{` + rwImage + `,"network_mode":"host","volumes":["d:/d"]}},"volumes":{"d":{}}}`,
		"user":                   rwDoc(`,"user":"0:0"`),
		"сети":                   rwDoc(`,"networks":["default"]`),
		"privileged":             rwDoc(`,"privileged":true`),
		"ulimits не nofile":      rwDoc(`,"ulimits":{"nproc":65535}`),
		"ulimits больше предела": rwDoc(`,"ulimits":{"nofile":{"soft":2097152,"hard":2097152}}`),
		"soft больше hard":       rwDoc(`,"ulimits":{"nofile":{"soft":65536,"hard":4096}}`),
		"healthcheck.test":       rwDoc(`,"healthcheck":{"test":["CMD","sh","-c","id"],"interval":"5s"}`),
		"healthcheck disable":    rwDoc(`,"healthcheck":{"disable":true}`),
		"env_file":               rwDoc(`,"env_file":["node.env"]`),
	} {
		if _, _, err := ComposeDoc(doc, rwSpec()); !errors.Is(err, ErrComposeDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Маршрут на сервис с сетью хоста — отказ: порт на 127.0.0.1 у такого сервиса не работает.
	routed := rwSpec()
	routed.Ports = map[string]int{"node": 20001}
	if _, _, err := ComposeDoc(ok, routed); !errors.Is(err, ErrComposeDenied) {
		t.Errorf("маршрут: %v", err)
	}
	// Нормализованный вид, в который compose «добавил» способность, — отказ.
	bad := strings.Replace(string(out), `"NET_ADMIN"`, `"NET_ADMIN", "SYS_PTRACE"`, 1)
	if err := CheckNormalized([]byte(bad), rwSpec()); !errors.Is(err, ErrComposeDenied) {
		t.Errorf("нормализованный вид с лишней способностью: %v", err)
	}
}

// environment ноды — только NODE_PORT и SECRET_KEY шаблона remnawave-node; значение — своя переменная или строка
// без управляющих символов и подстановок.
func TestComposeHostNetworkEnv(t *testing.T) {
	spec := func() *composeSpec {
		s := composeSpecFor("NODE_PORT", "SECRET_KEY", "OTHER", "LD_PRELOAD")
		s.Ports = map[string]int{}
		return s
	}
	envDoc := func(env string) string {
		return `{"services":{"node":{` + rwImage + `,"network_mode":"host","cap_add":["NET_ADMIN"],"environment":` + env + `}}}`
	}
	for name, env := range map[string]string{
		"как в шаблоне (без значений)": `{"NODE_PORT":null,"SECRET_KEY":null}`,
		"списком":         `["NODE_PORT","SECRET_KEY=${SECRET_KEY}"]`,
		"$K":              `{"NODE_PORT":"$NODE_PORT"}`,
		"строка":          `{"NODE_PORT":"2222"}`,
		"без environment": `{}`,
	} {
		sp := spec()
		out, _, err := ComposeDoc(envDoc(env), sp)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err := CheckNormalized(out, sp); err != nil {
			t.Errorf("%s, нормализованный вид: %v", name, err)
		}
	}
	for name, env := range map[string]string{
		"лишняя переменная":         `{"NODE_PORT":null,"SECRET_KEY":null,"OTHER":null}`,
		"LD_PRELOAD":                `{"LD_PRELOAD":"/tmp/x.so"}`,
		"лишняя списком":            `["NODE_PORT","OTHER=1"]`,
		"повтор списком":            `["NODE_PORT=1","NODE_PORT=2"]`,
		"чужая подстановка":         `{"SECRET_KEY":"${OTHER}"}`,
		"подстановка внутри строки": `{"SECRET_KEY":"a${SECRET_KEY}"}`,
		"$$":                        `{"SECRET_KEY":"$$x"}`,
		"перевод строки":            `{"SECRET_KEY":"a\nOTHER=1"}`,
		"табуляция":                 `{"SECRET_KEY":"a\tb"}`,
		"DEL":                       `{"SECRET_KEY":"a\u007fb"}`,
		"число":                     `{"NODE_PORT":2222}`,
		"булево":                    `{"NODE_PORT":true}`,
		"объект":                    `{"NODE_PORT":{"a":1}}`,
		"строка вместо environment": `"NODE_PORT=1"`,
		"не строка в списке":        `[1]`,
	} {
		if _, _, err := ComposeDoc(envDoc(env), spec()); !errors.Is(err, ErrComposeDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Нормализованный вид с лишней переменной — отказ.
	sp := spec()
	out, _, err := ComposeDoc(envDoc(`{"NODE_PORT":null,"SECRET_KEY":null}`), sp)
	if err != nil {
		t.Fatal(err)
	}
	bad := strings.Replace(string(out), `"NODE_PORT": "${TRASSA_V_NODE_PORT}"`, `"NODE_PORT": "${TRASSA_V_NODE_PORT}", "OTHER": "${TRASSA_V_OTHER}"`, 1)
	if bad == string(out) {
		t.Fatalf("нет NODE_PORT в %s", out)
	}
	if err := CheckNormalized([]byte(bad), sp); !errors.Is(err, ErrComposeDenied) {
		t.Errorf("нормализованный вид с лишней переменной: %v", err)
	}
	// Значения переменных ноды после расшифровки — без управляющих символов; чужие переменные не затрагиваются.
	if !sp.hostVars["NODE_PORT"] || !sp.hostVars["SECRET_KEY"] || len(sp.hostVars) != 2 {
		t.Fatalf("переменные ноды: %v", sp.hostVars)
	}
	if err := hostVarValues([]string{"NODE_PORT=2222", "SECRET_KEY=eyJhbGciOi.x-y_z=", "OTHER=a\nb"}, sp.hostVars); err != nil {
		t.Errorf("допустимые значения: %v", err)
	}
	for _, v := range []string{"SECRET_KEY=a\nOTHER=1", "SECRET_KEY=a\rb", "NODE_PORT=1\x00", "SECRET_KEY=a\x7fb", "SECRET_KEY=" + strings.Repeat("a", 8193)} {
		if err := hostVarValues([]string{v}, sp.hostVars); !errors.Is(err, ErrComposeDenied) {
			t.Errorf("%q: %v", v, err)
		}
	}
}
