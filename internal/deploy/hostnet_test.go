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
