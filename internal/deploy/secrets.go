// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
	secretkey "github.com/NogMeer/trassa-agent/internal/sealed"
)

// Поля секретов в info HPKE (как в E13; на месте plan_id — app_id).
const (
	FieldRegistry = "registry_password"
	FieldGit      = "git_credential"
	FieldEnv      = "env:"
	FieldBuildEnv = "build_env:"
	// FieldBasicAuth — хеш bcrypt пароля маршрута (RouteBasicAuth.password_hash).
	FieldBasicAuth = "basic_auth"
)

// bcryptRe — хеш bcrypt в Modular Crypt Format: $2a$/$2b$/$2y$, стоимость 04–31, 53 символа соли и хеша.
var bcryptRe = regexp.MustCompile(`^\$2[aby]\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}$`)

// Opener — расшифровка секретов операции ключом помощника.
type Opener struct {
	Key  *secretkey.Key
	Body *agentv1.OperationBody
	App  string
}

// Open — секрет поля field; переложенный из другой операции, приложения или поля не откроется.
func (o *Opener) Open(s *agentv1.SealedSecret, field string) (string, error) {
	if o == nil || o.Key == nil {
		return "", errors.New("нет ключа секретов помощника")
	}
	info := secretkey.Info(o.Body.GetServerId(), s.GetKid(), o.Body.GetOperationId(), o.Body.GetType(), o.App, field)
	pt, err := o.Key.Open(s, info)
	if err != nil {
		return "", fmt.Errorf("%s: %w", field, err)
	}
	if strings.ContainsRune(string(pt), 0) {
		return "", fmt.Errorf("%s: NUL в значении", field)
	}
	return string(pt), nil
}

// ForApp — тот же ключ и операция для секретов маршрута приложения app (proxy.route.apply несёт маршруты всех
// приложений сервера). nil остаётся nil: Open тогда отказывает «нет ключа».
func (o *Opener) ForApp(app string) *Opener {
	if o == nil {
		return nil
	}
	c := *o
	c.App = app
	return &c
}

// routeAuth — пароль маршрута: логин и расшифрованный хеш bcrypt; без basic_auth — nil. Хеш не bcrypt — отказ:
// Caddy иначе принял бы строку без "$" как base64, а пустой пароль — ошибкой загрузки всего документа.
func routeAuth(r *agentv1.ProxyRoute, o *Opener) (*BasicAuthRec, error) {
	a := r.GetBasicAuth()
	if a == nil {
		return nil, nil
	}
	if !basicUserOK(a.GetUsername()) {
		return nil, errors.New("basic_auth: логин")
	}
	hash, err := o.Open(a.GetPasswordHash(), FieldBasicAuth)
	if err != nil {
		return nil, err
	}
	if !bcryptRe.MatchString(hash) {
		return nil, errors.New("basic_auth: хеш не bcrypt")
	}
	return &BasicAuthRec{Username: a.GetUsername(), Hash: hash}, nil
}

// HasBasicAuth — есть ли маршрут с паролем (ему нужен ключ секретов помощника).
func HasBasicAuth(routes []*agentv1.ProxyRoute) bool {
	for _, r := range routes {
		if r.GetBasicAuth() != nil {
			return true
		}
	}
	return false
}

// basicUserOK — логин Basic Auth: 1–64 символа UTF-8 без ":" (разделитель в заголовке), управляющих символов и
// фигурных скобок (Caddy подставляет в username заполнители вида {env.NAME}).
func basicUserOK(s string) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > 64 {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) || c == ':' || c == '{' || c == '}' {
			return false
		}
	}
	return true
}

// Env — окружение контейнера: открытые и секретные переменные «KEY=value», по имени.
func (o *Opener) Env(secret map[string]*agentv1.SealedSecret, plain map[string]string, prefix string) ([]string, []string, error) {
	var out, secrets []string
	for k, v := range plain {
		out = append(out, k+"="+v)
	}
	for k, s := range secret {
		v, err := o.Open(s, prefix+k)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, k+"="+v)
		secrets = append(secrets, v)
	}
	sort.Strings(out)
	return out, secrets, nil
}

// RegistryAuth — заголовок X-Registry-Auth (base64url JSON) и пароль для вырезки из вывода.
func (o *Opener) RegistryAuth(r *agentv1.RegistryAuth) (string, string, error) {
	if r == nil {
		return "", "", nil
	}
	pw, err := o.Open(r.GetPassword(), FieldRegistry)
	if err != nil {
		return "", "", err
	}
	raw, _ := json.Marshal(map[string]string{"username": r.GetUsername(), "password": pw, "serveraddress": r.GetServer()})
	return base64.URLEncoding.EncodeToString(raw), pw, nil
}
