// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
)

// fakeComposeState — compose, как его видит выкат: контейнер помнит описание сервиса, up пересоздаёт только
// изменившиеся (кроме --no-recreate), --scale S=N добавляет экземпляры, --remove-orphans убирает лишние сервисы.
func (f *deployFixture) fakeComposeState(t *testing.T, upErr func(args []string) error) (*[]string, map[string]string) {
	var log []string
	conf := map[string]string{} // контейнер → описание сервиса
	f.e.Exec = func(_ context.Context, _ []string, _ string, args ...string) ([]byte, error) {
		dir, verb, pos := "", "", []string{}
		flags := map[string]bool{}
		scale := map[string]int{}
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "--project-directory":
				dir, i = args[i+1], i+1
			case a == "--project-name" || a == "-f" || a == "--wait-timeout" || a == "--pull" || a == "--format":
				i++
			case a == "--scale":
				name, n, _ := strings.Cut(args[i+1], "=")
				var k int
				_, _ = fmt.Sscan(n, &k)
				scale[name], i = k, i+1
			case strings.HasPrefix(a, "--") || a == "-d":
				flags[a] = true
			case verb == "" && (a == "config" || a == "up" || a == "down"):
				verb = a
			case verb == "up":
				pos = append(pos, a)
			}
		}
		raw, err := os.ReadFile(filepath.Join(dir, composeFile))
		if err != nil {
			return nil, err
		}
		if verb == "config" {
			return raw, nil
		}
		if verb != "up" {
			return nil, nil
		}
		for i, a := range args {
			if a == "up" {
				log = append(log, strings.Join(args[i:], " "))
				break
			}
		}
		if upErr != nil {
			if err := upErr(args); err != nil {
				return nil, err
			}
		}
		var doc struct {
			Services map[string]map[string]any `json:"services"`
		}
		_ = json.Unmarshal(raw, &doc)
		targets := pos
		if len(targets) == 0 {
			for k := range doc.Services {
				targets = append(targets, k)
			}
		}
		f.d.mu.Lock()
		defer f.d.mu.Unlock()
		for _, name := range targets {
			svc := doc.Services[name]
			b, _ := json.Marshal(svc)
			var mine []*fakeContainer
			for _, c := range f.d.containers {
				if c.Labels[LabelService] == name && c.State == "running" {
					mine = append(mine, c)
				}
			}
			want := 1
			if n, ok := scale[name]; ok {
				want = n
			}
			if !flags["--no-recreate"] {
				for _, c := range mine {
					if conf[c.ID] != string(b) {
						log = append(log, "пересоздан "+name)
						f.d.drop(c)
						mine = nil
					}
				}
			}
			for len(mine) < want {
				c, err := f.d.start(name, svc)
				if err != nil {
					return nil, err
				}
				conf[c.ID] = string(b)
				mine = append(mine, c)
			}
		}
		if flags["--remove-orphans"] {
			for _, c := range f.d.containers {
				if _, ok := doc.Services[c.Labels[LabelService]]; !ok && c.Labels[LabelApp] != "" {
					f.d.drop(c)
				}
			}
		}
		return nil, nil
	}
	return &log, conf
}

// start — контейнер сервиса из документа: слушает свой порт 127.0.0.1 (как опубликованный порт Docker).
func (fd *fakeDocker) start(name string, svc map[string]any) (*fakeContainer, error) {
	labels := map[string]string{}
	for k, v := range svc["labels"].(map[string]any) {
		labels[k] = v.(string)
	}
	fd.n++
	c := &fakeContainer{ID: fmt.Sprintf("c%d", fd.n), Name: name, Image: svc["image"].(string), State: "running", Labels: labels}
	if ps, ok := svc["ports"].([]any); ok {
		c.Port = ps[0].(map[string]any)["published"].(string)
		l, err := net.Listen("tcp", "127.0.0.1:"+c.Port)
		if err != nil {
			return nil, err
		}
		c.srv = &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
		go func() { _ = c.srv.Serve(l) }()
	}
	fd.containers[c.ID] = c
	return c, nil
}

func (fd *fakeDocker) drop(c *fakeContainer) {
	if c.srv != nil {
		_ = c.srv.Close()
	}
	delete(fd.containers, c.ID)
}

const rollDoc = `{"services":{
 "web":{"image":"registry.example.com/team/web@sha256:%s","environment":{"MODE":"%s"},"depends_on":{"db":{"condition":"service_started"}}},
 "db":{"image":"docker.io/library/postgres@sha256:` + "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" + `",
  "volumes":[{"type":"volume","source":"pg","target":"/var/lib/postgresql/data"}]}},
 "volumes":{"pg":null}}`

func (f *deployFixture) rollRelease(t *testing.T, rel, digestChar, mode string) *agentv1.DeployReleaseParams {
	p := f.composeRelease(t, fmt.Sprintf(rollDoc, strings.Repeat(digestChar, 64), mode))
	p.ReleaseId, p.Healthcheck.Path = rel, ""
	return p
}

// Выкат без простоя: изменившийся сервис с доменом поднимается рядом на новом порту, прокси переключается на него,
// прежний останавливается; база (пишет в том) не пересоздаётся, раз её описание не менялось.
func TestComposeRollingNoDowntime(t *testing.T) {
	f := newDeployFixture(t)
	log, _ := f.fakeComposeState(t, nil)
	run := func(p *agentv1.DeployReleaseParams) (*agentv1.DeployReleaseResult, bool, error) {
		return f.e.Release(context.Background(), ReleaseJob{Params: p, Open: &Opener{Key: f.key, Body: f.body, App: app1}})
	}
	if _, _, err := run(f.rollRelease(t, rel1, "d", "a")); err != nil {
		t.Fatal(err)
	}
	st, _ := f.e.LoadProxy()
	dial1 := st.Apps[app1][0].Dial
	db := f.d.running(app1)
	var dbID, web1 string
	for _, c := range db {
		if c.Labels[LabelService] == "db" {
			dbID = c.ID
		} else {
			web1 = c.ID
		}
	}

	*log = nil
	res, rolled, err := run(f.rollRelease(t, rel2, "f", "b"))
	if err != nil || rolled {
		t.Fatalf("второй релиз: %v %v", err, rolled)
	}
	if res.GetPreviousReleaseId() != rel1 {
		t.Errorf("прежний релиз %q", res.GetPreviousReleaseId())
	}
	joined := strings.Join(*log, "\n")
	if strings.Contains(joined, "пересоздан") || !strings.Contains(joined, "--scale web=2") {
		t.Fatalf("выкат не рядом:\n%s", joined)
	}
	st, _ = f.e.LoadProxy()
	if st.Apps[app1][0].Dial == dial1 {
		t.Fatal("прокси не переключён на новый экземпляр")
	}
	var webs []string
	dbKept := false
	for _, c := range f.d.running(app1) {
		switch c.Labels[LabelService] {
		case "web":
			webs = append(webs, c.ID)
		case "db":
			dbKept = c.ID == dbID
		}
	}
	if len(webs) != 1 || webs[0] == web1 || !dbKept {
		t.Fatalf("web %v (был %s), база сохранена %v", webs, web1, dbKept)
	}
	if _, err := net.Dial("tcp", st.Apps[app1][0].Dial); err != nil {
		t.Fatalf("новый экземпляр не слушает: %v", err)
	}

	// Новый экземпляр не встал — он убирается, прежний работает, прокси не трогался.
	f.fakeComposeState(t, func(args []string) error {
		if strings.Contains(strings.Join(args, " "), "--scale") {
			return errors.New("container web-3 is unhealthy")
		}
		return nil
	})
	dial2 := st.Apps[app1][0].Dial
	_, rolled, err = run(f.rollRelease(t, "01a1f4b6-f2f2-7e66-85b4-8ff5645600b3", "c", "c"))
	if err == nil || !rolled {
		t.Fatalf("сбой нового экземпляра: %v %v", err, rolled)
	}
	if st, _ := f.e.LoadProxy(); st.Apps[app1][0].Dial != dial2 {
		t.Fatal("прокси переключён при сбое")
	}
	n := 0
	for _, c := range f.d.running(app1) {
		if c.Labels[LabelService] == "web" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("экземпляров web после сбоя: %d", n)
	}
}

// Сервис, пишущий в том, не выкатывается рядом — два экземпляра на одних данных их портят.
func TestComposeRollableRules(t *testing.T) {
	f := newDeployFixture(t)
	f.fakeComposeState(t, nil)
	doc := func(mode string, ro bool) []byte {
		return []byte(fmt.Sprintf(`{"services":{"web":{"image":"x","environment":{"M":"%s"},"volumes":[{"type":"volume","source":"u","target":"/u","read_only":%v}],"labels":{"trassa.app_id":"%s","trassa.service":"web"}}}}`, mode, ro, app1))
	}
	f.d.mu.Lock()
	if _, err := f.d.start("web", map[string]any{"image": "x", "labels": map[string]any{LabelApp: app1, LabelService: "web"}}); err != nil {
		t.Fatal(err)
	}
	f.d.mu.Unlock()
	routed := map[string]int{"web": 20001}
	if r, _ := f.e.rollable(context.Background(), app1, doc("a", false), doc("b", false), routed); len(r) != 0 {
		t.Errorf("с записью в том: %v", r)
	}
	if r, _ := f.e.rollable(context.Background(), app1, doc("a", true), doc("b", true), routed); len(r) != 1 {
		t.Errorf("том только для чтения: %v", r)
	}
	if r, _ := f.e.rollable(context.Background(), app1, doc("a", true), doc("a", true), routed); len(r) != 0 {
		t.Errorf("без изменений: %v", r)
	}
	if r, _ := f.e.rollable(context.Background(), app1, nil, doc("b", true), routed); len(r) != 0 {
		t.Errorf("первый релиз: %v", r)
	}
}
