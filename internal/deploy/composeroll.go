// SPDX-License-Identifier: AGPL-3.0-only

package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"time"
)

// Выкат compose без простоя (решение E17-compose-from-git, «Выкат без простоя»): сервис с доменом, у которого
// изменилось описание, не пересоздаётся на месте, а поднимается рядом — второй контейнер на новом порту
// 127.0.0.1 (up --no-recreate --scale S=2), проходит проверку здоровья, прокси переключается на него, прежний
// контейнер после паузы на завершение запросов останавливается. Как у Railway, сервис, который пишет в том или
// папку сервера, так не выкатывается: два экземпляра одной базы на одних данных портят их — он пересоздаётся на
// месте (прокси ждёт его до upstreamRetry).

// rollDrainMax — дольше этого прежний контейнер не ждёт завершения запросов после переключения прокси.
const rollDrainMax = 30 * time.Second

// rollable — сервисы с маршрутом, которые можно выкатить рядом: были в прежнем документе, их описание (без портов)
// изменилось, не пишут в тома и папки сервера, не нужны другим сервисам (up зависимых пересоздал бы их на месте),
// без network_mode и работают ровно одним контейнером.
func (e *Env) rollable(ctx context.Context, app string, prev, cur []byte, routed map[string]int) ([]string, error) {
	if len(prev) == 0 || len(routed) == 0 {
		return nil, nil
	}
	var p, c struct {
		Services map[string]map[string]any `json:"services"`
	}
	if json.Unmarshal(prev, &p) != nil || json.Unmarshal(cur, &c) != nil {
		return nil, nil
	}
	needed := map[string]bool{}
	for _, s := range c.Services {
		if d, ok := s["depends_on"].(map[string]any); ok {
			for k := range d {
				needed[k] = true
			}
		}
	}
	running, err := e.serviceContainers(ctx, app)
	if err != nil {
		return nil, err
	}
	var out []string
	for svc := range routed {
		old, ok := p.Services[svc]
		now := c.Services[svc]
		if !ok || now == nil || needed[svc] || now["network_mode"] != nil || len(running[svc]) != 1 || writes(now) {
			continue
		}
		if jsonEqual(withoutPorts(old), withoutPorts(now)) {
			continue
		}
		out = append(out, svc)
	}
	sort.Strings(out)
	return out, nil
}

func withoutPorts(s map[string]any) map[string]any {
	out := make(map[string]any, len(s))
	for k, v := range s {
		if k != "ports" {
			out[k] = v
		}
	}
	return out
}

// writes — сервис монтирует том или папку сервера с записью (документ агента: длинная форма volumes).
func writes(s map[string]any) bool {
	vs, _ := s["volumes"].([]any)
	for _, v := range vs {
		m, _ := v.(map[string]any)
		if m == nil {
			return true
		}
		if t := m["type"]; t != "volume" && t != "bind" {
			continue
		}
		if ro, _ := m["read_only"].(bool); !ro {
			return true
		}
	}
	return false
}

// serviceContainers — работающие контейнеры приложения по сервисам.
func (e *Env) serviceContainers(ctx context.Context, app string) (map[string][]string, error) {
	cs, err := e.appContainers(ctx, app)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, c := range cs {
		if c.State == "running" && c.Labels[LabelService] != "" {
			out[c.Labels[LabelService]] = append(out[c.Labels[LabelService]], c.ID)
		}
	}
	return out, nil
}

// rollPorts — новые порты 127.0.0.1 сервисам, которые выкатываются рядом: прежний порт занят старым контейнером.
func (e *Env) rollPorts(ctx context.Context, roll []string, ports map[string]int) error {
	taken := map[int]bool{}
	for _, n := range ports {
		taken[n] = true
	}
	for _, svc := range roll {
		n, err := e.freePortExcept(ctx, taken)
		if err != nil {
			return err
		}
		ports[svc], taken[n] = n, true
	}
	return nil
}

// rollUp — запуск с выкатом рядом: сначала остальные сервисы (как обычный up, только они), затем второй экземпляр
// каждого сервиса из roll. Возвращает прежние контейнеры (их уберёт rollFinish) и новые (их уберёт откат).
func (e *Env) rollUp(ctx context.Context, spec *composeSpec, dir string, env []string, all, roll []string, wait string) (old, fresh []string, err error) {
	before, err := e.serviceContainers(ctx, spec.App)
	if err != nil {
		return nil, nil, err
	}
	in := map[string]bool{}
	for _, s := range roll {
		in[s] = true
		old = append(old, before[s]...)
	}
	var others []string
	for _, s := range all {
		if !in[s] {
			others = append(others, s)
		}
	}
	if len(others) > 0 {
		args := append([]string{"up", "-d", "--wait", "--wait-timeout", wait, "--no-build", "--pull", "never"}, others...)
		if _, err := e.compose(ctx, spec, dir, env, args...); err != nil {
			return old, nil, err
		}
	}
	args := []string{"up", "-d", "--wait", "--wait-timeout", wait, "--no-build", "--pull", "never", "--no-deps", "--no-recreate"}
	for _, s := range roll {
		args = append(args, "--scale", s+"=2")
	}
	_, upErr := e.compose(ctx, spec, dir, env, append(args, roll...)...)
	after, err := e.serviceContainers(ctx, spec.App)
	if err != nil {
		return old, nil, err
	}
	was := map[string]bool{}
	for _, id := range old {
		was[id] = true
	}
	for _, s := range roll {
		n := 0
		for _, id := range after[s] {
			if !was[id] {
				fresh, n = append(fresh, id), n+1
			}
		}
		if upErr == nil && n != 1 {
			upErr = fmt.Errorf("сервис %s: новых контейнеров %d, ожидался один", s, n)
		}
	}
	return old, fresh, upErr
}

// rollFinish — после переключения прокси: пауза на завершение запросов, остановка прежних контейнеров (с их
// stop_grace_period — SIGTERM, затем SIGKILL) и итоговый up, который для выкаченных рядом ничего не пересоздаёт.
func (e *Env) rollFinish(ctx context.Context, spec *composeSpec, dir string, env []string, old []string, drain uint32, wait string) error {
	d := time.Duration(drain) * time.Second
	if d > rollDrainMax {
		d = rollDrainMax
	}
	if d > 0 {
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	for _, id := range old {
		if err := e.stop(ctx, id, 30); err != nil {
			return err
		}
		if err := e.remove(ctx, id); err != nil {
			return err
		}
	}
	_, err := e.compose(ctx, spec, dir, env, "up", "-d", "--wait", "--wait-timeout", wait, "--no-build", "--pull", "never", "--remove-orphans")
	return err
}

// dropFresh — откат выката рядом: новые контейнеры убираются, прежние продолжают работать.
func (e *Env) dropFresh(ctx context.Context, fresh []string) {
	for _, id := range fresh {
		_ = e.remove(context.WithoutCancel(ctx), id)
	}
}

func waitArg(sec uint32) string { return strconv.Itoa(int(sec)) }

// docServices — имена сервисов документа агента по порядку.
func docServices(doc []byte) []string {
	var d struct {
		Services map[string]json.RawMessage `json:"services"`
	}
	_ = json.Unmarshal(doc, &d)
	out := make([]string, 0, len(d.Services))
	for k := range d.Services {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// tcpReady — новый экземпляр принимает соединения на своём порту 127.0.0.1: только тогда на него переключается
// прокси (у сервиса без healthcheck up --wait ждёт лишь запуска процесса).
func tcpReady(ctx context.Context, port int, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			_ = c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		t := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}
