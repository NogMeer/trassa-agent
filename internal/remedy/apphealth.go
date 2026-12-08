// SPDX-License-Identifier: AGPL-3.0-only

package remedy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
	"github.com/NogMeer/trassa-agent/internal/config"
)

// Здоровье приложений Trassa (E17-T26-R1): событие app.unhealthy (атрибуты app_id, state firing|resolved, reason).
// Состояние приложения — те же правила, что runtimeState панели (apps/api/src/modules/deploy/app-health.ts),
// общий набор — proto/testdata/app-health.json.
const (
	EventAppUnhealthy = "app.unhealthy"
	// UnhealthyTicks — сколько опросов подряд приложение должно быть нездоровым до firing (дребезг: проверка
	// здоровья Docker после перезапуска, короткий цикл restarting).
	UnhealthyTicks = 3
	// HealthyTicks — сколько опросов подряд здоровым до resolved.
	HealthyTicks = 2
	// MaxApps — предел отслеживаемых приложений.
	MaxApps = 200
	// FreshWindow — сколько после запуска работающий контейнер ещё «осваивается»: такой снимок не доказывает
	// здоровья. Иначе контейнер в цикле падений (живёт секунду, перезапуск раз в 10 с) изредка виден running —
	// и приложение мигало «здорово / нездорово».
	FreshWindow = 60 * time.Second
	// MaxFailing — сколько имён сломанных сервисов уходит в событии.
	MaxFailing = 20
)

// Состояния и причины (как RuntimeState и AppHealthReason панели).
const (
	AppHealthy   = "HEALTHY"
	AppStopped   = "STOPPED"
	AppUnhealthy = "UNHEALTHY"
	// AppDegraded — часть сервисов работает, часть сломана (compose): «частично работает», не «не отвечает».
	AppDegraded = "DEGRADED"
	// AppSettling — сломанного нет, но есть только что запущенный контейнер: снимок ничего не решает.
	AppSettling   = "SETTLING"
	ReasonCheck   = "HEALTHCHECK"
	ReasonRestart = "RESTARTING"
	ReasonMissing = "MISSING"
)

// AppContainer — что о контейнере приложения нужно для решения: State из Docker (running, restarting, exited…),
// State.Health.Status (healthy, unhealthy, starting или пусто без проверки), служба compose (метка trassa.service)
// и запущен ли он меньше FreshWindow назад.
type AppContainer struct {
	State   string `json:"state"`
	Health  string `json:"health"`
	Service string `json:"service,omitempty"`
	Fresh   bool   `json:"fresh,omitempty"`
}

func (c AppContainer) broken() bool {
	return c.State == "restarting" || c.State == "dead" || (c.State == "running" && c.Health == "unhealthy")
}

// AppState — состояние приложения по его контейнерам. Контейнеров нет — нездорово (MISSING). Сломанный контейнер
// (restarting или dead — RESTARTING, running с unhealthy — HEALTHCHECK): рядом есть устоявшийся работающий —
// DEGRADED, нет — UNHEALTHY. Все не running — STOPPED (остановили руками; события нет). Сломанного нет, но есть
// только что запущенный — SETTLING (снимок не решает). Завершившийся одноразовый сервис compose (миграции) рядом с
// работающими здоровья не портит.
func AppState(cs []AppContainer) (state, reason string) {
	if len(cs) == 0 {
		return AppUnhealthy, ReasonMissing
	}
	allDown, fresh, ok := true, false, false
	for _, c := range cs {
		switch {
		case c.State == "restarting" || c.State == "dead":
			reason = ReasonRestart
		case c.broken() && reason == "":
			reason = ReasonCheck
		}
		if c.State == "running" {
			allDown = false
			if !c.broken() {
				if c.Fresh {
					fresh = true
				} else {
					ok = true
				}
			}
		}
	}
	switch {
	case reason != "" && ok:
		return AppDegraded, reason
	case reason != "":
		return AppUnhealthy, reason
	case allDown:
		return AppStopped, ""
	case fresh:
		return AppSettling, ""
	}
	return AppHealthy, ""
}

// Failing — службы сломанных контейнеров (без повторов, по алфавиту, не больше MaxFailing); у контейнера без
// метки службы (одноконтейнерное приложение) имени нет.
func Failing(cs []AppContainer) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cs {
		if c.broken() && c.Service != "" && !seen[c.Service] {
			seen[c.Service] = true
			out = append(out, c.Service)
		}
	}
	sort.Strings(out)
	if len(out) > MaxFailing {
		out = out[:MaxFailing]
	}
	return out
}

type appWatch struct {
	firing    bool
	bad, good int
	reason    string
	// state — с каким состоянием (UNHEALTHY или DEGRADED) ушёл последний firing; failing — с какими службами.
	state, failing string
}

// step — дребезг для одного приложения: наблюдение state/reason → событие (или nil). firing — после
// UnhealthyTicks нездоровых (UNHEALTHY или DEGRADED) подряд, повторный firing — когда у сработавшего сменилось
// UNHEALTHY ↔ DEGRADED; resolved — после HealthyTicks здоровых подряд у сработавшего. SETTLING счётчиков не
// трогает: только что запущенный контейнер ни здоровья, ни поломки не доказывает. STOPPED счётчики сбрасывает и
// событий не даёт: остановку ведёт панель (deploy.control), сработавшее снимается там же.
func (w *appWatch) step(state, reason string) (ev string, evReason string) {
	switch state {
	case AppUnhealthy, AppDegraded:
		w.good = 0
		w.bad++
		w.reason = reason
		if w.firing && w.state != state {
			w.state = state
			return "firing", reason
		}
		if !w.firing && w.bad >= UnhealthyTicks {
			w.firing = true
			w.state = state
			return "firing", reason
		}
	case AppSettling: // ни здоровья, ни поломки: счёт как был
	case AppHealthy:
		w.bad = 0
		w.good++
		if w.firing && w.good >= HealthyTicks {
			w.firing = false
			w.state, w.failing = "", ""
			return "resolved", w.reason
		}
	default:
		w.bad, w.good = 0, 0
	}
	return "", ""
}

type appListed struct {
	ID     string            `json:"Id"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
}

type appInspected struct {
	State struct {
		StartedAt string `json:"StartedAt"`
		Health    *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
}

// Apps — события app.unhealthy по контейнерам с меткой trassa.app_id. Приложение, которого Docker больше не
// показывает, но которое агент видел, — MISSING (контейнеры удалены не через Trassa); снятое приложение панель
// не применяет (решения E17, часть 12, п. 2).
func (w *Watcher) Apps(ctx context.Context) []*agentv1.Event {
	if w.apps == nil {
		w.apps = map[string]*appWatch{}
	}
	f, _ := json.Marshal(map[string][]string{"label": {labelApp}})
	var cs []appListed
	if _, err := w.Env.docker(ctx, http.MethodGet, "/containers/json?all=1&filters="+url.QueryEscape(string(f)), &cs); err != nil {
		return nil // нет Docker или ответа — наблюдение пропускается, счётчики не меняются
	}
	byApp := map[string][]AppContainer{}
	for _, c := range cs {
		app := c.Labels[labelApp]
		if !config.IsUUID(app) {
			continue
		}
		app = strings.ToLower(app)
		ac := AppContainer{State: c.State, Service: c.Labels[labelService]}
		if c.State == "running" {
			var info appInspected
			if _, err := w.Env.docker(ctx, http.MethodGet, "/containers/"+url.PathEscape(c.ID)+"/json", &info); err != nil {
				return nil // неполная картина хуже пропуска: здоровье по половине контейнеров не решается
			}
			if info.State.Health != nil {
				ac.Health = info.State.Health.Status
			}
			if t, err := time.Parse(time.RFC3339Nano, info.State.StartedAt); err == nil {
				ac.Fresh = w.Env.now().Sub(t) < FreshWindow
			}
		}
		byApp[app] = append(byApp[app], ac)
	}
	ids := make([]string, 0, len(byApp)+len(w.apps))
	for id := range byApp {
		ids = append(ids, id)
	}
	for id := range w.apps {
		if _, ok := byApp[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	now := w.Env.now()
	var out []*agentv1.Event
	for _, id := range ids {
		st := w.apps[id]
		if st == nil {
			if len(w.apps) >= MaxApps {
				continue
			}
			st = &appWatch{}
			w.apps[id] = st
		}
		state, reason := AppState(byApp[id])
		ev, why := st.step(state, reason)
		failing := strings.Join(Failing(byApp[id]), ",")
		// Сработавшее с другим набором сломанных служб — тот же firing заново: панель покажет, что сломано сейчас.
		if ev == "" && st.firing && (state == AppUnhealthy || state == AppDegraded) && failing != st.failing {
			ev, why = "firing", reason
		}
		switch ev {
		case "firing":
			st.failing = failing
			sev, msg, partial := agentv1.EventSeverity_EVENT_SEVERITY_CRIT, "приложение нездорово", "0"
			if st.state == AppDegraded {
				sev, msg, partial = agentv1.EventSeverity_EVENT_SEVERITY_WARN, "приложение работает частично", "1"
			}
			out = append(out, event(EventAppUnhealthy, sev, now, msg,
				map[string]string{"app_id": id, "state": "firing", "reason": why, "partial": partial, "failing": failing}))
		case "resolved":
			out = append(out, event(EventAppUnhealthy, agentv1.EventSeverity_EVENT_SEVERITY_INFO, now, "приложение снова здорово",
				map[string]string{"app_id": id, "state": "resolved", "reason": why}))
		}
		// Пропавшее приложение после события больше не отслеживается (удалённое через Trassa даст одно событие
		// MISSING, панель его не применит).
		if _, ok := byApp[id]; !ok && st.firing {
			delete(w.apps, id)
		}
	}
	return out
}
