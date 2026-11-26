// SPDX-License-Identifier: AGPL-3.0-only

package helper

import (
	"context"
	"errors"
	"fmt"
	"strings"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
	"github.com/NogMeer/trassa-agent/internal/certrenewal"
	"github.com/NogMeer/trassa-agent/internal/ops"
	"github.com/NogMeer/trassa-agent/internal/remedy"
	"github.com/NogMeer/trassa-agent/internal/rollback"
)

// CodeRemedyUnavailable — исправления E18 на этой сборке не настроены.
const CodeRemedyUnavailable = "REMEDY_UNAVAILABLE"

func (e *Executor) remedyHandlers() map[string]handler {
	return map[string]handler{
		ops.TypeServiceRestart: {apply: e.applyService(false), dry: e.dryService(false)},
		ops.TypeServiceStart:   {apply: e.applyService(true), dry: e.dryService(true)},
		ops.TypeDiskCleanup:    {apply: e.applyCleanup(false), dry: e.applyCleanup(true)},
		ops.TypeCertRenew:      {apply: e.applyCertRenew, dry: e.dryCertRenew},
		ops.TypeCertAutorenew:  {apply: e.applyAutorenew(false), dry: e.applyAutorenew(true)},
	}
}

func remedyCode(err error) string {
	for _, known := range append(append([]error{}, remedy.Codes...), certrenewal.Codes...) {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return CodeApplyFailed
}

func (e *Executor) remedyEnv(r *run) (*remedy.Env, *agentv1.OperationResult) {
	if e.Remedy == nil {
		return nil, r.failed(CodeRemedyUnavailable, "исправления на этом сервере недоступны")
	}
	return e.Remedy, nil
}

func serviceParams(r *run, start bool) *agentv1.ServiceRestartParams {
	if start {
		return r.body.GetParams().GetServiceStart()
	}
	return r.body.GetParams().GetServiceRestart()
}

func target(p *agentv1.ServiceRestartParams) string {
	if p.GetKind() == agentv1.ServiceTargetKind_SERVICE_TARGET_KIND_CONTAINER {
		return "контейнер " + p.GetContainer()
	}
	return p.GetUnit()
}

// applyService — service.restart (E10) и service.start (E18): итог — работает 60 секунд подряд тем же процессом.
func (e *Executor) applyService(start bool) func(context.Context, *run) *agentv1.OperationResult {
	return func(ctx context.Context, r *run) *agentv1.OperationResult {
		env, fail := e.remedyEnv(r)
		if fail != nil {
			return fail
		}
		p := serviceParams(r, start)
		out, err := env.Service(ctx, p, start)
		res := r.succeeded(target(p) + " работает")
		if err != nil {
			res = r.failed(remedyCode(err), err.Error())
		}
		if out != nil {
			res.Data = &agentv1.OperationResult_ServiceRestart{ServiceRestart: out}
		}
		return res
	}
}

// dryService — предпросмотр: состояние цели сейчас, без действий.
func (e *Executor) dryService(start bool) func(context.Context, *run) *agentv1.OperationResult {
	return func(ctx context.Context, r *run) *agentv1.OperationResult {
		env, fail := e.remedyEnv(r)
		if fail != nil {
			return fail
		}
		p := serviceParams(r, start)
		out, err := env.ServiceState(ctx, p)
		if err != nil {
			return r.failed(remedyCode(err), err.Error())
		}
		verb := "Перезапуск"
		if start {
			verb = "Запуск"
		}
		res := r.succeeded("")
		res.Preview = &agentv1.Preview{Summary: fmt.Sprintf("%s: %s (сейчас %s, перезапусков %d)", verb, target(p), out.GetState(), out.GetRestarts()),
			Notes: []string{"Проверка: цель работает 60 секунд подряд"}}
		res.Data = &agentv1.OperationResult_ServiceRestart{ServiceRestart: out}
		return res
	}
}

func (e *Executor) applyCleanup(dry bool) func(context.Context, *run) *agentv1.OperationResult {
	return func(ctx context.Context, r *run) *agentv1.OperationResult {
		env, fail := e.remedyEnv(r)
		if fail != nil {
			return fail
		}
		out, err := env.Cleanup(ctx, r.body.GetParams().GetDiskCleanup(), dry)
		var total uint64
		var notes []string
		for _, f := range out.GetFreed() {
			total += f.GetBytes()
			if f.GetError() != "" {
				notes = append(notes, strings.TrimPrefix(f.GetCategory().String(), "DISK_CLEANUP_CATEGORY_")+": "+f.GetError())
			}
		}
		var res *agentv1.OperationResult
		switch {
		case err != nil:
			code := CodeApplyFailed
			for _, n := range notes {
				if strings.Contains(n, remedy.ErrPackageBusy.Error()) && len(out.GetFreed()) == 1 {
					code = remedy.ErrPackageBusy.Error()
				}
			}
			res = r.failed(code, err.Error()+": "+strings.Join(notes, "; "))
		case dry:
			res = r.succeeded("")
			res.Preview = &agentv1.Preview{Summary: fmt.Sprintf("Освободится до %d байт", total), Notes: append(notes,
				"Тома Docker, образы приложений Trassa и файлы пользователя не удаляются")}
		default:
			res = r.succeeded(fmt.Sprintf("Освобождено %d байт", total))
			for _, n := range notes {
				r.log(agentv1.LogStream_LOG_STREAM_STDERR, n)
			}
		}
		res.Data = &agentv1.OperationResult_DiskCleanup{DiskCleanup: out}
		return res
	}
}

func acmeSh(p *agentv1.CertRenewParams) bool {
	return p.GetManager() == agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_ACME_SH
}

// renewalEnv — сведения о продлении; без них acme.sh и cert.autorenew недоступны.
func renewalEnv(env *remedy.Env) (*certrenewal.Env, error) {
	if env.Renewal == nil {
		return nil, fmt.Errorf("%w: определение продления на этой сборке недоступно", certrenewal.ErrUnsupported)
	}
	return env.Renewal, nil
}

// dryCertRenew — предпросмотр: чем выпущен, когда истекает; без продления.
func (e *Executor) dryCertRenew(_ context.Context, r *run) *agentv1.OperationResult {
	env, fail := e.remedyEnv(r)
	if fail != nil {
		return fail
	}
	p := r.body.GetParams().GetCertRenew()
	name := p.GetDomain()
	reload := ""
	if p.GetReloadWebServer() {
		reload = "; если сервер отдаёт прежний сертификат и nginx использует этот файл — nginx -t, затем systemctl reload nginx"
	}
	if acmeSh(p) {
		ren, err := renewalEnv(env)
		if err != nil {
			return r.failed(remedyCode(err), err.Error())
		}
		files, err := ren.AcmeFiles(name)
		if err != nil {
			return r.failed(remedyCode(err), err.Error())
		}
		na, issuer, err := ren.AcmeNotAfter(name)
		if err != nil {
			return r.failed(remedyCode(err), err.Error())
		}
		res := r.succeeded("")
		var fc []*agentv1.FileChange
		for _, f := range files {
			fc = append(fc, &agentv1.FileChange{Path: f, Kind: agentv1.FileChangeKind_FILE_CHANGE_KIND_MODIFY})
		}
		res.Preview = &agentv1.Preview{Summary: "Продление сертификата acme.sh " + name, Files: fc,
			Notes: []string{"/root/.acme.sh/acme.sh --renew -d " + name + "; копии, установленные --install-cert, обновит сам acme.sh" + reload}}
		res.Data = &agentv1.OperationResult_CertRenew{CertRenew: &agentv1.CertRenewResult{NotAfterBeforeMs: na.UnixMilli(), Issuer: issuer, Manager: "acme.sh"}}
		return res
	}
	conf, _, err := env.CertLineage(name)
	if err != nil {
		return r.failed(remedyCode(err), err.Error())
	}
	out, err := env.CertState(name)
	if err != nil {
		return r.failed(remedyCode(err), err.Error())
	}
	res := r.succeeded("")
	res.Preview = &agentv1.Preview{Summary: "Продление сертификата certbot " + name,
		Files: []*agentv1.FileChange{{Path: conf, Kind: agentv1.FileChangeKind_FILE_CHANGE_KIND_MODIFY}},
		Notes: []string{"certbot renew --cert-name " + name + " --non-interactive; хуки — из настроек certbot сервера" + reload}}
	res.Data = &agentv1.OperationResult_CertRenew{CertRenew: out}
	return res
}

// applyCertRenew — cert.renew с точкой отката CONFIG: certbot — файл продления и прежние ссылки live/<имя>/*,
// acme.sh — файлы сертификата в /root/.acme.sh/<домен>. После продления, если просили и сервер отдаёт прежний
// сертификат, — перечитывание nginx (nginx -t до reload); его неуспех не отменяет продление, он виден в итоге.
func (e *Executor) applyCertRenew(ctx context.Context, r *run) *agentv1.OperationResult {
	env, fail := e.remedyEnv(r)
	if fail != nil {
		return fail
	}
	p := r.body.GetParams().GetCertRenew()
	name := p.GetDomain()
	var (
		paths []string
		state rollback.State
		renew func() (*agentv1.CertRenewResult, error)
		files []string
	)
	if acmeSh(p) {
		ren, err := renewalEnv(env)
		if err != nil {
			return r.failed(remedyCode(err), err.Error())
		}
		if paths, err = ren.AcmeFiles(name); err != nil {
			return r.failed(remedyCode(err), err.Error())
		}
		renew = func() (*agentv1.CertRenewResult, error) { return ren.RenewAcme(ctx, name, r.system) }
		files = ren.AcmeReloadFiles(name)
	} else {
		conf, relink, err := env.CertLineage(name)
		if err != nil {
			return r.failed(remedyCode(err), err.Error())
		}
		paths, state = []string{conf}, rollback.State{Commands: relink}
		renew = func() (*agentv1.CertRenewResult, error) { return env.RenewCert(ctx, name) }
		files = certrenewal.CertbotFiles(name)
	}
	var out *agentv1.CertRenewResult
	res := e.runConfigChange(ctx, r, configChange{
		paths: paths, code: remedyCode, state: state,
		apply: func() error {
			var err error
			out, err = renew()
			return err
		},
		verify: func() error { return nil },
	})
	if out != nil && res.GetOutcome() == agentv1.OperationOutcome_OPERATION_OUTCOME_SUCCEEDED && p.GetReloadWebServer() && env.Renewal != nil {
		if !out.GetServedNew() && env.Served != nil {
			if c, err := env.Served(ctx, name); err == nil && c != nil && c.NotAfter.UnixMilli() == out.GetNotAfterMs() {
				out.ServedNew = true
			}
		}
		if out.GetServedNew() {
			out.ReloadNote = "сервер уже отдаёт новый сертификат — перезагрузка не нужна"
		} else {
			out.Reloaded, out.ReloadNote = env.Renewal.ReloadNginx(ctx, files, r.system)
		}
		r.system("%s", firstNonEmpty(out.GetReloadNote(), "nginx перечитал сертификат"))
	}
	if out != nil {
		res.Data = &agentv1.OperationResult_CertRenew{CertRenew: out}
	}
	return res
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// applyAutorenew — cert.autorenew (отката нет: таймер и cron включаются идемпотентно). Предпросмотр — что будет
// включено, без команд; применение — пробное продление certbot, затем включение.
func (e *Executor) applyAutorenew(dry bool) func(context.Context, *run) *agentv1.OperationResult {
	return func(ctx context.Context, r *run) *agentv1.OperationResult {
		env, fail := e.remedyEnv(r)
		if fail != nil {
			return fail
		}
		ren, err := renewalEnv(env)
		if err != nil {
			return r.failed(remedyCode(err), err.Error())
		}
		p := r.body.GetParams().GetCertAutorenew()
		if dry {
			sched, already, err := ren.AutorenewPlan(ctx, p)
			if err != nil {
				return r.failed(remedyCode(err), err.Error())
			}
			res := r.succeeded("")
			notes := []string{}
			summary := "Включить автопродление: " + sched
			if already {
				summary = "Автопродление уже включено: " + sched
			}
			if p.GetManager() == agentv1.CertRenewalManager_CERT_RENEWAL_MANAGER_CERTBOT {
				notes = append(notes, "Сначала certbot renew --dry-run --cert-name "+p.GetName()+": не пройдёт — ничего не меняется, ошибка будет в итоге")
			}
			var files []*agentv1.FileChange
			if sched == "/etc/cron.d/trassa-certbot" && !already {
				files = append(files, &agentv1.FileChange{Path: sched, Kind: agentv1.FileChangeKind_FILE_CHANGE_KIND_CREATE})
			}
			res.Preview = &agentv1.Preview{Summary: summary, Files: files, Notes: notes}
			res.Data = &agentv1.OperationResult_CertAutorenew{CertAutorenew: &agentv1.CertAutorenewResult{Manager: p.GetManager(), Scheduler: sched, AlreadyEnabled: already}}
			return res
		}
		out, err := ren.EnableAutorenew(ctx, p, r.system)
		var res *agentv1.OperationResult
		switch {
		case err != nil:
			res = r.failed(remedyCode(err), err.Error())
		case out.GetAlreadyEnabled():
			res = r.succeeded("Автопродление уже включено: " + out.GetScheduler())
		default:
			res = r.succeeded("Автопродление включено: " + out.GetScheduler())
		}
		res.Data = &agentv1.OperationResult_CertAutorenew{CertAutorenew: out}
		return res
	}
}
