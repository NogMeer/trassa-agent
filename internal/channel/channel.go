// SPDX-License-Identifier: AGPL-3.0-only

// Package channel — канал агента со шлюзом (E05-T11): WSS, рукопожатие, пульс, доставка итогов с квитанциями,
// переподключение с разбросом.
//
// Агент — посредник без прав: операции и подтверждения он передаёт помощнику как есть (помощник проверяет всё
// сам), подпись проверяет заранее лишь затем, чтобы не будить помощника мусором. Итоги лежат у помощника на диске,
// пока шлюз не пришлёт InboundAck, поэтому обрыв связи или перезапуск агента итог не теряет.
package channel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"google.golang.org/protobuf/proto"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
	"github.com/NogMeer/trassa-agent/internal/backup"
	"github.com/NogMeer/trassa-agent/internal/config"
	"github.com/NogMeer/trassa-agent/internal/deploy"
	"github.com/NogMeer/trassa-agent/internal/fsutil"
	"github.com/NogMeer/trassa-agent/internal/identity"
	"github.com/NogMeer/trassa-agent/internal/logs"
	"github.com/NogMeer/trassa-agent/internal/metrics"
	"github.com/NogMeer/trassa-agent/internal/ops"
	"github.com/NogMeer/trassa-agent/internal/queue"
	"github.com/NogMeer/trassa-agent/internal/update"
	"github.com/NogMeer/trassa-agent/internal/verify"
	"github.com/NogMeer/trassa-agent/internal/vpnprobe"
)

// Пределы канала (04, раздел 5 E05).
const (
	MaxMessage       = 1 << 20
	HandshakeTimeout = 10 * time.Second
	DefaultHeartbeat = 20 * time.Second
	writeTimeout     = 10 * time.Second
	// stableAfter — сессия дольше этого сбрасывает счётчик задержек.
	stableAfter = 60 * time.Second
	// keepaliveMisses — столько пульсов подряд без pong шлюза — канал мёртв: агент рвёт его и переподключается.
	keepaliveMisses = 3
)

// Helper — помощник глазами агента (helperrpc.Client).
type Helper interface {
	Hello(ctx context.Context) (string, []string, error)
	Execute(ctx context.Context, signed []byte, onAck func(bool, string), onProgress func([]byte)) ([]byte, error)
	Confirm(ctx context.Context, signed []byte) ([]byte, error)
	Reports(ctx context.Context) ([][]byte, error)
	Reported(ctx context.Context, operationID string, outcome int32) error
	Running(ctx context.Context) ([]string, error)
}

// Config — настройки агента.
type Config struct {
	GatewayURL string
	ServerID   string
	Identity   *identity.Identity
	PanelKeys  []verify.PanelKey
	Helper     Helper
	Version    string
	OS         string
	OSVersion  string
	Arch       string
	HTTPClient *http.Client
	Log        *slog.Logger
	Backoff    Backoff
	Now        func() time.Time
	// UpdateDir — куда скачивать выпуск для agent.update (/var/lib/trassa/agent/update).
	UpdateDir string
	// Metrics — пачки метрик для отправки (E08); nil — метрики не отправляются.
	Metrics *metrics.Buffer
	// Events — события локальных порогов (E08-T12); nil — не отправляются.
	Events *queue.Queue[*agentv1.Event]
	// Logs — пачки журналов на диске (E08-T15); nil — не отправляются.
	Logs *logs.Spool
	// Local — операции, которые исполняет сам агент (net.check); nil — все операции идут помощнику.
	Local *Local
	// Reload — адрес шлюза и ключи панели из записи о регистрации; вызывается перед каждым подключением (после
	// agent.rebind запись меняет помощник, после возврата — возвращает). nil — GatewayURL и PanelKeys неизменны.
	Reload func() (string, []verify.PanelKey, error)
	// Rebind — состояние перевода у помощника (E24-T20); nil — перевода не бывает.
	Rebind RebindHelper
}

// RebindHelper — перевод в другую панель глазами агента (helperrpc.Client).
type RebindHelper interface {
	RebindState(ctx context.Context) ([]byte, error)
	RebindFail(ctx context.Context, operationID string, failure int32, detail string, now bool) error
}

var (
	// ErrRevoked — шлюз сообщил, что ключ отозван: агент больше не подключается.
	ErrRevoked = errors.New("agent revoked")
	errClosed  = errors.New("шлюз закрыл соединение")
)

// Agent — канал.
type Agent struct {
	cfg Config
	ob  *outbox
	// Sessions — число успешных рукопожатий (для тестов и журнала).
	mu       sync.Mutex
	sessions int
	opWG     sync.WaitGroup
	// cur — соединение текущего сеанса шлюза (кадры терминала); terms — открытые терминалы (E16).
	cur   *conn
	terms map[string]*termBridge
	// gw, keys — действующие адрес шлюза и ключи панели (Reload перед сеансом).
	gw   string
	keys []verify.PanelKey
	// kick — завершить сеанс и сразу подключиться заново (перевод применён).
	kick chan struct{}
	// rebindFails — неудачных подключений к новой панели подряд; pendingRebind — перевод ждёт подтверждения на
	// текущем адресе (только горутина Run).
	rebindFails   int
	pendingRebind *pendingRebind
}

var errRebindSwitch = errors.New("перевод в другую панель: переподключение")

// New создаёт агента.
func New(cfg Config) *Agent {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Backoff.Base == 0 {
		cfg.Backoff = DefaultBackoff()
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{}
	}
	return &Agent{cfg: cfg, ob: newOutbox(), gw: cfg.GatewayURL, keys: cfg.PanelKeys, kick: make(chan struct{}, 1)}
}

func (a *Agent) panelKeys() []verify.PanelKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keys
}

func (a *Agent) gateway() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.gw
}

// Sessions — сколько раз рукопожатие прошло.
func (a *Agent) Sessions() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions
}

// Run держит канал до отмены ctx или отзыва ключа.
func (a *Agent) Run(ctx context.Context) error {
	defer a.opWG.Wait()
	attempt := 0
	for {
		start := a.cfg.Now()
		err := a.session(ctx)
		if errors.Is(err, errRebindSwitch) || errors.Is(err, errRebindReturn) {
			attempt = 0
			continue
		}
		if errors.Is(err, ErrRevoked) {
			a.cfg.Log.Error("агент отозван панелью: подключений больше не будет")
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		if a.cfg.Now().Sub(start) >= stableAfter {
			attempt = 0
		}
		d := a.cfg.Backoff.Delay(attempt)
		attempt++
		if a.pendingRebind != nil && d > RebindRetry {
			// Перевод ждёт: три попытки к новой панели — за полминуты, а не по общему росту задержки.
			d = RebindRetry
		}
		a.cfg.Log.Warn("канал оборван, переподключение", "err", err, "delay", d.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(d):
		}
	}
}

// conn — одно соединение.
type conn struct {
	a    *Agent
	ws   *websocket.Conn
	mu   sync.Mutex
	seq  uint64
	sent map[uint64]string // seq кадра итога → operation_id
	// tracked — seq кадра из очереди с квитанциями (метрики, события) → очередь и номер элемента.
	tracked map[uint64]trackedFrame
	// skewMs — поправка часов агента к часам шлюза из Welcome: время пачки метрик в часах шлюза (E08).
	skewMs int64
	// bulk — общий темп кадров очередей (метрики, события, журналы): ниже предела шлюза.
	bulk *pacer
}

// trackedFrame — кадр, доставку которого отмечает InboundAck: ack вызывается с номером элемента очереди.
type trackedFrame struct {
	ack func(id uint64)
	id  uint64
}

func (c *conn) send(ctx context.Context, m *agentv1.AgentMessage) (uint64, error) {
	return c.sendTracked(ctx, m, nil)
}

// sendTracked отправляет кадр; tf ≠ nil — кадр несёт элемент очереди с квитанцией. Номер кадра запоминается под
// тем же замком, что и запись: InboundAck на него не обгонит отметку.
func (c *conn) sendTracked(ctx context.Context, m *agentv1.AgentMessage, tf *trackedFrame) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	m.Seq = c.seq
	raw, err := proto.Marshal(m)
	if err != nil {
		return 0, err
	}
	if len(raw) > MaxMessage {
		return 0, fmt.Errorf("кадр %d байт больше предела", len(raw))
	}
	wctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	if err := c.ws.Write(wctx, websocket.MessageBinary, raw); err != nil {
		return 0, err
	}
	if r := m.GetOperationResult(); r != nil {
		c.sent[c.seq] = r.GetOperationId()
	}
	if tf != nil {
		c.tracked[c.seq] = *tf
	}
	return c.seq, nil
}

func (c *conn) read(ctx context.Context) (*agentv1.GatewayMessage, error) {
	typ, raw, err := c.ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageBinary {
		return nil, errors.New("текстовый кадр")
	}
	var m agentv1.GatewayMessage
	if err := proto.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("кадр не разобран: %w", err)
	}
	return &m, nil
}

func closeErr(cl *agentv1.Close) error {
	switch cl.GetReason() {
	case agentv1.CloseReason_CLOSE_REASON_REVOKED:
		return ErrRevoked
	case agentv1.CloseReason_CLOSE_REASON_DUPLICATE:
		return fmt.Errorf("%w: похоже, сервер скопирован вместе с ключом агента: переустановите агент на копии", errClosed)
	default:
		return &closeError{fmt.Errorf("%w: %v %s", errClosed, cl.GetReason(), cl.GetMessage())}
	}
}

// closeError — шлюз закрыл соединение кадром Close (не обрыв сети).
type closeError struct{ err error }

func (e *closeError) Error() string { return e.err.Error() }
func (e *closeError) Unwrap() error { return e.err }

func (a *Agent) session(ctx context.Context) error {
	a.reload(ctx)
	gw := a.gateway()
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	ws, resp, err := websocket.Dial(dctx, gw, &websocket.DialOptions{
		HTTPClient: a.cfg.HTTPClient,
		HTTPHeader: http.Header{"User-Agent": {"trassa-agent/" + a.cfg.Version}},
	})
	cancel()
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			if a.pendingRebind != nil {
				return a.rebindFailed(ctx, agentv1.RebindFailure_REBIND_FAILURE_HANDSHAKE_REJECTED, "HTTP 403", true)
			}
			// 403 AGENT_REVOKED при подключении (раздел 5).
			return fmt.Errorf("%w (HTTP 403)", ErrRevoked)
		}
		if a.pendingRebind != nil {
			return a.rebindDialFailed(ctx, err)
		}
		return err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(MaxMessage)
	c := &conn{a: a, ws: ws, sent: map[uint64]string{}, tracked: map[uint64]trackedFrame{},
		bulk: newPacer(bulkFrames, bulkWindow)}
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()

	hb, err := a.handshake(sctx, c)
	if err != nil {
		if a.pendingRebind != nil {
			var cl *closeError
			if errors.As(err, &cl) || errors.Is(err, ErrRevoked) {
				return a.rebindFailed(ctx, agentv1.RebindFailure_REBIND_FAILURE_HANDSHAKE_REJECTED, err.Error(), true)
			}
			return a.rebindDialFailed(ctx, err)
		}
		return err
	}
	a.rebindFails = 0
	a.mu.Lock()
	a.sessions++
	a.mu.Unlock()
	a.cfg.Log.Info("канал установлен", "heartbeat", hb)

	// Итоги, которые шлюз ещё не подтвердил: из прошлых сессий и автооткаты без связи. Пока новая панель не
	// подтвердила перевод, итоги прежней ей не отдаются: они уйдут прежней после возврата или пропадут после
	// подтверждения (у новой панели этих операций нет).
	if a.pendingRebind != nil {
		// пропуск
	} else if reps, err := a.cfg.Helper.Reports(sctx); err != nil {
		a.cfg.Log.Warn("помощник: итоги не получены", "err", err)
	} else {
		for _, raw := range reps {
			a.ob.add(raw)
		}
	}
	for _, r := range a.ob.pending() {
		if a.pendingRebind != nil {
			break
		}
		if _, err := c.send(sctx, &agentv1.AgentMessage{Payload: &agentv1.AgentMessage_OperationResult{OperationResult: r}}); err != nil {
			return err
		}
	}

	a.setConn(c)
	defer func() {
		a.mu.Lock()
		if a.cur == c {
			a.cur = nil
		}
		a.mu.Unlock()
	}()
	errc := make(chan error, 5)
	go func() { errc <- a.heartbeat(sctx, c, hb) }()
	go func() { errc <- a.keepalive(sctx, c, hb) }()
	go func() { errc <- a.readLoop(sctx, c) }()
	if a.cfg.Metrics != nil {
		go func() {
			errc <- sendQueue(sctx, c, a.cfg.Metrics, func(b *agentv1.MetricsBatch) *agentv1.AgentMessage {
				b = proto.CloneOf(b)
				b.CollectedAtMs += c.skewMs
				return &agentv1.AgentMessage{Payload: &agentv1.AgentMessage_Metrics{Metrics: b}}
			})
		}()
	}
	if a.cfg.Logs != nil {
		go func() { errc <- a.sendLogs(sctx, c) }()
	}
	if a.cfg.Events != nil {
		go func() {
			errc <- sendQueue(sctx, c, a.cfg.Events, func(e *agentv1.Event) *agentv1.AgentMessage {
				e = proto.CloneOf(e)
				e.AtMs += c.skewMs
				return &agentv1.AgentMessage{Payload: &agentv1.AgentMessage_Event{Event: e}}
			})
		}()
	}
	watch := time.NewTicker(RebindPoll)
	defer watch.Stop()
wait:
	for {
		select {
		case err = <-errc:
			break wait
		case <-a.kick:
			err = errRebindSwitch
			break wait
		case <-watch.C:
			if werr := a.rebindWatch(sctx); werr != nil {
				err = werr
				break wait
			}
		}
	}
	scancel()
	// Новая панель закрыла соединение после рукопожатия (в том числе «отозван»): это отказ в переводе, а не отзыв
	// агента прежней панелью.
	var cl *closeError
	if a.pendingRebind != nil && (errors.As(err, &cl) || errors.Is(err, ErrRevoked)) {
		return a.rebindFailed(ctx, agentv1.RebindFailure_REBIND_FAILURE_HANDSHAKE_REJECTED, err.Error(), true)
	}
	if err == nil {
		err = errClosed
	}
	return err
}

func (a *Agent) handshake(ctx context.Context, c *conn) (time.Duration, error) {
	hctx, cancel := context.WithTimeout(ctx, HandshakeTimeout)
	defer cancel()
	m, err := c.read(hctx)
	if err != nil {
		return 0, fmt.Errorf("ждали Challenge: %w", err)
	}
	if cl := m.GetClose(); cl != nil {
		return 0, closeErr(cl)
	}
	ch := m.GetChallenge()
	if ch == nil {
		return 0, errors.New("первый кадр шлюза не Challenge")
	}
	supported := false
	for _, v := range ch.GetProtocolVersions() {
		if v == agentv1.ProtocolVersion_PROTOCOL_VERSION_1 {
			supported = true
		}
	}
	if !supported {
		return 0, errors.New("шлюз не поддерживает протокол 1")
	}
	sig, err := a.cfg.Identity.SignChallenge(ch.GetNonce(), a.cfg.ServerID)
	if err != nil {
		return 0, err
	}
	helperVersion, caps, herr := a.cfg.Helper.Hello(hctx)
	if herr != nil {
		// Без помощника агент всё равно выходит на связь: панель увидит пустой список типов и пустую версию.
		a.cfg.Log.Warn("помощник недоступен", "err", herr)
	}
	if a.cfg.Local != nil && a.cfg.Local.Checker != nil {
		caps = append(append([]string{}, caps...), a.cfg.Local.Checker.Catalog.Types()...)
	}
	// Ключ шифрования секретов помощника (E13): панель шифрует на него пароли и ключи хранилищ.
	var encPub []byte
	var encID string
	if k, ok := a.cfg.Helper.(interface{ EncryptionKey() ([]byte, string) }); ok && herr == nil {
		encPub, encID = k.EncryptionKey()
	}
	if _, err := c.send(hctx, &agentv1.AgentMessage{Payload: &agentv1.AgentMessage_Hello{Hello: &agentv1.Hello{
		ServerId: a.cfg.ServerID, Signature: sig, ProtocolVersion: agentv1.ProtocolVersion_PROTOCOL_VERSION_1,
		AgentVersion: a.cfg.Version, HelperVersion: helperVersion, Capabilities: caps,
		Os: a.cfg.OS, OsVersion: a.cfg.OSVersion, Arch: a.cfg.Arch, AgentTimeMs: a.cfg.Now().UnixMilli(),
		EncryptionPublicKey: encPub, EncryptionKeyId: encID, RebindOperationId: a.rebindOperationID(),
	}}}); err != nil {
		return 0, err
	}
	m, err = c.read(hctx)
	if err != nil {
		return 0, fmt.Errorf("ждали Welcome: %w", err)
	}
	if cl := m.GetClose(); cl != nil {
		return 0, closeErr(cl)
	}
	w := m.GetWelcome()
	if w == nil || w.GetProtocolVersion() != agentv1.ProtocolVersion_PROTOCOL_VERSION_1 {
		return 0, errors.New("ждали Welcome с протоколом 1")
	}
	if gt := w.GetGatewayTimeMs(); gt > 0 {
		c.skewMs = gt - a.cfg.Now().UnixMilli()
	}
	hb := time.Duration(w.GetHeartbeatSec()) * time.Second
	if hb <= 0 || hb > 5*time.Minute {
		hb = DefaultHeartbeat
	}
	return hb, nil
}

func (a *Agent) heartbeat(ctx context.Context, c *conn, every time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		running, err := a.cfg.Helper.Running(ctx)
		if err != nil {
			running = nil
		}
		if _, err := c.send(ctx, &agentv1.AgentMessage{Payload: &agentv1.AgentMessage_Heartbeat{Heartbeat: &agentv1.Heartbeat{
			AgentTimeMs: a.cfg.Now().UnixMilli(), RunningOperationIds: running,
		}}}); err != nil {
			return err
		}
	}
}

// keepalive — ping шлюзу на каждом пульсе; pong не пришёл за keepaliveMisses пульсов — канал полуоткрыт (шлюз не
// читает, путь теряет пакеты, кадры стоят в буфере ядра за большими): ошибка рвёт сессию, Run переподключается.
// Запись в такой канал ошибки не даёт, поэтому одного пульса мало. Pong читает readLoop (websocket.Conn.Read).
func (a *Agent) keepalive(ctx context.Context, c *conn, every time.Duration) error {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(ctx, keepaliveMisses*every)
		err := c.ws.Ping(pctx)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("шлюз не отвечает %s: %w", keepaliveMisses*every, err)
		}
	}
}

func (a *Agent) readLoop(ctx context.Context, c *conn) error {
	for {
		m, err := c.read(ctx)
		if err != nil {
			return err
		}
		switch p := m.GetPayload().(type) {
		case *agentv1.GatewayMessage_Operation:
			raw, err := proto.Marshal(p.Operation)
			if err != nil {
				continue
			}
			a.opWG.Add(1)
			go func() {
				defer a.opWG.Done()
				a.operation(ctx, c, p.Operation, raw)
			}()
		case *agentv1.GatewayMessage_Confirm:
			raw, err := proto.Marshal(p.Confirm)
			if err != nil {
				continue
			}
			a.opWG.Add(1)
			go func() {
				defer a.opWG.Done()
				a.confirm(ctx, c, raw)
			}()
		case *agentv1.GatewayMessage_InboundAck:
			a.inboundAck(ctx, c, p.InboundAck.GetSeq())
		case *agentv1.GatewayMessage_Terminal:
			a.terminalFrame(ctx, p.Terminal)
		case *agentv1.GatewayMessage_TerminalRenew:
			r := p.TerminalRenew
			go a.terminalRenew(context.WithoutCancel(ctx), r)
		case *agentv1.GatewayMessage_Cancel:
			// Отмена релиза или сборки (E17): подпись, сроки и шаг проверяет помощник.
			r := p.Cancel
			a.opWG.Add(1)
			go func() {
				defer a.opWG.Done()
				a.cancelOperation(ctx, c, r)
			}()
		case *agentv1.GatewayMessage_Close:
			return closeErr(p.Close)
		case *agentv1.GatewayMessage_Subscribe, *agentv1.GatewayMessage_Unsubscribe:
			// Потоки журналов — E08.
			a.cfg.Log.Debug("подписка пока не поддерживается")
		default:
			return fmt.Errorf("неожиданный кадр шлюза %T", p)
		}
	}
}

// operation передаёт операцию помощнику. Выполнение не привязано к соединению: обрыв связи не прерывает
// операцию, итог уйдёт в следующей сессии.
func (a *Agent) operation(sctx context.Context, c *conn, so *agentv1.SignedOperation, raw []byte) {
	var body agentv1.OperationBody
	_ = proto.Unmarshal(so.GetBody(), &body) // только ради operation_id в ответе; решает помощник
	opID := body.GetOperationId()
	ack := func(accepted bool, code string) {
		_, _ = c.send(sctx, &agentv1.AgentMessage{Payload: &agentv1.AgentMessage_OperationAck{OperationAck: &agentv1.OperationAck{
			OperationId: opID, Accepted: accepted, RejectCode: code,
		}}})
	}
	if err := verify.Signature(a.panelKeys(), so.GetKeyId(), verify.ContextOperation, so.GetBody(), so.GetSignature()); err != nil {
		a.cfg.Log.Warn("операция с неверной подписью", "op", opID)
		ack(false, ops.CodeSignatureInvalid)
		return
	}
	if a.cfg.Local.handles(body.GetType()) {
		a.localOperation(sctx, c, raw, opID, ack)
		return
	}
	// Операция живёт дольше соединения: контекст агента, а не сессии.
	if body.GetType() == ops.TypeAgentUpdate && !body.GetDryRun() {
		if dir := a.stageUpdate(context.WithoutCancel(sctx), &body); dir != "" {
			defer os.RemoveAll(dir)
		}
	}
	stageTools := body.GetType() == ops.TypeBackupInit || body.GetType() == ops.TypeBackupTargetEnsure ||
		(body.GetType() == ops.TypeBackupRestore && body.GetParams().GetBackupRestore().GetRestic() != nil) ||
		body.GetType() == ops.TypeDockerEnsure || body.GetType() == ops.TypeProxyEnsure ||
		(body.GetType() == ops.TypeDeployBuild && body.GetParams().GetDeployBuild().GetRailpack() != nil) ||
		body.GetType() == ops.TypeVpnProbeEnsure
	if stageTools && !body.GetDryRun() {
		if dir := a.stageBackupTools(context.WithoutCancel(sctx), &body); dir != "" {
			defer os.RemoveAll(dir)
		}
	}
	progress := func(p []byte) {
		var pr agentv1.OperationProgress
		if proto.Unmarshal(p, &pr) == nil {
			_, _ = c.send(sctx, &agentv1.AgentMessage{Payload: &agentv1.AgentMessage_OperationProgress{OperationProgress: &pr}})
		}
	}
	var res []byte
	var err error
	if th, ok := a.terminalHelper(); ok && body.GetType() == ops.TypeTerminalOpen && !body.GetDryRun() {
		res, err = a.runTerminal(context.WithoutCancel(sctx), th, raw, ack, progress)
	} else {
		res, err = a.cfg.Helper.Execute(context.WithoutCancel(sctx), raw, ack, progress)
	}
	if err != nil {
		a.cfg.Log.Error("помощник: операция", "op", opID, "err", err)
		return
	}
	if res == nil {
		return // отклонена, ack уже отправлен
	}
	a.deliver(sctx, c, res)
	if body.GetType() == ops.TypeAgentRebind && !body.GetDryRun() {
		a.afterRebindApplied(sctx, opID, res)
	}
}

// stageUpdate скачивает выпуск в каталог агента: помощник (root) в сеть не выходит, он только проверяет подпись и
// суммы скачанного. Сбой загрузки не останавливает передачу операции: помощник сам вернёт UPDATE_DOWNLOAD_FAILED.
func (a *Agent) stageUpdate(ctx context.Context, b *agentv1.OperationBody) string {
	if a.cfg.UpdateDir == "" || !config.IsUUID(b.GetOperationId()) {
		return ""
	}
	p := b.GetParams().GetAgentUpdate()
	bins := map[string]string{}
	for _, art := range p.GetArtifacts() {
		if bin, ok := ops.ArtifactBinary(art); ok && art.GetArch() == a.cfg.Arch {
			bins[update.BinaryName(bin, art.GetArch())] = art.GetUrl()
		}
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	dir := filepath.Join(a.cfg.UpdateDir, strings.ToLower(b.GetOperationId()))
	if err := update.Stage(dctx, a.cfg.HTTPClient, p.GetSignatureUrl(), bins, dir); err != nil {
		a.cfg.Log.Warn("выпуск не скачан", "op", b.GetOperationId(), "err", err)
	}
	return dir
}

// stageBackupTools скачивает архивы программ бэкапа в каталог операции (backup.init — restic; backup.target.ensure
// — rclone и restic): помощник сверяет их sha256 с подписанными и ставит сам. Сбой загрузки не останавливает
// передачу операции — помощник вернёт понятную ошибку.
func (a *Agent) stageBackupTools(ctx context.Context, b *agentv1.OperationBody) string {
	if a.cfg.UpdateDir == "" || !config.IsUUID(b.GetOperationId()) {
		return ""
	}
	type download struct {
		url string
		max int64
	}
	files := map[string]download{}
	if p := b.GetParams().GetBackupInit(); p != nil {
		files[backup.ResticStaged] = download{p.GetResticUrl(), backup.MaxResticArchive}
	}
	if p := b.GetParams().GetBackupRestore(); p != nil && p.GetRestic() != nil {
		files[backup.ResticStaged] = download{p.GetRestic().GetUrl(), backup.MaxResticArchive}
	}
	// Деплой (E17): плагины Docker и Caddy — по имени программы, сумма сверяется помощником с таблицей.
	for _, t := range b.GetParams().GetDockerEnsure().GetPlugins() {
		files[deploy.StagedName(t)] = download{t.GetUrl(), deploy.MaxToolDownload}
	}
	if t := b.GetParams().GetProxyEnsure().GetCaddy(); t != nil {
		files[deploy.StagedName(t)] = download{t.GetUrl(), deploy.MaxToolDownload}
	}
	if t := b.GetParams().GetDeployBuild().GetRailpack(); t != nil {
		files[deploy.StagedName(t)] = download{t.GetUrl(), deploy.MaxToolDownload}
	}
	// E25: движок точки замера; сумма сверяется помощником с параметрами и таблицей.
	if p := b.GetParams().GetVpnProbeEnsure(); p != nil {
		files[vpnprobe.Staged] = download{p.GetUrl(), vpnprobe.MaxArchive}
	}
	if p := b.GetParams().GetBackupTargetEnsure(); p != nil {
		files[backup.ResticStaged] = download{p.GetRestic().GetUrl(), backup.MaxResticArchive}
		files[backup.RcloneStaged] = download{p.GetRclone().GetUrl(), backup.MaxRcloneArchive}
	}
	dir := filepath.Join(a.cfg.UpdateDir, strings.ToLower(b.GetOperationId()))
	dctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if err := os.RemoveAll(dir); err != nil {
		a.cfg.Log.Warn("каталог загрузки", "err", err)
		return ""
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		a.cfg.Log.Warn("каталог загрузки", "err", err)
		return ""
	}
	for name, f := range files {
		raw, err := update.Fetch(dctx, a.cfg.HTTPClient, f.url, f.max)
		if err == nil {
			err = fsutil.WriteFileAtomic(filepath.Join(dir, name), raw, 0o600, fsutil.Keep)
		}
		if err != nil {
			a.cfg.Log.Warn("программа бэкапа не скачана", "op", b.GetOperationId(), "file", name, "err", err)
		}
	}
	return dir
}

func (a *Agent) confirm(sctx context.Context, c *conn, raw []byte) {
	res, err := a.cfg.Helper.Confirm(context.WithoutCancel(sctx), raw)
	if err != nil {
		a.cfg.Log.Warn("помощник: подтверждение не принято", "err", err)
		return
	}
	a.deliver(sctx, c, res)
}

func (a *Agent) deliver(sctx context.Context, c *conn, raw []byte) {
	r := a.ob.add(raw)
	if r == nil {
		a.cfg.Log.Error("помощник вернул неразборчивый итог")
		return
	}
	if sctx.Err() != nil {
		return // уйдёт в следующей сессии
	}
	_, _ = c.send(sctx, &agentv1.AgentMessage{Payload: &agentv1.AgentMessage_OperationResult{OperationResult: r}})
}

func (a *Agent) inboundAck(ctx context.Context, c *conn, seq uint64) {
	c.mu.Lock()
	op, ok := c.sent[seq]
	delete(c.sent, seq)
	tf, isTracked := c.tracked[seq]
	delete(c.tracked, seq)
	c.mu.Unlock()
	if isTracked {
		tf.ack(tf.id)
		return
	}
	if !ok {
		return
	}
	r := a.ob.get(op)
	if r == nil {
		return
	}
	if a.ob.isLocal(op) {
		a.ob.remove(op, r.GetOutcome())
		return
	}
	if err := a.cfg.Helper.Reported(ctx, op, int32(r.GetOutcome())); err != nil {
		a.cfg.Log.Warn("помощник: отметка доставки", "op", op, "err", err)
		return
	}
	a.ob.remove(op, r.GetOutcome())
}

// sendQueue отправляет элементы очереди, которых шлюз ещё не подтвердил: накопленные без связи — сразу после
// рукопожатия, новые — по мере появления; и те и другие — в общем темпе c.bulk. Элемент, ушедший в этом
// соединении, повторно в нём не шлётся; без квитанции он уйдёт снова в следующем. frame строит кадр (время
// переводится в часы шлюза) из копии элемента.
func sendQueue[T any](ctx context.Context, c *conn, q *queue.Queue[T], frame func(T) *agentv1.AgentMessage) error {
	sent := map[uint64]bool{}
	for {
		for _, it := range q.Pending() {
			if sent[it.ID] {
				continue
			}
			if err := c.bulk.wait(ctx); err != nil {
				return nil
			}
			if _, err := c.sendTracked(ctx, frame(it.Value), &trackedFrame{ack: q.Ack, id: it.ID}); err != nil {
				return err
			}
			sent[it.ID] = true
		}
		select {
		case <-ctx.Done():
			return nil
		case <-q.Notify():
		}
	}
}

// sendLogs отправляет пачки журналов с диска: как sendQueue, но пачка читается с диска только перед отправкой
// (без связи их может быть до 50 МБ). Время записей — в часах шлюза.
func (a *Agent) sendLogs(ctx context.Context, c *conn) error {
	sent := map[uint32]bool{}
	for {
		for _, seq := range a.cfg.Logs.Pending() {
			if sent[seq] {
				continue
			}
			ch, err := a.cfg.Logs.Load(seq)
			if err != nil {
				a.cfg.Log.Warn("журналы: пачка не прочитана", "seq", seq, "err", err)
				continue
			}
			if ch == nil {
				continue
			}
			for _, r := range ch.GetRecords() {
				r.TimeMs += c.skewMs
			}
			if err := c.bulk.wait(ctx); err != nil {
				return nil
			}
			if _, err := c.sendTracked(ctx, &agentv1.AgentMessage{Payload: &agentv1.AgentMessage_LogChunk{LogChunk: ch}},
				&trackedFrame{ack: a.cfg.Logs.Ack, id: uint64(seq)}); err != nil {
				return err
			}
			sent[seq] = true
		}
		select {
		case <-ctx.Done():
			return nil
		case <-a.cfg.Logs.Notify():
		}
	}
}

// outbox — итоги, ждущие InboundAck. Ключ — operation_id: новый итог той же операции (подтверждение, автооткат)
// заменяет прежний.
type outbox struct {
	mu sync.Mutex
	m  map[string]*agentv1.OperationResult
	// local — итоги операций агента (net.check): помощник о них не знает, отметка доставки ему не шлётся.
	local map[string]bool
}

func newOutbox() *outbox {
	return &outbox{m: map[string]*agentv1.OperationResult{}, local: map[string]bool{}}
}

func (o *outbox) markLocal(op string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.local[op] = true
}

func (o *outbox) isLocal(op string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.local[op]
}

func (o *outbox) add(raw []byte) *agentv1.OperationResult {
	var r agentv1.OperationResult
	if err := proto.Unmarshal(raw, &r); err != nil || r.GetOperationId() == "" {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if cur, ok := o.m[r.GetOperationId()]; ok && cur.GetFinishedAtMs() > r.GetFinishedAtMs() {
		return cur
	}
	o.m[r.GetOperationId()] = &r
	return &r
}

func (o *outbox) get(op string) *agentv1.OperationResult {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.m[op]
}

func (o *outbox) remove(op string, outcome agentv1.OperationOutcome) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if cur, ok := o.m[op]; ok && cur.GetOutcome() == outcome {
		delete(o.m, op)
		delete(o.local, op)
	}
}

// dropExcept — забыть все итоги, кроме op (перевод подтверждён: итоги прежней панели новой не нужны).
func (o *outbox) dropExcept(op string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for k := range o.m {
		if k != op {
			delete(o.m, k)
			delete(o.local, k)
		}
	}
}

func (o *outbox) pending() []*agentv1.OperationResult {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]*agentv1.OperationResult, 0, len(o.m))
	for _, r := range o.m {
		out = append(out, r)
	}
	return out
}
