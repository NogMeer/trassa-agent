// SPDX-License-Identifier: AGPL-3.0-only

package channel

import (
	"context"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/NogMeer/trassa-agent/gen/trassa/agent/v1"
	"github.com/NogMeer/trassa-agent/internal/events"
	"github.com/NogMeer/trassa-agent/internal/metrics"
)

func TestPacerReserveWindow(t *testing.T) {
	p := newPacer(3, 10*time.Second)
	t0 := time.Unix(1000, 0)
	for i := 0; i < 3; i++ {
		if d := p.reserve(t0.Add(time.Duration(i) * time.Second)); d != 0 {
			t.Fatalf("кадр %d: ждать %v, ожидалось 0", i, d)
		}
	}
	// Четвёртый в 3 с: старейший (0 с) освободит место в 10 с.
	if d := p.reserve(t0.Add(3 * time.Second)); d != 7*time.Second {
		t.Fatalf("ждать %v, ожидалось 7s", d)
	}
	// В 10 с первый вышел из окна — место есть.
	if d := p.reserve(t0.Add(10 * time.Second)); d != 0 {
		t.Fatalf("после окна ждать %v, ожидалось 0", d)
	}
	if d := p.reserve(t0.Add(10 * time.Second)); d != time.Second {
		t.Fatalf("ждать %v, ожидалось 1s (до выхода кадра из 1 с)", d)
	}
}

func TestPacerWaitPaces(t *testing.T) {
	p := newPacer(2, 80*time.Millisecond)
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 4; i++ {
		if err := p.wait(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// Третий и четвёртый ждут, пока первые два выйдут из окна.
	if el := time.Since(start); el < 80*time.Millisecond {
		t.Fatalf("4 кадра при пределе 2 за 80 мс прошли за %v", el)
	}
}

func TestPacerWaitCancelled(t *testing.T) {
	p := newPacer(1, time.Hour)
	if err := p.wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := p.wait(ctx); err != context.DeadlineExceeded {
		t.Fatalf("err = %v, ожидалось DeadlineExceeded", err)
	}
}

// Предел очередей ниже предела шлюза (200 за 10 с) с запасом на пульс, итоги и прогресс операций.
func TestBulkPaceBelowGateway(t *testing.T) {
	const gatewayFrames, gatewayWindow = 200, 10 * time.Second
	if BulkFrameWindow != gatewayWindow || BulkFramesPerWindow > gatewayFrames-50 {
		t.Fatalf("темп очередей %d/%v не оставляет запаса под предел шлюза %d/%v",
			BulkFramesPerWindow, BulkFrameWindow, gatewayFrames, gatewayWindow)
	}
}

// Накопленные без связи метрики и события уходят в общем темпе: ни в одном окне кадров очередей не больше
// предела, а не все разом сразу после рукопожатия.
func TestQueuesPacedAfterReconnect(t *testing.T) {
	const limit, window = 3, 300 * time.Millisecond
	bulkFrames, bulkWindow = limit, window
	t.Cleanup(func() { bulkFrames, bulkWindow = BulkFramesPerWindow, BulkFrameWindow })

	id := newIdentity(t)
	buf := metrics.NewBuffer(time.Now)
	evq := events.NewQueue(time.Now)
	for i := 0; i < 4; i++ {
		buf.Add(&agentv1.MetricsBatch{CollectedAtMs: time.Now().UnixMilli(), Metrics: []*agentv1.Metric{{Name: "load1", Value: float64(i)}}})
		evq.Add(&agentv1.Event{Kind: events.CodeServiceDown, AtMs: time.Now().UnixMilli(), Attributes: map[string]string{"subject": "s" + string(rune('a'+i)), "state": "firing"}})
	}
	var mu sync.Mutex
	var stamps []time.Time
	g := newGateway(t, id.PublicKey(), func(ctx context.Context, c *gwConn) {
		for {
			m, err := c.read(ctx)
			if err != nil {
				return
			}
			if m.GetMetrics() == nil && m.GetEvent() == nil {
				continue
			}
			mu.Lock()
			stamps = append(stamps, time.Now())
			mu.Unlock()
			_ = c.send(ctx, &agentv1.GatewayMessage{Payload: &agentv1.GatewayMessage_InboundAck{InboundAck: &agentv1.InboundAck{Seq: m.GetSeq()}}})
		}
	})
	a := newAgent(t, id, g, newFakeHelper())
	a.cfg.Metrics = buf
	a.cfg.Events = evq
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = a.Run(ctx) }()
	waitFor(t, 5*time.Second, func() bool { return buf.Len() == 0 && evq.Len() == 0 }, "очереди доставлены")

	mu.Lock()
	defer mu.Unlock()
	if len(stamps) != 8 {
		t.Fatalf("дошло %d кадров очередей, ожидалось 8", len(stamps))
	}
	// Окно шлюза считается по приходу; запас 50 мс на сеть внутри теста.
	for i := limit; i < len(stamps); i++ {
		if d := stamps[i].Sub(stamps[i-limit]); d < window-50*time.Millisecond {
			t.Fatalf("кадры %d и %d пришли через %v: больше %d за окно %v", i-limit, i, d, limit, window)
		}
	}
}
