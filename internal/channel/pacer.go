// SPDX-License-Identifier: AGPL-3.0-only

package channel

import (
	"context"
	"sync"
	"time"
)

// Темп кадров из очередей (метрики, события, журналы). Шлюз закрывает соединение (RATE_LIMITED), если за
// скользящие 10 секунд пришло больше 200 кадров (вне терминала). Накопленное без связи раньше уходило разом —
// после простоя шлюза агент вылетал по пределу, переподключался и вылетал снова. Очереди делят 150 кадров
// за окно; оставшиеся 50 — пульсу, итогам, прогрессу и квитанциям операций.
const (
	BulkFramesPerWindow = 150
	BulkFrameWindow     = 10 * time.Second
)

// bulkFrames и bulkWindow — темп нового соединения; тесты сжимают окно, чтобы проверить его за доли секунды.
var (
	bulkFrames = BulkFramesPerWindow
	bulkWindow = BulkFrameWindow
)

// pacer — скользящее окно: не больше max разрешений за window. Одно на соединение — окно шлюза тоже своё у
// каждого соединения.
type pacer struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	stamps []time.Time
}

func newPacer(max int, window time.Duration) *pacer {
	return &pacer{max: max, window: window}
}

// wait ждёт свободного места в окне и занимает его; отмена ctx — ошибка ctx.
func (p *pacer) wait(ctx context.Context) error {
	for {
		d := p.reserve(time.Now())
		if d <= 0 {
			return nil
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// reserve занимает место и возвращает 0 либо сколько ждать до освобождения старейшего.
func (p *pacer) reserve(now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	keep := p.stamps[:0]
	for _, t := range p.stamps {
		if now.Sub(t) < p.window {
			keep = append(keep, t)
		}
	}
	p.stamps = keep
	if len(p.stamps) < p.max {
		p.stamps = append(p.stamps, now)
		return 0
	}
	return p.window - now.Sub(p.stamps[0])
}
