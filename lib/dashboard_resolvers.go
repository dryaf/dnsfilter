package lib

import (
	"slices"
	"time"
)

type exchangeWindow struct {
	durations   [64]time.Duration
	next, count int
}

func (w *exchangeWindow) add(failed bool, elapsed time.Duration) {
	if failed {
		elapsed = -1
	}
	w.durations[w.next] = elapsed
	w.next = (w.next + 1) % len(w.durations)
	w.count = min(w.count+1, len(w.durations))
}

func (h *resolverHealth) recentExchanges() (exchangeSample, exchangeWindow) {
	if h == nil {
		return exchangeSample{}, exchangeWindow{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sample, h.window
}

type resolverPerformance struct {
	Samples, Replies, Failures int
	P50, P95                   float64
}

// Sort the dashboard's private copy, outside the resolver lock. Nearest
// ranks use successful replies only, including explicit filtering responses.
func (w exchangeWindow) performance() resolverPerformance {
	p := resolverPerformance{Samples: w.count}
	values := w.durations[:w.count]
	slices.Sort(values)
	for len(values) > 0 && values[0] < 0 {
		p.Failures++
		values = values[1:]
	}
	p.Replies = len(values)
	if p.Replies > 0 {
		p.P50 = float64(values[(p.Replies-1)/2]) / float64(time.Millisecond)
		p.P95 = float64(values[(95*p.Replies-1)/100]) / float64(time.Millisecond)
	}
	return p
}
