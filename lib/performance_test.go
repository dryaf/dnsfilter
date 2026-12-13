package lib

import (
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Include the request handler, policy selection, counters and response shaping.
// Mock transports keep network and public resolver variability out of the run.
func BenchmarkDNS(b *testing.B) {
	for _, tc := range []struct {
		name      string
		warm, ads bool
	}{
		{"Hit", true, true},
		{"Miss", false, false},
		{"DualMiss", false, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			client := &mockDNSClient{Handler: handlerPass}
			p := policyTestFilter(client, client)
			p.Config.FilterAds = tc.ads
			p.Cache = NewDNSCache(10000, 10)
			query := new(dns.Msg).SetQuestion("warm.example.", dns.TypeA)
			if tc.warm {
				p.Resolve(localResponseWriter(), query)
			}
			var seq atomic.Uint64
			var mu sync.Mutex
			var samples []time.Duration
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				w := localResponseWriter()
				q := query.Copy()
				// Bound percentile storage per worker on long benchmark runs.
				var times [4096]time.Duration
				n := 0
				for pb.Next() {
					if !tc.warm {
						q.Question[0].Name = strconv.FormatUint(seq.Add(1), 10) + ".example."
					}
					start := time.Now()
					p.Resolve(w, q)
					times[n%len(times)] = time.Since(start)
					n++
					if w.lastMsg == nil || len(w.lastMsg.Answer) != 1 || w.lastMsg.Id != q.Id {
						b.Error("invalid reply")
						return
					}
				}
				mu.Lock()
				samples = append(samples, times[:min(n, len(times))]...)
				mu.Unlock()
			})
			b.StopTimer()
			slices.Sort(samples)
			for _, pct := range []int{50, 95, 99} {
				b.ReportMetric(float64(samples[len(samples)*pct/100].Nanoseconds()), fmt.Sprintf("ns/p%d", pct))
			}
			b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "queries/s")
		})
	}
}

// A different name per batch keeps each burst cold. Network delay is simulated.
func BenchmarkDNSBurst(b *testing.B) {
	var exchanges atomic.Int64
	client := &mockDNSClient{Handler: func(m *dns.Msg) (*dns.Msg, error) {
		exchanges.Add(1)
		time.Sleep(2 * time.Millisecond)
		return handlerPass(m)
	}}
	p := policyTestFilter(client, client)
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		name := strconv.Itoa(i) + ".example."
		start := make(chan struct{})
		var wg sync.WaitGroup
		for id := range uint16(32) {
			wg.Go(func() {
				w := localResponseWriter()
				q := new(dns.Msg).SetQuestion(name, dns.TypeA)
				q.Id = id
				<-start
				p.Resolve(w, q)
				if w.lastMsg == nil || len(w.lastMsg.Answer) != 1 || w.lastMsg.Id != q.Id {
					b.Error("invalid reply")
				}
			})
		}
		close(start)
		wg.Wait()
	}
	b.ReportMetric(float64(exchanges.Load())/float64(b.N), "exchanges/burst")
}
