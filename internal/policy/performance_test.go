package policy

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"
)

// Use -benchtime=1x. The second revision replaces one name while readers
// keep the first snapshot alive, as they do during an in-flight lookup.
func BenchmarkReplaceMillion(b *testing.B) {
	m := testManager(b)
	write := func(revision int) {
		writeBenchmarkFeed(b, m.config.ImportDir, revision)
	}
	write(0)
	execute(b, m, "add test wildcard file:feed")
	execute(b, m, "refresh test")
	execute(b, m, "enable test")
	heap := func() float64 {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return float64(stats.HeapAlloc) / (1 << 20)
	}
	single := heap()
	var both float64
	var samples []time.Duration
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		b.StopTimer()
		write(i + 1)
		previous := m.Snapshot()
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
					start := time.Now()
					d := m.Snapshot().Match("x.ad123.example.test.", true, 0)
					samples = append(samples, time.Since(start))
					if d.Action != "deny" {
						b.Error("lost active policy during replacement")
						return
					}
				}
			}
		}()
		b.StartTimer()
		_, err := m.Execute(b.Context(), []string{"refresh", "test"})
		b.StopTimer()
		close(stop)
		<-done
		if err != nil {
			b.Fatal(err)
		}
		both = heap()
		name := fmt.Sprintf("revision%d.example.test", i)
		if previous.Match(name, true, 0).Action != "deny" || m.Snapshot().Match(name, true, 0).Action != "" {
			b.Fatal("incorrect snapshot after replacement")
		}
	}
	if len(samples) == 0 {
		b.Fatal("no concurrent lookups")
	}
	slices.Sort(samples)
	b.ReportMetric(single, "MiB/one-snapshot")
	b.ReportMetric(both, "MiB/two-snapshots")
	b.ReportMetric(float64(samples[len(samples)*99/100].Nanoseconds()), "ns/lookup-p99")
}

func writeBenchmarkFeed(b *testing.B, dir string, revision int) {
	b.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile("feed", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		b.Fatal(err)
	}
	buf := bufio.NewWriter(f)
	for i := range maxEntries - 1 {
		if _, err := fmt.Fprintf(buf, "ad%d.example.test\n", i); err != nil {
			b.Fatal(err)
		}
	}
	if _, err := fmt.Fprintf(buf, "revision%d.example.test\n", revision); err != nil {
		b.Fatal(err)
	}
	if err := buf.Flush(); err != nil {
		b.Fatal(err)
	}
	if err := f.Close(); err != nil {
		b.Fatal(err)
	}
}
