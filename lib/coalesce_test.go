package lib

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func TestColdBurstIndependentReplies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		p := statsProxy(t, func(q *dns.Msg) (*dns.Msg, error) {
			calls.Add(1)
			<-release
			return negative(q, dns.ExtendedErrorCodeFiltered), nil
		})
		var replies [32]*dns.Msg
		var wg sync.WaitGroup
		for i := range uint16(len(replies)) {
			wg.Go(func() {
				q := new(dns.Msg).SetQuestion("burst.test.", dns.TypeA)
				q.Id = i
				q.SetEdns0(1232, true)
				w := localResponseWriter()
				if i%2 == 0 {
					w.remoteAddr = &net.TCPAddr{IP: net.IPv6loopback}
				}
				p.Resolve(w, q)
				replies[i] = w.lastMsg
			})
		}
		synctest.Wait()
		close(release)
		wg.Wait()
		if calls.Load() != 1 || len(p.Cache.pending) != 0 {
			t.Fatalf("calls=%d, pending=%d", calls.Load(), len(p.Cache.pending))
		}
		assertIndependentReplies(t, replies[:])
		if m := p.reporting.metrics(); m.Admitted != 32 || m.Confirmed != 32 || m.cacheHits != 0 {
			t.Fatalf("unexpected accounting %+v", m)
		}
		w := localResponseWriter()
		q := new(dns.Msg).SetQuestion("burst.test.", dns.TypeA)
		q.SetEdns0(1232, true)
		p.Resolve(w, q)
		if calls.Load() != 1 || p.stats.snapshot().CacheHits != 1 || w.lastMsg.Ns[0].Header().Ttl != 60 {
			t.Fatal("writer mutated the shared cache entry")
		}
	})
}

func assertIndependentReplies(t *testing.T, replies []*dns.Msg) {
	t.Helper()
	for i, r := range replies {
		if r == nil || int(r.Id) != i || r.Rcode != dns.RcodeNameError || policyEDE(r) != dns.ExtendedErrorCodeFiltered || r.Ns[0].Header().Ttl != 60 {
			t.Fatalf("client %d: %+v", i, r)
		}
		r.Ns[0].Header().Ttl = 0
	}
}

func TestCoalescedCallerCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		p := policyTestFilter(contextDNSClient(func(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
			if calls.Add(1) == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return handlerPass(req)
		}), nil)
		p.Config.FilterAds = false
		lookup := func(ctx context.Context) <-chan error {
			done := make(chan error, 1)
			go func() {
				q := new(dns.Msg).SetQuestion("cancel.test.", dns.TypeA)
				_, err := p.lookup(ctx, q, slog.Default(), true)
				done <- err
			}()
			return done
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		owner := lookup(ctx)
		synctest.Wait()
		short, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		waiter := lookup(short)
		survivor := lookup(t.Context())
		if err := <-waiter; !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
			t.Fatalf("waiter did not respect its own deadline: %v calls=%d", err, calls.Load())
		}
		cancel()
		if err := <-owner; !errors.Is(err, context.Canceled) {
			t.Fatalf("owner: %v", err)
		}
		if err := <-survivor; err != nil || calls.Load() != 2 || len(p.Cache.pending) != 0 {
			t.Fatalf("live caller could not retry: %v calls=%d", err, calls.Load())
		}
	})
}

func TestConcurrentRequestIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		p := statsProxy(t, func(q *dns.Msg) (*dns.Msg, error) {
			calls.Add(1)
			<-release
			return handlerPass(q)
		})
		var wg sync.WaitGroup
		for _, variant := range []string{"plain", "plain", "checking-disabled", "edns", "dnssec", "compact", "compact", "option", "option", "signed", "signed", "probe", "probe"} {
			wg.Go(func() {
				q := new(dns.Msg).SetQuestion(".", dns.TypeNS)
				ip := netip.MustParseAddr("10.99.0.2")
				switch variant {
				case "checking-disabled":
					q.CheckingDisabled = true
				case "edns", "dnssec":
					q.SetEdns0(1232, variant == "dnssec")
				case "compact":
					q.SetEdns0(1232, false)
					q.IsEdns0().SetCo()
				case "option":
					q.SetEdns0(1232, false)
					q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: 65001, Data: []byte{1}}}
				case "signed":
					q.SetTsig("test.", dns.HmacSHA256, 300, time.Now().Unix())
				case "probe":
					ip = netip.MustParseAddr("127.0.0.1")
				}
				if _, err := p.resolve(t.Context(), q, slog.Default(), true, ip); err != nil {
					t.Error(err)
				}
			})
		}
		synctest.Wait()
		close(release)
		wg.Wait()
		if calls.Load() != 12 {
			t.Fatalf("only identical plain queries may join, got %d calls", calls.Load())
		}
	})
}

func TestInFlightProfileNamespaces(t *testing.T) {
	h := routedPolicy(t)
	// Both profiles use the same primary to ensure resolver identity alone
	// cannot explain why the lookups remain independent.
	h.apply(`profiles:
- {id: home, primary: unfiltered, ads: off}
- {id: work, primary: unfiltered, ads: off}
assignments:
- {cidr: 10.99.0.10/32, profile: home}
- {cidr: 10.99.0.11/32, profile: work}
`)
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	h.filter.Config.Resolvers["resolver_unfiltered"].dnsClient = &mockDNSClient{Handler: func(q *dns.Msg) (*dns.Msg, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return handlerPass(q)
	}}
	first := make(chan *dns.Msg, 1)
	go func() { first <- queryFrom(h.filter, familyPeer, "profile.test.", false) }()
	<-entered
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	h.answer(workPeer, "profile.test", false, dns.RcodeSuccess)
	h.edit("deny unrelated.test exact")
	h.answer(familyPeer, "profile.test", false, dns.RcodeSuccess)
	unblock()
	if r := <-first; r == nil || r.Rcode != dns.RcodeSuccess || calls.Load() != 3 {
		t.Errorf("expected independent profile and policy generations: %v calls=%d", r, calls.Load())
	}
}

func TestCoalescedOutageAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		ads := contextDNSClient(func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
			n := calls.Add(1)
			time.Sleep(10 * time.Millisecond)
			switch n {
			case 1:
				return nil, errors.New("temporary outage")
			case 3:
				<-ctx.Done()
				return nil, ctx.Err()
			default:
				r, _ := handlerPass(q)
				r.Answer[0].Header().Ttl = 0
				return r, nil
			}
		})
		p := policyTestFilter(&mockDNSClient{Handler: handlerPass}, ads)
		for round, code := range []int{dns.RcodeServerFailure, dns.RcodeSuccess, dns.RcodeServerFailure, dns.RcodeSuccess} {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					q := new(dns.Msg).SetQuestion("unstable.test.", dns.TypeA)
					r, err := p.lookup(ctx, q, slog.Default(), true)
					if code == dns.RcodeServerFailure {
						if err == nil || r != nil {
							t.Errorf("round %d: allowed unchecked answer", round)
						}
					} else if err != nil || r == nil || r.Rcode != code || r.Answer[0].Header().Ttl != 0 {
						t.Errorf("round %d: reply=%v err=%v", round, r, err)
					}
				})
			}
			wg.Wait()
			cancel()
			if int(calls.Load()) != round+1 || len(p.Cache.pending) != 0 || len(p.Cache.items) != 0 {
				t.Fatalf("round %d: %d calls, %d pending, %d cached", round, calls.Load(), len(p.Cache.pending), len(p.Cache.items))
			}
		}
	})
}

func TestExchangeSpecificReplyStaysPrivate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		p := statsProxy(t, func(q *dns.Msg) (*dns.Msg, error) {
			calls.Add(1)
			time.Sleep(time.Millisecond)
			r, _ := handlerPass(q)
			r.SetEdns0(1232, false)
			r.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_LOCAL{Code: 65001, Data: []byte{byte(q.Id & 0xff)}}}
			return r, nil
		})
		var wg sync.WaitGroup
		for i := range byte(4) {
			wg.Go(func() {
				q := new(dns.Msg).SetQuestion("options.test.", dns.TypeA)
				q.Id = uint16(i)
				q.SetEdns0(1232, false)
				w := localResponseWriter()
				p.Resolve(w, q)
				if w.lastMsg.IsEdns0().Option[0].(*dns.EDNS0_LOCAL).Data[0] != i {
					t.Error("option replayed to another caller")
				}
			})
		}
		wg.Wait()
		if calls.Load() != 4 {
			t.Fatalf("private replies shared: calls=%d", calls.Load())
		}
	})
}
