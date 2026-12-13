package lib

import (
	"context"
	"log/slog"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"
)

func TestConfirmedPrimaryDoesNotWaitForStalledAds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, stopped := make(chan struct{}), make(chan struct{})
		p := statsProxy(t, func(q *dns.Msg) (*dns.Msg, error) {
			<-started
			return negative(q, dns.ExtendedErrorCodeFiltered), nil
		})
		ads := &Resolver{health: new(resolverHealth), dnsClient: contextDNSClient(func(ctx context.Context, _ *dns.Msg) (*dns.Msg, error) {
			close(started)
			defer close(stopped)
			<-ctx.Done()
			return nil, ctx.Err()
		})}
		p.Config.FilterAds = true
		p.Config.Resolvers["resolver_anti_ads"] = ads
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		r, err := p.ResolveDomain(ctx, "blocked.test", 1, slog.Default())
		if err != nil || ctx.Err() != nil || r.Rcode != dns.RcodeNameError || policyEDE(r) != dns.ExtendedErrorCodeFiltered {
			t.Fatalf("primary block waited for ads: %v %v", r, err)
		}
		<-stopped
		synctest.Wait()
		if s := ads.health.snapshot(); s.at != 0 {
			t.Errorf("canceled exchange altered health: %+v", s)
		}
	})
}

func TestFastAdsVerdictPreservesPrimaryPriority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := statsProxy(t, func(q *dns.Msg) (*dns.Msg, error) {
			time.Sleep(time.Second)
			return negative(q, dns.ExtendedErrorCodeBlocked), nil
		})
		p.Config.FilterAds = true
		p.Config.Resolvers["resolver_anti_ads"] = &Resolver{dnsClient: &mockDNSClient{Handler: func(q *dns.Msg) (*dns.Msg, error) {
			return negative(q, dns.ExtendedErrorCodeFiltered), nil
		}}}
		r, err := p.ResolveDomain(t.Context(), "blocked.test", 1, slog.Default())
		if err != nil || policyEDE(r) != dns.ExtendedErrorCodeBlocked {
			t.Fatalf("faster ads resolver displaced primary block: %v %v", r, err)
		}
	})
}
