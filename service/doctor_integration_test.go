package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/lib"
)

// Exercise the local DNS listeners and diagnostics endpoint together. The
// upstream returns a cacheable answer, refuses both probes, then recovers.
func TestDoctorReportsCurrentProbeResults(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	upstream := &dns.Server{PacketConn: udp, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		switch calls.Add(1) {
		case 3, 4:
			r.Rcode = dns.RcodeRefused
		default:
			r.Answer = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 3600}, Ns: "ns.test."}}
		}
		if err := w.WriteMsg(r); err != nil {
			t.Error(err)
		}
	})}
	done := make(chan error, 1)
	go func() { done <- upstream.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = upstream.Shutdown()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	path := startDoctorFilter(t, udp.LocalAddr().String())
	for i, want := range []struct{ resolver, transport string }{
		{lib.Healthy, lib.Healthy},
		{lib.Warning, lib.Critical},
		{lib.Healthy, lib.Healthy},
	} {
		report := diagnose(path, false, true)
		got := make(map[string]string)
		for _, finding := range report.Findings {
			got[finding.Code] = finding.Severity
		}
		if got["resolver.exchange"] != want.resolver || got["dns.udp"] != want.transport || got["dns.tcp"] != want.transport {
			t.Fatalf("round %d: wanted %+v, got %v", i, want, got)
		}
		if n := int(calls.Load()); n != 2*(i+1) {
			t.Fatalf("round %d: expected two fresh exchanges per round, got %d total", i, n)
		}
	}
}

func startDoctorFilter(t *testing.T, upstream string) string {
	t.Helper()
	reserve := func() net.Listener {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln
	}
	dnsListener, metrics := reserve(), reserve()
	path := filepath.Join(t.TempDir(), "config.yml")
	cfg := fmt.Sprintf("listen_addr: %s\nmetrics_addr: %s\nresolver_unfiltered: {addr: '%s', protocol: udp}\n", dnsListener.Addr(), metrics.Addr(), upstream)
	_ = dnsListener.Close()
	_ = metrics.Close()
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	filter, err := lib.NewDNSFilter(path, "")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- filter.RunContext(t.Context()) }()
	t.Cleanup(func() {
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for len(runtimeFindings(filter.Config.MetricsAddr)) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("filter diagnostics never became ready")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return path
}
