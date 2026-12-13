package lib

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Keep UDP responses below the IPv6 minimum MTU after IP and UDP headers.
const maxUDPPayloadSize = 1232

// Resolve serves one DNS request using the configured timeout.
func (p *DNSFilter) Resolve(w dns.ResponseWriter, r *dns.Msg) {
	p.resolveRequest(context.Background(), w, r)
}

func (p *DNSFilter) resolveRequest(parent context.Context, w dns.ResponseWriter, r *dns.Msg) {
	var admitted bool
	var ip netip.Addr
	var at time.Time
	var result resolution
	defer func() {
		if recover() != nil {
			atomic.AddUint64(&p.stats.ErrorsTotal, 1)
			slog.Error("DNS handler panic recovered")
			result = resolution{}
		}
		if admitted {
			if result.decision.outcome == "" {
				result.decision = decision{outcome: failure, source: "resolver"}
			}
			p.record(r.Question[0], result, at)
			if peers := p.peers.Load(); peers != nil {
				peers.record(ip, r.Question[0].Name, result.decision)
			}
		}
	}()

	atomic.AddUint64(&p.stats.RequestsTotal, 1)

	if len(r.Question) == 0 {
		return
	}
	// Apply access control before cache lookup or any upstream work. Loopback
	// is always available for the host's own resolver; other clients need an
	// explicit network grant in the configuration.
	remote := w.RemoteAddr()
	if !p.Config.allowsClient(remote) {
		_ = writeDNSResponse(w, r, new(dns.Msg).SetRcode(r, dns.RcodeRefused))
		return
	}

	timeout := p.Config.requestTimeout()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	ip = clientAddress(remote)
	admitted = reportable(r) && !isReadinessProbe(r, ip)
	at = p.now()
	var err error
	result, err = p.resolve(ctx, r, slog.Default(), true, ip)
	if err != nil {
		atomic.AddUint64(&p.stats.ErrorsTotal, 1)
		slog.Error("DNS resolution failed")
		result.msg = new(dns.Msg).SetRcode(r, dns.RcodeServerFailure)
	}
	if err := writeDNSResponse(w, r, result.msg); err != nil {
		slog.Error("DNS response write failed")
	}
}

// writeDNSResponse applies the current client's EDNS and transport limits to
// both fresh and cached answers. The cache owns a separate, complete copy.
func writeDNSResponse(w dns.ResponseWriter, request, response *dns.Msg) error {
	_, tcp := w.RemoteAddr().(*net.TCPAddr)
	size := dns.MinMsgSize
	if opt := request.IsEdns0(); opt != nil {
		size = min(maxUDPPayloadSize, max(dns.MinMsgSize, int(opt.UDPSize())))
		if upstream := response.IsEdns0(); upstream == nil {
			response.SetEdns0(maxUDPPayloadSize, opt.Do())
		} else if response.IsTsig() == nil {
			upstream.SetUDPSize(maxUDPPayloadSize)
			// Padding belongs to the upstream hop. Truncate retains the entire OPT.
			upstream.Option = slices.DeleteFunc(upstream.Option, func(option dns.EDNS0) bool {
				return option.Option() == dns.EDNS0PADDING
			})
		}
	} else {
		// An OPT record describes this exchange, not a previous upstream one.
		extra := response.Extra[:0]
		for _, rr := range response.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, rr)
			}
		}
		response.Extra = extra
		if response.Rcode > 0xf {
			response = new(dns.Msg).SetRcode(request, dns.RcodeServerFailure)
		}
	}
	if tcp {
		size = dns.MaxMsgSize
		response.Compress = response.IsTsig() == nil
	} else {
		response.Truncate(size)
	}
	// Len accounts for the selected wire compression. An oversized OPT can
	// survive UDP truncation, and a repacked TCP message can exceed 65535.
	if response.Len() > size {
		if tcp {
			response = new(dns.Msg).SetRcode(request, dns.RcodeServerFailure)
		} else {
			response = new(dns.Msg).SetRcode(request, response.Rcode)
			response.Truncated = true
		}
		if opt := request.IsEdns0(); opt != nil {
			response.SetEdns0(maxUDPPayloadSize, opt.Do())
		}
	}
	return w.WriteMsg(response)
}
