package lib

import (
	"net"
	"slices"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/policy"
)

const (
	ordinary  = "ordinary"
	confirmed = "confirmed"
	inferred  = "inferred"
	failure   = "failure"
)

// decision travels with the answer and survives stripping per-exchange OPTs.
// It deliberately contains no client, query name, timestamp or upstream text.
type decision struct {
	outcome string
	source  string
	matches []string
	ede     uint16
}

type resolution struct {
	msg      *dns.Msg
	decision decision
	cached   bool
}

func (d *decision) match(source string) {
	if !slices.Contains(d.matches, source) {
		d.matches = append(d.matches, source)
	}
}

func localDecision(d policy.Decision) decision {
	result := decision{outcome: confirmed}
	if d.Custom {
		result.match("custom")
	}
	for _, id := range d.Sources {
		result.match("list:" + id)
	}
	result.source = result.matches[0]
	return result
}

func policyEDE(msg *dns.Msg) uint16 {
	if opt := msg.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if ede, ok := o.(*dns.EDNS0_EDE); ok {
				switch ede.InfoCode {
				case dns.ExtendedErrorCodeBlocked, dns.ExtendedErrorCodeCensored, dns.ExtendedErrorCodeFiltered, dns.ExtendedErrorCodeProhibited:
					return ede.InfoCode
				}
			}
		}
	}
	return 0
}

func unspecified(msg *dns.Msg) bool {
	for _, rr := range msg.Answer {
		var ip net.IP
		switch v := rr.(type) {
		case *dns.A:
			ip = v.A
		case *dns.AAAA:
			ip = v.AAAA
		}
		if ip.IsUnspecified() {
			return true
		}
	}
	return false
}

func (p *DNSFilter) primaryRole() string {
	switch {
	case p.Config.FilterPorn:
		return "family"
	case p.Config.FilterMalware:
		if r := p.Config.Resolvers["resolver_anti_malware"]; r != nil {
			if ip, _, _ := net.SplitHostPort(r.Addr); ip == "1.1.1.3" {
				return "family"
			}
		}
		return "malware"
	default:
		return "unfiltered"
	}
}

func classify(msg *dns.Msg, role string) decision {
	d := decision{outcome: ordinary, source: role}
	if msg == nil || msg.Truncated {
		return decision{outcome: failure, source: role}
	}
	filtering := role != "unfiltered" && role != "whitelist"
	if filtering {
		d.ede = policyEDE(msg)
	}
	switch {
	case d.ede != 0:
		d.outcome = confirmed
		d.match(role)
	case msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError:
		d.outcome = failure
	case filtering && msg.Rcode == dns.RcodeSuccess && unspecified(msg):
		d.outcome = inferred
		d.match(role)
	}
	return d
}

// Only the selected filtering answer can confirm an upstream block. Keep
// evidence from other matching roles for explanation without counting twice.
func (p *DNSFilter) selected(results []resolveResult, selected int) resolution {
	role := func(i int) string {
		if i == 0 {
			return p.primaryRole()
		}
		return "ads"
	}
	msg := results[selected].msg
	d := classify(msg, role(selected))
	for i, r := range results {
		if i == selected {
			continue
		}
		other := classify(r.msg, role(i))
		if d.outcome != confirmed && other.outcome == failure {
			d = decision{outcome: failure, source: role(i)}
		}
		if d.outcome == confirmed || d.outcome == inferred {
			for _, source := range other.matches {
				d.match(source)
			}
		}
	}
	return resolution{msg: msg, decision: d}
}

func reportable(r *dns.Msg, addr net.Addr) bool {
	if r.Response || r.Opcode != dns.OpcodeQuery || len(r.Question) != 1 {
		return false
	}
	q := r.Question[0]
	if _, valid := dns.IsDomainName(q.Name); !valid || q.Qtype == 0 || q.Qclass == 0 {
		return false
	}
	if q.Name == "." && q.Qtype == dns.TypeNS && q.Qclass == dns.ClassINET {
		switch a := addr.(type) {
		case *net.UDPAddr:
			return !a.IP.IsLoopback()
		case *net.TCPAddr:
			return !a.IP.IsLoopback()
		}
	}
	return true
}

func (p *DNSFilter) record(q dns.Question, result resolution, at time.Time) {
	p.reporting.record(result.decision.outcome, result.cached)
	if c := p.collector.Load(); c != nil {
		c.submit(q, result, at)
	}
}
