package lib

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

// Both the UDP and TCP loopback probes need a fresh exchange. Peer queries
// for the same RRset still use the cache and count toward activity.
func isReadinessProbe(r *dns.Msg, ip netip.Addr) bool {
	if !ip.IsLoopback() || r.Response || r.Opcode != dns.OpcodeQuery || len(r.Question) != 1 {
		return false
	}
	q := r.Question[0]
	return q.Name == "." && q.Qtype == dns.TypeNS && q.Qclass == dns.ClassINET
}

// CheckDNS verifies that both local DNS transports can resolve the root NS set.
// It uses the same unavailable-address fallback as the service and binds the
// probe's source to loopback, which is always permitted by the client ACL.
func CheckDNS(ctx context.Context, address string) error {
	if err := validateListenAddress(address); err != nil {
		return err
	}
	address = checkAndFallbackIP(address, "udp")
	for _, network := range []string{"udp", "tcp"} {
		if err := ProbeTransport(ctx, network, address); err != nil {
			return err
		}
	}
	return nil
}

// ProbeTransport checks the requested listener without silently switching
// to loopback if a specific tunnel address is absent.
func ProbeTransport(ctx context.Context, network, address string) error {
	if err := validateListenAddress(address); err != nil {
		return err
	}
	host, port, _ := net.SplitHostPort(address)
	if port == "0" {
		return fmt.Errorf("cannot probe an ephemeral DNS port")
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	address = net.JoinHostPort(host, port)
	source := net.IPv4(127, 0, 0, 1)
	if net.ParseIP(host).To4() == nil {
		source = net.IPv6loopback
	}
	return probeDNSNetwork(ctx, network, address, source)
}

func probeDNSNetwork(ctx context.Context, network, address string, source net.IP) error {
	var local net.Addr = &net.UDPAddr{IP: source}
	if network == "tcp" {
		local = &net.TCPAddr{IP: source}
	}
	client := &dns.Client{Net: network, Timeout: 2 * time.Second, Dialer: &net.Dialer{LocalAddr: local}}
	query := new(dns.Msg).SetQuestion(".", dns.TypeNS)
	query.SetEdns0(maxUDPPayloadSize, false)
	reply, _, err := client.ExchangeContext(ctx, query, address)
	if err != nil {
		return fmt.Errorf("%s DNS probe failed: %w", network, err)
	}
	return validateProbe(network, query, reply)
}

func validateProbe(network string, query, reply *dns.Msg) error {
	if reply == nil || !reply.Response || reply.Opcode != query.Opcode || reply.Rcode != dns.RcodeSuccess || len(reply.Question) != 1 || reply.Question[0] != query.Question[0] {
		return fmt.Errorf("%s DNS probe did not receive a successful complete answer", network)
	}
	// Truncation is a valid UDP result. The caller still requires the following
	// TCP probe to return a complete answer, as an ordinary DNS client would.
	if network == "udp" && reply.Truncated {
		return nil
	}
	if !reply.Truncated {
		for _, rr := range reply.Answer {
			if ns, ok := rr.(*dns.NS); ok && ns.Hdr.Name == "." && ns.Hdr.Class == dns.ClassINET {
				return nil
			}
		}
	}
	return fmt.Errorf("%s DNS probe did not receive a complete root NS answer", network)
}
