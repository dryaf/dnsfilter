package lib

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// SetupChecks selects deployment checks. An empty interface address list is
// valid for a local review, where the target host is deliberately unknown.
type SetupChecks struct {
	WireGuard, LocalDNS, Gateway bool
	Peer                         string
	Addresses                    []netip.Addr
}

// CheckSetup reviews an already validated configuration without binding any
// listeners or sending queries. Only a gateway check reads admin credentials.
func (c *Config) CheckSetup(check SetupChecks) (string, error) {
	var report strings.Builder
	dns, port, _ := net.SplitHostPort(c.ListenAddr)
	ip, _ := netip.ParseAddr(dns)
	ip = ip.Unmap()
	if err := c.reviewDNS(check, ip, port, &report); err != nil {
		return "", err
	}
	fmt.Fprintf(&report, "Default primary resolver %s · ad filtering %s\n", c.defaultPrimary(), c.defaultAds())
	if len(c.Whitelist) > 0 {
		fmt.Fprintf(&report, "Warning: %d whitelist entries bypass filtering for all clients.\n", len(c.Whitelist))
	}
	if len(c.clientNetworks) == 0 {
		report.WriteString("DNS clients limited to loopback. Set allowed_clients to serve peers.\n")
	} else {
		fmt.Fprintf(&report, "DNS clients %v plus loopback\n", c.clientNetworks)
	}
	if c.MetricsAddr != "" {
		host, _, _ := net.SplitHostPort(c.MetricsAddr)
		if a, _ := netip.ParseAddr(host); !a.IsLoopback() {
			report.WriteString("Warning: metrics may be reachable beyond loopback. Consider metrics_addr: 127.0.0.1:8080.\n")
		}
	}
	if err := c.reviewWeb(check, &report); err != nil {
		return "", err
	}
	if check.Peer != "" {
		if err := c.reviewPeer(check, ip, &report); err != nil {
			return "", err
		}
	}
	return report.String(), nil
}

func (c *Config) reviewDNS(check SetupChecks, ip netip.Addr, port string, report *strings.Builder) error {
	if conflictsWithMetrics(c.ListenAddr, c.MetricsAddr) {
		return errors.New("metrics_addr conflicts with the DNS listener. Choose a separate port, for example 127.0.0.1:8080")
	}
	if strings.Trim(port, "0") == "" {
		return errors.New("set listen_addr to a fixed DNS port before deploying")
	}
	specific := ip.IsValid() && !ip.IsUnspecified()
	if check.LocalDNS && (port != "53" || (specific && ip.String() != "127.0.0.1")) {
		return errors.New("system DNS uses 127.0.0.1:53. Set listen_addr to 0.0.0.0:53 or disable use_local_dns in Ansible")
	}
	fmt.Fprintf(report, "DNS %s (UDP and TCP)\n", c.ListenAddr)
	if check.Gateway && specific && !slices.Contains(check.Addresses, ip) {
		if check.WireGuard {
			return fmt.Errorf("listen_addr %s is missing from wg0. Select its tunnel address or use 0.0.0.0:53", c.ListenAddr)
		}
		return fmt.Errorf("listen_addr %s is missing on this host. Assign the address or change listen_addr to avoid loopback fallback", c.ListenAddr)
	}
	if check.WireGuard {
		if err := c.checkTunnel(check, ip, port); err != nil {
			return err
		}
		if check.Gateway {
			fmt.Fprintf(report, "WireGuard wg0 is up at %v\n", check.Addresses)
		}
	}
	return nil
}

func conflictsWithMetrics(dns, metrics string) bool {
	if metrics == "" {
		return false
	}
	host, port, _ := net.SplitHostPort(dns)
	other, otherPort, _ := net.SplitHostPort(metrics)
	if strings.TrimLeft(port, "0") != strings.TrimLeft(otherPort, "0") {
		return false
	}
	a, _ := netip.ParseAddr(host)
	b, _ := netip.ParseAddr(other)
	return host == "" || other == "" || a.IsUnspecified() || b.IsUnspecified() || a.Unmap() == b.Unmap()
}

func (c *Config) checkTunnel(check SetupChecks, ip netip.Addr, port string) error {
	if port != "53" || ip.IsLoopback() {
		return errors.New("WireGuard peers need DNS on port 53. Use listen_addr: 0.0.0.0:53 or the gateway tunnel address on port 53")
	}
	usable := false
	for _, p := range c.clientNetworks {
		if p.Bits() == 0 {
			return errors.New("allowed_clients grants an entire address family. Replace /0 with your WireGuard peer networks")
		}
		if p.Addr().IsLoopback() || p.Addr().IsMulticast() || (p.IsSingleIP() && p.Addr().IsUnspecified()) {
			continue
		}
		if ip.IsValid() && !ip.IsUnspecified() && p.Addr().BitLen() != ip.BitLen() {
			continue
		}
		if !check.Gateway || usableOnTunnel(p, ip, check.Addresses) {
			usable = true
		}
	}
	if !usable {
		return errors.New("no WireGuard peers can use DNS. Check listen_addr and set allowed_clients to the actual peer network, for example [10.99.0.0/24]. Check that DNSFILTER_CONFIG selects your private file")
	}
	return nil
}

// A gateway may have a /32 or /128 and route separate peer subnets.
// Compare address families without inferring access from the interface mask.
func usableOnTunnel(p netip.Prefix, bind netip.Addr, addresses []netip.Addr) bool {
	if p.IsSingleIP() && slices.Contains(addresses, p.Addr()) {
		return false
	}
	for _, a := range addresses {
		if a.BitLen() == p.Addr().BitLen() && (!bind.IsValid() || bind.IsUnspecified() || a == bind) {
			return true
		}
	}
	return false
}

func (c *Config) reviewWeb(check SetupChecks, report *strings.Builder) error {
	d := c.Dashboard
	if !d.Enabled {
		report.WriteString("Dashboard and administration disabled\n")
		return nil
	}
	listeners := []string{d.ListenAddr}
	if d.Admin.Enabled {
		listeners = append(listeners, d.Admin.ListenAddr)
	}
	for _, address := range listeners {
		ip := netip.MustParseAddrPort(address).Addr()
		if check.Gateway && !slices.Contains(check.Addresses, ip) {
			target := "this host"
			if check.WireGuard {
				target = "wg0"
			}
			return fmt.Errorf("web listener %s is unavailable. Use an address assigned to %s", address, target)
		}
		if check.WireGuard && ip.IsLoopback() {
			return errors.New("set the web listener to the private wg0 address so VPN peers can connect")
		}
	}
	if !c.dashboardHasClients(netip.MustParseAddrPort(d.ListenAddr).Addr()) {
		report.WriteString("Warning: no clients can open the dashboard. Review both allowed_clients lists.\n")
	}
	fmt.Fprintf(report, "Personal dashboard http://%s/\n", d.ListenAddr)
	if d.Admin.Enabled {
		fmt.Fprintf(report, "Administration %s/admin (login required)\n", d.Admin.Origin)
		for _, prefix := range d.admins {
			if !prefix.IsSingleIP() {
				report.WriteString("Warning: multiple addresses can attempt sign-in. Use /32 or /128 for one admin device.\n")
				break
			}
		}
		if check.Gateway {
			if _, _, err := loadAdmin(d.Admin); err != nil {
				return fmt.Errorf("check dashboard.admin credentials and permissions: %w", err)
			}
			report.WriteString("Admin hash, TLS key and certificate checked\n")
		}
	} else {
		report.WriteString("Administration disabled\n")
	}
	return nil
}

func (c *Config) dashboardHasClients(ip netip.Addr) bool {
	for _, p := range c.clientNetworks {
		if p.Addr().BitLen() != ip.BitLen() {
			continue
		}
		if c.Dashboard.AllowedClients == nil || slices.ContainsFunc(c.Dashboard.clients, p.Overlaps) {
			return true
		}
	}
	return false
}

func (c *Config) reviewPeer(check SetupChecks, bind netip.Addr, report *strings.Builder) error {
	addr, err := netip.ParseAddr(check.Peer)
	if err != nil || addr.Zone() != "" || !addr.IsGlobalUnicast() {
		return errors.New("provide a single peer IP such as 10.99.0.2, without a CIDR suffix")
	}
	addr = addr.Unmap()
	if check.Gateway && check.WireGuard && !usableOnTunnel(netip.PrefixFrom(addr, addr.BitLen()), bind, check.Addresses) {
		return errors.New("choose a peer IP distinct from the gateway and in a family served by wg0")
	}
	if !containsIP(c.clientNetworks, addr) {
		return fmt.Errorf("DNS refused for %s. Verify the peer IP and allowed_clients in the selected file", addr)
	}
	if bind.IsValid() && !bind.IsUnspecified() && (bind.IsLoopback() || addr.BitLen() != bind.BitLen()) {
		return fmt.Errorf("listen_addr cannot serve peer %s. Select a reachable address in the same IP family", addr)
	}
	fmt.Fprintf(report, "Peer %s is allowed to query DNS\n", addr)
	if d := c.Dashboard; d.Enabled {
		web := c.dashboardAllowed(addr)
		report.WriteString(peerAccess("Dashboard", web, "dashboard.allowed_clients"))
		if d.Admin.Enabled {
			report.WriteString(peerAccess("Admin", web && containsIP(d.admins, addr), "dashboard and dashboard.admin.allowed_clients"))
		}
	}
	return nil
}

func peerAccess(area string, granted bool, setting string) string {
	if granted {
		return area + " network access allowed\n"
	}
	return area + " network access denied. Check " + setting + " if this peer needs access.\n"
}
