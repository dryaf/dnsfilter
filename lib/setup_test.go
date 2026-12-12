package lib

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func TestWireGuardSetup(t *testing.T) {
	v4 := netip.MustParseAddr("10.99.0.1")
	v6 := netip.MustParseAddr("fd99::1")
	for _, tc := range []struct {
		listen, acl, peer string
		gateway           netip.Addr
		problem           string
	}{
		{"0.0.0.0:53", "10.99.0.0/24", "10.99.0.2", v4, ""},
		{"10.99.0.1:53", "10.88.0.2/32", "10.88.0.2", v4, ""},
		{"[fd99::1]:53", "fd99::/64", "fd99::2", v6, ""},
		{":53", "fd99::2/128", "fd99::2", v6, ""},
		{"127.0.0.1:53", "10.99.0.0/24", "", v4, "missing from wg0"},
		{"10.98.0.1:53", "10.99.0.0/24", "", v4, "missing from wg0"},
		{"0.0.0.0:53", "", "", v4, "allowed_clients"},
		{"0.0.0.0:53", "127.0.0.0/8", "", v4, "allowed_clients"},
		{"0.0.0.0:53", "10.99.0.1/32", "", v4, "allowed_clients"},
		{"0.0.0.0:53", "0.0.0.0/0", "", v4, "/0"},
		{"0.0.0.0:53", "fd99::2/128", "", v4, "allowed_clients"},
		{"0.0.0.0:0", "10.99.0.0/24", "", v4, "fixed DNS port"},
		{"0.0.0.0:1053", "10.99.0.0/24", "", v4, "port 53"},
		{"0.0.0.0:53", "10.99.0.0/24", "10.99.0.2/32", v4, "single peer IP"},
		{"0.0.0.0:53", "10.99.0.0/24", "10.98.0.2", v4, "refused"},
		{"0.0.0.0:53", "10.99.0.0/24", "10.99.0.1", v4, "distinct"},
	} {
		c := Config{ListenAddr: tc.listen}
		if tc.acl != "" {
			c.AllowedClients = []string{tc.acl}
		}
		if err := c.validateAccess(); err != nil {
			t.Fatal(err)
		}
		report, err := c.CheckSetup(SetupChecks{WireGuard: true, Gateway: true, Addresses: []netip.Addr{tc.gateway}, Peer: tc.peer})
		if tc.problem != "" {
			if err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Errorf("%+v: %v", tc, err)
			}
		} else if err != nil || !strings.Contains(report, "allowed to query DNS") {
			t.Errorf("%+v: %s %v", tc, report, err)
		}
	}
}

func TestSetupWebReview(t *testing.T) {
	dir := t.TempDir()
	c := Config{ListenAddr: ":53", AllowedClients: []string{"10.99.0.0/24"}, Dashboard: dashboardDefaults()}
	d := &c.Dashboard
	d.Enabled = true
	d.ListenAddr = "10.99.0.1:80"
	d.AllowedClients = []string{"10.99.0.2/31"}
	d.Admin = AdminConfig{Enabled: true, AllowedClients: []string{"10.99.0.2/32"}, ListenAddr: "10.99.0.1:8443", Origin: "https://admin.example.test:8443",
		TLSCertFile: filepath.Join(dir, "admin.crt"), TLSKeyFile: filepath.Join(dir, "admin.key"), PasswordHashFile: filepath.Join(dir, "admin.hash")}
	c.Database.Enabled = true
	if err := c.validateAccess(); err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{"10.99.0.2": "Admin network access allowed", "10.99.0.3": "Admin network access denied", "10.99.0.4": "Dashboard network access denied"} {
		report, err := c.CheckSetup(SetupChecks{WireGuard: true, Peer: ip})
		if err != nil || !strings.Contains(report, want) || strings.Contains(report, dir) {
			t.Errorf("%s: %v %s", ip, err, report)
		}
	}
	check := SetupChecks{WireGuard: true, Gateway: true, Addresses: []netip.Addr{netip.MustParseAddr("10.99.0.1")}}
	if _, err := c.CheckSetup(check); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Fatal(err)
	}
	testAdminFiles(t, dir)
	if report, err := c.CheckSetup(check); err != nil || !strings.Contains(report, "certificate checked") || strings.Contains(report, dir) {
		t.Fatal(report, err)
	}
	d.Admin.Enabled = false
	d.AllowedClients = []string{}
	if err := c.validateAccess(); err != nil {
		t.Fatal(err)
	}
	if report, err := c.CheckSetup(check); err != nil || !strings.Contains(report, "no clients") {
		t.Fatal(report, err)
	}
}

func TestSetupSystemDNS(t *testing.T) {
	c := Config{ListenAddr: "10.99.0.1:53"}
	if _, err := c.CheckSetup(SetupChecks{LocalDNS: true}); err == nil || !strings.Contains(err.Error(), "127.0.0.1:53") {
		t.Fatal(err)
	}
	if _, err := c.CheckSetup(SetupChecks{Gateway: true}); err == nil || !strings.Contains(err.Error(), "fallback") {
		t.Fatal(err)
	}
	c.ListenAddr = "0.0.0.0:53"
	c.MetricsAddr = "0.0.0.0:8080"
	c.Whitelist = []string{"confidential.test"}
	report, err := c.CheckSetup(SetupChecks{LocalDNS: true})
	if err != nil || !strings.Contains(report, "metrics") || !strings.Contains(report, "limited to loopback") || strings.Contains(report, "confidential.test") {
		t.Fatal(report, err)
	}
}

func TestSetupListenerConflict(t *testing.T) {
	c := Config{ListenAddr: ":53", MetricsAddr: "127.0.0.1:53"}
	if _, err := c.CheckSetup(SetupChecks{}); err == nil || !strings.Contains(err.Error(), "metrics_addr conflicts") {
		t.Fatal(err)
	}
	c.ListenAddr = "10.99.0.1:53"
	if _, err := c.CheckSetup(SetupChecks{}); err != nil {
		t.Fatal(err)
	}
}
