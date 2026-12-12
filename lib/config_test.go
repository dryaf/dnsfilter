package lib

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dryaf/dnsfilter/internal/storage"
)

func TestConfigRejectsUnusableConfigurations(t *testing.T) {
	base := "listen_addr: 127.0.0.1:0\nresolver_unfiltered:\n  addr: 127.0.0.1:853\n"
	for name, config := range map[string]string{
		"profiles without storage":     base + "profiles: {enabled: true}\n",
		"unknown profiles key":         base + "profiles: {enable: true}\n",
		"unknown database key":         base + "database: {enabled: true, cleanup: 1h}\n",
		"duplicate database flag":      base + "database: {enabled: true, enabled: false}\n",
		"relative database":            base + "database: {enabled: true, path: file.db}\n",
		"empty database path":          base + "database: {enabled: true, path: ''}\n",
		"unclean database path":        base + "database: {enabled: true, path: /tmp/../file.db}\n",
		"zero cleanup interval":        base + "database: {enabled: true, cleanup_interval: 0s}\n",
		"negative cleanup interval":    base + "database: {cleanup_interval: -1s}\n",
		"database without resolver":    "listen_addr: 127.0.0.1:53\ndatabase: {enabled: true}\n",
		"no resolvers":                 "listen_addr: 127.0.0.1:0\n",
		"missing malware resolver":     base + "filter_malware: true\n",
		"missing porn resolver":        base + "filter_porn: true\n",
		"missing ads resolver":         base + "filter_ads: true\n",
		"whitelist without unfiltered": "listen_addr: 127.0.0.1:0\nfilter_malware: true\nwhitelist: [example.com]\nresolver_anti_malware:\n  addr: 127.0.0.1:853\n",
		"null primary":                 "listen_addr: 127.0.0.1:0\nresolver_unfiltered: null\n",
		"null unused resolver":         base + "resolver_unused: null\n",
		"negative timeout":             base + "request_timeout: -1s\n",
		"duplicate timeout":            base + "request_timeout: 1s\nrequest_timeout: 2s\n",
		"negative capacity":            base + "cache_size: -1\n",
		"invalid listener":             strings.Replace(base, "127.0.0.1:0", "127.0.0.1:99999", 1),
		"missing listener":             strings.TrimPrefix(base, "listen_addr: 127.0.0.1:0\n"),
		"invalid metrics":              base + "metrics_addr: 127.0.0.1:not-a-port\n",
		"invalid client network":       base + "allowed_clients: [10.0.0.0/33]\n",
		"empty whitelist domain":       base + "whitelist: ['']\n",
		"invalid whitelist domain":     base + "whitelist: ['example..com']\n",
		"plaintext DoH":                base + "  url: http://resolver.example/dns-query\n",
		"relative DoH URL":             base + "  url: /dns-query\n",
		"zero upstream port":           strings.Replace(base, "127.0.0.1:853", "127.0.0.1:0", 1),
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "config.yml")
			if err := os.WriteFile(file, []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewDNSFilter(file, ""); err == nil {
				t.Fatal("invalid configuration was accepted")
			}
		})
	}
}

func TestConfigAcceptsSupportedResolverSelections(t *testing.T) {
	for name, extra := range map[string]string{
		"unfiltered":            "resolver_unfiltered:\n  addr: 127.0.0.1:853\n",
		"malware only":          "filter_malware: true\nresolver_anti_malware:\n  addr: 127.0.0.1:853\n",
		"porn includes malware": "filter_porn: true\nfilter_malware: true\nresolver_anti_porn:\n  addr: 127.0.0.1:853\n",
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "config.yml")
			if err := os.WriteFile(file, []byte("listen_addr: 127.0.0.1:0\n"+extra), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewDNSFilter(file, ""); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDatabaseDefaults(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		config := "listen_addr: 127.0.0.1:0\nresolver_unfiltered: {addr: '127.0.0.1:853'}\n"
		if enabled {
			config += "database: {enabled: true}\n"
		}
		file := filepath.Join(t.TempDir(), "config.yml")
		if err := os.WriteFile(file, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		filter, err := NewDNSFilter(file, "")
		if err != nil {
			t.Fatal(err)
		}
		want := DatabaseConfig{Enabled: enabled, Path: "/var/lib/dnsfilter/dnsfilter.db", CleanupInterval: time.Hour, FlushInterval: 5 * time.Second, Retention: storage.DefaultRetention()}
		if got := filter.Config.Database; got != want || len(filter.Config.Resolvers) != 1 {
			t.Fatalf("database=%+v resolvers=%v", got, filter.Config.Resolvers)
		}
	}
}

func TestBlocklistConfig(t *testing.T) {
	base := "listen_addr: 127.0.0.1:0\nresolver_unfiltered: {addr: '127.0.0.1:53'}\n"
	db := "database: {enabled: true}\n"
	for name, extra := range map[string]string{
		"missing storage":      "blocklists: {mode: local}",
		"missing ads resolver": db + "filter_ads: true\nblocklists: {mode: hybrid}",
		"wrong mode":           db + "blocklists: {mode: invalid}",
		"unknown key":          db + "blocklists: {source: invalid}",
		"unknown preset":       db + "blocklists: {seed_presets: [bogus]}",
		"negative TTL":         db + "blocklists: {block_ttl: -1s}",
		"invalid import":       db + "blocklists: {import_dir: ../imports}",
		"bad bootstrap":        db + "blocklists: {bootstrap_dns: dns.test:53}",
		"bad interval":         db + "blocklists: {retry_interval: 0s}",
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "config.yml")
			if err := os.WriteFile(file, []byte(base+extra+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := NewDNSFilter(file, ""); err == nil {
				t.Fatal("accepted invalid config")
			}
		})
	}
	file := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(file, []byte(base+db+"filter_ads: true\nblocklists: {mode: local}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDNSFilter(file, ""); err != nil {
		t.Fatal(err)
	}
}

func TestStatisticsConfig(t *testing.T) {
	base := "listen_addr: 127.0.0.1:0\nresolver_unfiltered: {addr: '127.0.0.1:853'}\n"
	invalid := []string{
		"statistics: {hourly: true}",
		"statistics: {upstream_observations: true}",
		"statistics: {save_all: true}",
		"database: {enabled: true, flush_interval: 0s}",
		"database: {enabled: true, retention: {statistics: 1m}}",
		"database: {enabled: true, retention: {upstream_observations: 0s}}",
		"database: {enabled: true, retention: {update_history: -1h}}",
		"database: {enabled: true, retention: {unrecognized: 1h}}",
	}
	file := filepath.Join(t.TempDir(), "config.yml")
	for _, bad := range invalid {
		if err := os.WriteFile(file, []byte(base+bad+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewDNSFilter(file, ""); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	good := base + "database: {enabled: true, retention: {upstream_observations: 2h}}\nstatistics: {hourly: true}\n"
	if err := os.WriteFile(file, []byte(good), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := ConfigFromFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err = cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.Statistics.UpstreamObservations || !cfg.Statistics.Hourly || cfg.Database.Retention.Observations != 2*time.Hour || cfg.Database.Retention.Statistics != 90*24*time.Hour {
		t.Fatalf("invalid collection defaults: %+v", cfg)
	}
}

func TestDashboardYAML(t *testing.T) {
	base := `listen_addr: 0.0.0.0:53
metrics_addr: 127.0.0.1:8080
allowed_clients: [10.99.0.0/24, 'fd00::/64']
resolver_unfiltered: {addr: '1.1.1.1:853'}
database: {enabled: true}
dashboard:
  enabled: true
  listen_addr: 10.99.0.1:80
`
	admin := `  admin:
    enabled: true
    allowed_clients: [10.99.0.2/32]
    listen_addr: 10.99.0.1:8443
    origin: https://admin.example.test:8443
    password_hash_file: /etc/dnsfilter/admin.hash
    tls_key_file: /etc/dnsfilter/admin.key
    tls_cert_file: /etc/dnsfilter/admin.crt
`
	file := filepath.Join(t.TempDir(), "dashboard.yml")
	read := func(s string) (*Config, error) {
		if err := os.WriteFile(file, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := ConfigFromFile(file)
		if err != nil {
			return nil, err
		}
		return cfg, cfg.Validate()
	}
	ip := netip.MustParseAddr("fd00::2")
	for extra, want := range map[string]bool{"": true, admin: true, "  allowed_clients: []\n": false, "  allowed_clients: ['fd00::1/128']\n": false} {
		cfg, err := read(base + extra)
		if err != nil || cfg.dashboardAllowed(ip) != want {
			t.Fatal(extra, err)
		}
	}
	for _, bad := range []string{
		base + "  invalid: true\n", base + "  history_ttl: 0s\n", base + "  history_size: 51\n", base + "  client_idle_ttl: -1h\n",
		strings.Replace(base, "10.99.0.1:80", "127.0.0.1:8080", 1),
		strings.Replace(base+admin, "database: {enabled: true}", "", 1),
		base + strings.Replace(admin, "https://", "http://", 1),
		base + strings.Replace(admin, ".test:8443", ".test:8443/path", 1),
		base + strings.Replace(admin, ".test:8443", ".test:443", 1),
		base + strings.Replace(admin, "[10.99.0.2/32]", "[]", 1),
		base + strings.Replace(admin, "/etc/dnsfilter/admin.hash", "admin.hash", 1),
	} {
		if _, err := read(bad); err == nil {
			t.Error("accepted invalid dashboard YAML", bad)
		}
	}
}

func TestAccessConfigSafety(t *testing.T) {
	const base = `listen_addr: 127.0.0.1:53
resolver_unfiltered: {addr: '127.0.0.1:53'}
database: {enabled: true}
allowed_clients: [10.99.0.0/24]
dashboard:
  enabled: true
  listen_addr: 10.99.0.1:80
  allowed_clients: [10.99.0.0/26]
  admin:
    enabled: true
    allowed_clients: [10.99.0.2/32]
    listen_addr: 10.99.0.1:8443
    origin: https://admin.example.test:8443
    password_hash_file: /admin.hash
    tls_key_file: /admin.key
    tls_cert_file: /admin.crt
`
	path := filepath.Join(t.TempDir(), "vpn.yml")
	check := func(raw string) error {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := ConfigFromFile(path)
		if err != nil {
			return err
		}
		return cfg.Validate()
	}
	if err := check(base); err != nil {
		t.Fatal(err)
	}
	for _, cidr := range []string{"10.99.0.0/24", "10.99.0.0/26", "10.99.0.2/32"} {
		for _, replacement := range []string{"null", "", "[null]", "[10.99.0.2/24]", "[]", "[10.23.0.0/16]"} {
			if err := check(strings.Replace(base, "["+cidr+"]", replacement, 1)); err == nil {
				t.Errorf("accepted %q for %s", replacement, cidr)
			}
		}
	}
	for _, suffix := range []string{"---\nallowed_clients: []\n", "---\n", "---\ninvalid["} {
		if err := check(base + suffix); err == nil {
			t.Fatal("accepted additional document")
		}
	}
	if err := check(strings.Replace(base, "10.99.0.2/32", "10.99.0.80/32", 1)); err == nil {
		t.Fatal("admin outside web ACL")
	}
	if err := check(strings.Replace(base, "10.99.0.2/32", "10.99.0.0/24", 1)); err != nil {
		t.Fatal("valid intersection", err)
	}
	if _, err := prefixes([]string{"fd00::1/64"}); err == nil {
		t.Fatal("IPv6 host bits accepted")
	}
}

func TestShippedAccessDefaults(t *testing.T) {
	cfg, err := ConfigFromFile("../config.yml")
	if err != nil {
		t.Fatal(err)
	}
	if err = cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Whitelist) != 0 || len(cfg.AllowedClients) != 0 || cfg.Dashboard.Enabled || cfg.Dashboard.Admin.Enabled {
		t.Fatal("shipped config grants access or bypasses filtering")
	}
}
