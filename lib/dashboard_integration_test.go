package lib

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dryaf/dnsfilter/internal/password"
)

func testAdminFiles(t *testing.T, dir string) *x509.CertPool {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"admin.example.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := password.Generate(strings.NewReader(testPassword))
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(cert)
	for name, b := range map[string][]byte{"admin.crt": cert, "admin.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), "admin.hash": []byte(hash)} {
		if err = os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return pool
}

func TestDashboardListeners(t *testing.T) {
	dir := t.TempDir()
	ports := getFreeTestPorts(t, 4)
	cfg := fmt.Sprintf(`listen_addr: 127.0.0.1:%d
metrics_addr: 127.0.0.1:%d
allowed_clients: [127.0.0.1/32]
database:
  enabled: true
  path: %s/state/dns.db
resolver_unfiltered:
  protocol: udp
  addr: 127.0.0.1:9999
dashboard:
  enabled: true
  listen_addr: 127.0.0.1:%d
  admin:
    enabled: true
    allowed_clients: [127.0.0.1/32]
    listen_addr: 127.0.0.1:%d
    origin: https://admin.example.test:%d
    password_hash_file: %s/admin.hash
    tls_key_file: %s/admin.key
    tls_cert_file: %s/admin.crt
`, ports[0], ports[1], dir, ports[2], ports[3], ports[3], dir, dir, dir)
	path := filepath.Join(dir, "config.yml")
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := NewDNSFilter(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = p.RunContext(t.Context()); err == nil {
		t.Fatal("missing TLS files accepted")
	}
	roots := testAdminFiles(t, dir)
	admin := p.Config.Dashboard.Admin
	occupied, err := net.Listen("tcp", admin.ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.RunContext(t.Context()); err == nil {
		t.Fatal("occupied port accepted")
	}
	_ = occupied.Close()
	assertListenersClosed(t, p.Config.ListenAddr, p.Config.MetricsAddr)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.RunContext(ctx) }()
	waitForHealth(t, p.Config.MetricsAddr)
	checkWebListeners(t, p, roots, admin)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("shutdown timed out")
	}
	assertListenersClosed(t, p.Config.ListenAddr, p.Config.MetricsAddr)
	for _, addr := range []string{p.Config.Dashboard.ListenAddr, admin.ListenAddr} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = ln.Close()
	}
	if p.peers.Load() != nil {
		t.Fatal("peer state retained")
	}
}

func checkWebListeners(t *testing.T, p *DNSFilter, roots *x509.CertPool, admin AdminConfig) {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "admin.example.test", MinVersion: tls.VersionTLS13}}}
	defer client.CloseIdleConnections()
	for endpoint, want := range map[string]string{"http://" + p.Config.Dashboard.ListenAddr + "/": "No recent blocks", "https://" + admin.ListenAddr + "/admin": "Admin sign-in"} {
		req, err := http.NewRequestWithContext(t.Context(), "GET", endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		if req.URL.Scheme == "https" {
			req.Host = strings.TrimPrefix(admin.Origin, "https://")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || !strings.Contains(string(body), want) {
			t.Fatalf("%v %s", err, body)
		}
	}
}
