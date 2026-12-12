package policy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxBytes   = 32 << 20
	maxEntries = 1_000_000
	maxLine    = 4096
)

type candidate struct {
	names                    []string
	checksum, etag, modified string
	unchanged                bool
}

func parse(ctx context.Context, r io.Reader, format string) (candidate, error) {
	if format != "domains" && format != "wildcard" {
		return candidate{}, errors.New("unsupported format")
	}
	h := sha256.New()
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	reader := bufio.NewReaderSize(io.TeeReader(limited, h), maxLine)
	seen := make(map[string]bool)
	var result candidate
	var n, declared int
	for lineNo := 1; ; lineNo++ {
		if err := ctx.Err(); err != nil {
			return candidate{}, err
		}
		raw, err := reader.ReadSlice('\n')
		if limited.N <= 0 || err == bufio.ErrBufferFull {
			return candidate{}, errors.New("list exceeds byte or line limit")
		}
		if err == io.EOF && len(raw) == 0 {
			break
		}
		if err != nil {
			return candidate{}, errors.New("list truncated or missing final newline")
		}
		line := strings.TrimSpace(string(raw))
		name, err := parseLine(line, format, &declared)
		if err != nil {
			return candidate{}, fmt.Errorf("invalid %s entry on line %d: %w", format, lineNo, err)
		}
		if name == "" {
			continue
		}
		n++
		if n > maxEntries {
			return candidate{}, errors.New("too many entries")
		}
		if !seen[name] {
			seen[name] = true
			result.names = append(result.names, name)
		}
	}
	if err := validateCount(n, declared); err != nil {
		return candidate{}, err
	}
	result.checksum = fmt.Sprintf("%x", h.Sum(nil))
	return result, nil
}

func validateCount(n, declared int) error {
	if n == 0 || declared != 0 && declared != n {
		return errors.New("empty list or declared count mismatch")
	}
	return nil
}

func parseLine(line, format string, declared *int) (string, error) {
	if rest, ok := strings.CutPrefix(line, "# Number of entries:"); ok {
		count, err := strconv.Atoi(strings.TrimSpace(rest))
		if err != nil || count <= 0 {
			return "", errors.New("invalid entry count")
		}
		*declared = count
	}
	if line == "" || strings.HasPrefix(line, "#") {
		return "", nil
	}
	if format == "wildcard" {
		line = strings.TrimPrefix(line, "*.")
	}
	name, err := Canonical(line)
	if err != nil {
		return "", errors.New("expected a domain (hosts, browser rules and regex are unsupported)")
	}
	return name, nil
}

func (c Config) validateSource(location, format string) error {
	if format != "domains" && format != "wildcard" {
		return errors.New("format must be domains or wildcard")
	}
	if path, ok := strings.CutPrefix(location, "file:"); ok {
		if c.ImportDir == "" || !filepath.IsLocal(path) || filepath.Clean(path) != path || path == "." {
			return errors.New("file: needs a relative path under import_dir")
		}
		return nil
	}
	return validateURL(location)
}

func validateURL(location string) error {
	u, err := url.Parse(location)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Port() != "" && u.Port() != "443" {
		return errors.New("expected an HTTPS URL on port 443 without credentials, query or fragment")
	}
	if _, err = Canonical(u.Hostname()); err != nil {
		return errors.New("expected a public DNS hostname")
	}
	return nil
}

// In addition to Go's global-unicast check, exclude private, transition,
// documentation, benchmarking and shared ranges. Dial only the vetted IP.
var special = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 2001::/23 2001:db8::/32 2002::/16 3fff::/20") {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, prefix := range special {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

func newClient(bootstrap string) *http.Client {
	d := net.Dialer{Timeout: 5 * time.Second}
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, bootstrap)
	}}
	transport := &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second, MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || port != "443" {
				return nil, errors.New("invalid HTTPS endpoint")
			}
			ips, err := resolver.LookupNetIP(ctx, "ip", host+".")
			if err != nil {
				return nil, err
			}
			for _, ip := range ips {
				if !publicIP(ip) {
					continue
				}
				conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
			}
			return nil, errors.New("no reachable public address")
		}}
	return &http.Client{Timeout: 60 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (m *Manager) fetch(ctx context.Context, s Source) (candidate, error) {
	if err := m.config.validateSource(s.location, s.Format); err != nil {
		return candidate{}, err
	}
	if path, ok := strings.CutPrefix(s.location, "file:"); ok {
		return m.file(ctx, path, s.Format)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.location, nil)
	if err != nil {
		return candidate{}, errors.New("invalid request")
	}
	if s.etag != "" {
		req.Header.Set("If-None-Match", s.etag)
	}
	if s.modified != "" {
		req.Header.Set("If-Modified-Since", s.modified)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return candidate{}, errors.New("HTTPS fetch failed (check bootstrap DNS, connectivity and TLS)")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified && s.Active != 0 && (s.etag != "" || s.modified != "") {
		return candidate{unchanged: true}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return candidate{}, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if resp.ContentLength > maxBytes || strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") {
		return candidate{}, errors.New("oversized or HTML response")
	}
	data, err := parse(ctx, resp.Body, s.Format)
	data.etag = resp.Header.Get("ETag")
	data.modified = resp.Header.Get("Last-Modified")
	return data, err
}

func (m *Manager) file(ctx context.Context, path, format string) (candidate, error) {
	root, err := os.OpenRoot(m.config.ImportDir)
	if err != nil {
		return candidate{}, errors.New("cannot open import directory")
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return candidate{}, errors.New("cannot open file within import directory")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return candidate{}, errors.New("expected a regular file up to 32 MiB")
	}
	return parse(ctx, f, format)
}
