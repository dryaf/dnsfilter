package lib

import (
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

// Finding is the version 1 doctor wire format. Keep observations free of
// endpoints, raw errors, client data and credentials.
type Finding struct {
	Code              string `json:"code"`
	Severity          string `json:"severity"`
	Observed          int64  `json:"observed_unix"`
	Capability        string `json:"capability"`
	Consequence       string `json:"consequence"`
	Action            string `json:"action"`
	Verify            string `json:"verify"`
	CertificateSHA256 string `json:"certificate_sha256,omitempty"`
}

// Report severities distinguish unavailable checks from disabled capabilities.
const (
	Critical     = "Critical"
	Warning      = "Warning"
	Unknown      = "Unknown"
	Healthy      = "Healthy"
	Disabled     = "Disabled"
	recentWindow = 300
)

// Report contains ordered observations for a single inspection.
type Report struct {
	Version  int       `json:"version"`
	Findings []Finding `json:"findings"`
}

// Add records one observation with remediation and verification steps.
func (r *Report) Add(at time.Time, code, severity, capability, message, action, verify string) {
	r.Findings = append(r.Findings, Finding{Code: code, Severity: severity, Observed: at.Unix(), Capability: capability, Consequence: message, Action: action, Verify: verify})
}

// Sort prioritizes actionable faults and stamps the wire version.
func (r *Report) Sort() {
	r.Version = 1
	rank := map[string]int{Critical: 0, Warning: 1, Unknown: 2, Healthy: 3, Disabled: 4}
	slices.SortStableFunc(r.Findings, func(a, b Finding) int { return rank[a.Severity] - rank[b.Severity] })
}

func recent(now, at int64) bool { return at > 0 && at <= now && now-at <= recentWindow }

// Keep the last two outcomes together so concurrent completions cannot
// pair a new failure with an unrelated older failure.
type resolverHealth struct {
	mu     sync.Mutex
	sample exchangeSample
	window exchangeWindow
}

type exchangeSample struct {
	at              int64
	failed          bool
	previousFailure int64
}

func (h *resolverHealth) record(failed bool, elapsed time.Duration) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	next := exchangeSample{at: time.Now().Unix(), failed: failed}
	if failed && h.sample.failed {
		next.previousFailure = h.sample.at
	}
	h.sample = next
	h.window.add(failed, elapsed)
}

func (h *resolverHealth) snapshot() exchangeSample {
	if h == nil {
		return exchangeSample{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sample
}

func (s exchangeSample) status(now int64) (string, string) {
	switch {
	case !recent(now, s.at):
		return Unknown, "No recent response. Idle resolvers give no evidence of an outage."
	case !s.failed:
		return Healthy, "The last exchange succeeded."
	case s.previousFailure <= s.at && recent(now, s.previousFailure):
		return Warning, "Repeated failures in five minutes may interrupt filtering."
	default:
		return Unknown, "One recent failure. Wait for another exchange before concluding there is an outage."
	}
}

func (r *Report) resolvers(now time.Time, cfg *Config) {
	for _, name := range slices.Sorted(maps.Keys(cfg.Resolvers)) {
		severity, message := cfg.Resolvers[name].health.snapshot().status(now.Unix())
		role := strings.TrimPrefix(name, "resolver_")
		if !slices.Contains([]string{"unfiltered", "anti_ads", "anti_malware", "anti_porn"}, role) {
			role = "custom"
		}
		r.Add(now, "resolver.exchange", severity, "Resolver "+role, message, "Check gateway connectivity and resolver settings.", "Retry a peer lookup and check Diagnostics.")
	}
}

func stampHealth(at int64) string {
	if at <= 0 {
		return "none"
	}
	return time.Unix(at, 0).UTC().Format(time.RFC3339)
}

// Lists evaluates freshness without exposing feed locations or download errors.
func (r *Report) Lists(now time.Time, cfg *Config, sources []policy.Source) {
	const action = "Refresh the source or restore a known good revision."
	const verify = "Check the active revision in Lists and run -checkPolicy."
	for _, s := range sources {
		state, msg := Healthy, "An active revision is available."
		switch {
		case !s.Enabled:
			state, msg = Disabled, "This source is disabled."
		case s.Active == 0 || s.Entries == 0:
			state, msg = Warning, "No usable revision is loaded."
		default:
			if s.Success > now.Unix() {
				state, msg = Unknown, "Last success is in the future. Check the gateway clock."
			} else if s.Failures > 0 || s.Stale || s.LastError != "" {
				state, msg = Warning, "Refresh failed or overdue. The previous revision remains loaded."
			}
		}
		if s.Enabled {
			msg += fmt.Sprintf(" Last success %s. Next check %s.", stampHealth(s.Success), stampHealth(s.Next))
		}
		r.Add(now, "list.refresh", state, "List "+s.Name, msg, action, verify)
	}
	if cfg.FilterAds && (cfg.Blocklists.Mode == "hybrid" || cfg.Blocklists.Mode == "local") && !policy.DefaultListsReady(sources) {
		r.MissingDefault(now)
	} else if len(sources) == 0 {
		r.Add(now, "list.refresh", Disabled, "Local lists", "No sources configured.", "Enable a source to use local filtering.", verify)
	}
}

// MissingDefault reports a startup blocker for local ad filtering.
func (r *Report) MissingDefault(now time.Time) {
	r.Add(now, "list.default", Critical, "Default filtering", "A required default list is missing. Startup will fail.", "While stopped, use -offline -recoverLists -admin list, refresh and enable.", "Run -checkPolicy before restarting.")
}

func (r *Report) certificate(now time.Time, cfg AdminConfig, leaf *x509.Certificate, code string) {
	state, message := Healthy, "Valid for the configured origin."
	origin, _ := url.Parse(cfg.Origin)
	switch {
	case !cfg.Enabled:
		state, message = Disabled, "Administration is disabled."
	case leaf == nil || origin == nil || leaf.VerifyHostname(origin.Hostname()) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter):
		state, message = Critical, "Credentials are unreadable, invalid, expired or do not match the admin hostname. Admin access may fail."
	case leaf.NotAfter.Sub(now) <= 7*24*time.Hour:
		state, message = Critical, "Admin access expires within seven days."
	case leaf.NotAfter.Sub(now) <= 30*24*time.Hour:
		state, message = Warning, "Admin access expires within thirty days."
	}
	if leaf != nil {
		message += " Expires " + stampHealth(leaf.NotAfter.Unix()) + "."
	}
	r.Add(now, code, state, "Admin TLS", message, "Renew externally, check files with -checkGateway and restart the service.", "Compare loaded and on-disk expiry and open the admin origin.")
	if leaf != nil {
		r.Findings[len(r.Findings)-1].CertificateSHA256 = fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
	}
}

// MergeRuntime compares the certificate in memory with the validated public
// certificate on disk. A renewal can keep the same expiry date.
func (r *Report) MergeRuntime(now time.Time, live []Finding) {
	var saved string
	for _, f := range r.Findings {
		if f.Code == "admin.files" {
			saved = f.CertificateSHA256
		}
	}
	for _, f := range live {
		if f.Code == "admin.loaded" && saved != "" && saved != f.CertificateSHA256 {
			r.Add(now, "admin.reload", Warning, "Admin TLS", "The service has not loaded the current certificate.", "Validate credentials with -checkGateway and restart the service.", "Run -doctor again and verify the admin origin.")
		}
	}
	r.Findings = append(r.Findings, live...)
}

// AdminFiles validates the files independently of the certificate in memory.
func (r *Report) AdminFiles(now time.Time, cfg AdminConfig) {
	var leaf *x509.Certificate
	if cfg.Enabled {
		if _, cert, err := loadAdmin(cfg); err == nil {
			leaf = cert.Leaf
		}
	}
	r.certificate(now, cfg, leaf, "admin.files")
}

// Space applies the snapshot and migration thresholds to a disk sample.
func (r *Report) Space(now time.Time, m storage.Metrics) {
	state, msg := Healthy, "Room for a snapshot and migration at last sample."
	if m.SizeBytes < 0 || m.WALBytes < 0 {
		state, msg = Unknown, "Database size unavailable."
	} else if m.FreeBytes < 1<<20 {
		state, msg = Critical, "Less than 1 MiB free. SQLite writes and restarts may fail."
	} else if uint64(m.SizeBytes)+uint64(m.WALBytes) > (m.FreeBytes-1<<20)/2 {
		state, msg = Warning, "Insufficient room for a snapshot and migration."
	}
	r.Add(now, "storage.space", state, "SQLite", msg, "Free space on the database volume.", "Run -checkDatabase and -checkPolicy.")
}

func (r *Report) events(now time.Time, code, capability, message string, last int64) {
	state := Warning
	if last > now.Unix() {
		state, message = Unknown, "Event time is in the future. Check the clock."
	} else if !recent(now.Unix(), last) {
		state, message = Healthy, "No failures recorded in the last five minutes."
	}
	r.Add(now, code, state, capability, message, "Check disk space, directory permissions and service logs.", "Run -checkPolicy and recheck after five minutes.")
}

func (p *DNSFilter) runtimeReport(store *storage.Store) Report {
	now := p.now()
	var r Report
	r.resolvers(now, p.Config)
	r.certificate(now, p.Config.Dashboard.Admin, p.adminLeaf, "admin.loaded")
	if m := p.manager.Load(); m != nil {
		r.Lists(now, p.Config, m.Sources())
	} else if !p.Config.Database.Enabled {
		r.Lists(now, p.Config, nil)
	}
	if store == nil {
		r.Add(now, "storage.space", Disabled, "SQLite", "Persistent storage is off.", "Enable storage only if needed.", "Check database.enabled.")
	} else {
		r.Space(now, store.Metrics())
		write, maintenance := store.LastFailures()
		r.events(now, "storage.write", "SQLite writes", "Recent transaction failures may prevent policy changes.", write)
		r.events(now, "storage.maintenance", "SQLite maintenance", "Checkpoint or sampling failed. WAL files may grow.", maintenance)
	}
	if p.Config.Statistics.enabled() {
		r.events(now, "statistics.drops", "Statistics", "Optional statistics were dropped. DNS serving continues.", p.reporting.lastDrop.Load())
	} else {
		r.Add(now, "statistics.drops", Disabled, "Statistics", "Persistent reporting is off.", "Enable reporting only if needed.", "Check statistics settings.")
	}
	r.Sort()
	return r
}

func loopbackMetrics(address string) bool {
	addr, err := netip.ParseAddrPort(address)
	return err == nil && addr.Addr().IsLoopback()
}
