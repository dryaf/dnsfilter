# dnsfilter roadmap for WireGuard gateways

**Status** — v0.1.1 includes the DNS and rollback fixes described below. v0.2.0 is released. v0.3.0 through v0.6.0 are tagged locally. v0.7.0 setup and v0.8.0 everyday usability are implemented in this checkout. v0.9.0 operations, [v0.10.0 performance improvements](performance.md), [v0.12.0 dashboard improvements](dashboard.md) and [v0.13.0 filtering enhancements](local-filtering.md) are implemented in this checkout. The [v1.0.0 compatibility and distribution tooling](releases.md) is available for local verification. See the [installation and recovery guide](operations.md) for supported paths and checks.

The target is one Go service on a WireGuard gateway at `10.99.0.1`. A new peer in the configured VPN range gets DNS filtering and a private page automatically. An administrator can identify the rule responsible for a block, correct a false positive, update lists and check service health. Existing installations can keep using upstream filtering without a database or web listener.

## Release sequence

| Release | Deliverable | Ready to advance when |
| --- | --- | --- |
| v0.1.1 | DNS correctness and rollback fixes | The four review regressions have tests and the release can be rolled back |
| v0.2.0 | Optional SQLite storage, migrations and worker lifecycle | A restart, failed migration or busy database has a tested recovery path |
| v0.3.0 | Public lists, deduplication, custom rules and background refresh | Offline restart works and policy changes take effect without stale cache hits |
| v0.4.0 | Reliable block attribution, optional observations and hourly statistics | Counts reconcile across cache hits, retries and multiple filtering sources |
| v0.5.0 | Private client dashboard and authenticated administration | Two peers sharing DNS cache entries cannot see one another's activity |
| v0.6.0 | Filtering profiles by CIDR | Different policies for the same name stay isolated under concurrent traffic |
| v0.7.0 | Guided WireGuard setup and gateway preflight | A preview leaves live services untouched and invalid upgrades fail before activation |
| v0.8.0 | Guided profile editor, network assignment controls and block explanations | An admin can assign and test a policy without YAML and a peer can understand a block privately |
| v0.9.0 | Simplified installation, guided setup, health warnings and recovery tools | An operator can install, diagnose a failed upgrade and recover from SSH with the web UI unavailable |
| v0.10.0 | DNS performance, benchmarks and resilience | Bursts share safe lookups, resolver outages preserve filtering and a million-entry list can be replaced during reads |
| v0.12.0 | Dashboard and user experience | Peers can search blocks and request review privately. Administrators can compare activity and resolvers, test policy and undo a recent change on desktop or mobile. |
| v0.13.0 | Filtering enhancements | Scheduled global and profile rules respect cache boundaries. Hosts and domain-only Adblock feeds import atomically. CNAME, HTTPS and SVCB aliases follow local policy. |
| v1.0.0 | Stability, compatibility and distribution | Linux amd64 and arm64 archives reproduce exactly. Supported database upgrades, native service checks and staged rollback pass. |

Use each release as a deployable increment. The first useful local filtering release is v0.3.0. Ship it with upstream behavior as the default. Make switching this gateway to local filtering an explicit operator decision after measuring coverage.

## How a lookup should work

1. Check DNS access before recording any client activity. Normalize the socket address with `netip.Addr.Unmap()`. Take one immutable snapshot of the current rules and select the effective profile. Use the gateway default whenever routing is disabled or no profile applies.
2. Honor the existing exact, case-insensitive whitelist. A match uses the unfiltered resolver and its own cache scope. Preserve the existing failure behavior. A whitelist outage returns SERVFAIL.
3. Apply active custom rules and local lists before the shared answer cache. A local block ends the lookup without contacting an upstream. Generate the response for this request and keep it out of the shared answer cache.
4. For other queries, check the DNS cache, then run the selected upstream strategy on a miss. Keep DNSSEC, EDNS, cookie handling, UDP limits and TCP fallback intact. Check returned CNAME targets against local policy before serving fresh or cached answers.
5. Produce one final decision with the DNS message, outcome, reason, source and evidence. Record counters once per admitted client query. Return the response without waiting for SQLite, a list download or an HTTP handler.

Keep [the public resolver API](../lib/dnsfilter.go) compatible. Introduce a private result type shared by the network handler, cache and filtering code. Never put a client address, timestamp of a client's visit or history in a shared cache entry. The DNS cache's own storage and expiry times remain necessary.

**Expiry and retention are independent.** A DNS answer expires according to its remaining TTL. A local rule applies until removed, disabled or explicitly expired. Observations and history expire on their own schedules and never authorize future blocks. A fresh upstream verdict can clear a block while an older observation is still visible.

## v0.1.1 — Release the reviewed fixes

- [Resolver](../lib/resolver.go) and [cookies](../lib/cookies.go) validate the response flag, opcode, ID and complete question before accepting a reply or cookie challenge. Preserve the DoH zero-ID exception and original question casing.
- [Response writer](../lib/handler.go) strips upstream padding, enforces UDP limits and compresses TCP answers. An oversized UDP response can fall back to a minimal truncated reply. A TCP response that still cannot fit returns SERVFAIL.
- [Rollback](../tasks/rollback.yml) reports an incomplete recovery when stopping or restoring the service fails. Verify the service state and preserve the recovery directory.

**Release check** — Run the regression suites listed below from a clean release candidate. Record baseline latency, allocations, resident memory and upstream calls for cached, uncached and blocked queries. Keep this release free of schema and configuration changes.

## v0.2.0 — Storage and worker lifecycle

### Implementation scope

See the [storage and recovery guide](../README.md#optional-sqlite-storage) for the supported configuration and CLI. [Schema 1](../internal/storage/migrations/001_schema.sql) records migrations only. The maintenance worker checkpoints the WAL and samples metrics. Later releases add the updater, statistics writer, retention and corresponding configuration fields. No DNS queries, client identifiers or upstream verdicts are persisted in v0.2.0.

### Design requirements

1. Add typed configuration sections to [Config](../lib/config.go). Its inline resolver map would otherwise consume new top-level keys. Test old configurations, unknown fields in new sections, duplicate keys, invalid combinations and missing required resolvers. Keep [`-checkConfig`](../service/commands.go) side-effect free. It must work before the state directory exists.
2. Add a small internal storage package with versioned, embedded SQL migrations and a temporary-database test harness. Pin [modernc.org/sqlite](https://pkg.go.dev/modernc.org/sqlite) and test `CGO_ENABLED=0` builds for Linux amd64 and arm64. Verify the linked SQLite version includes the [WAL-reset fix](https://sqlite.org/wal.html#walreset).
3. Open the database once under `RunContext` when enabled. Use [WAL on local storage](https://sqlite.org/wal.html), foreign keys on every connection, a bounded busy timeout, one serialized writer and short read transactions. Track file size, WAL growth, free space and write failures. Never share a live database between gateway instances.
4. Supervise maintenance, updater and statistics workers with the service context. Move the existing [cache cleanup loop](../lib/cache.go) under cancellable ownership as well. On shutdown, stop accepting work, cancel downloads, finish or roll back transactions, drain pending counts within a deadline and close the database. Stay within the current six-second service stop budget or adjust and test all supervisor timeouts together.

### Data model introduced incrementally

| First release | Table or state | Key and purpose | Lifetime |
| --- | --- | --- | --- |
| v0.2.0 | Schema version | Ordered migration ID and application time | Database lifetime |
| v0.3.0 | `domains` | Unique canonical ASCII DNS name shared by rules and sources | Delete when unreferenced |
| v0.3.0 | `blocklists` | Stable ID, format, enabled flag, active revision, URL or file, ETag, last success and error | Until removed |
| v0.3.0 | `domain_sources` | Unique list, revision, domain and match type | Active revision plus one rollback revision per list |
| v0.3.0 | `custom_rules` | Scope, domain, match type, action, comment and optional expiry | Until deleted or expired |
| v0.3.0 | `update_history` | Job ID, list ID, timestamps, status, counts and checksum | 30 days |
| v0.4.0 | `upstream_observations` | Unique domain, resolver role, evidence and query type. First seen, last seen, count and expiry | Off by default, 7 days when enabled |
| v0.4.0 | `statistics_hourly` | UTC hour, outcome, source and count. No client or domain keys | 90 days when enabled |
| v0.5.0 | `settings` | Validated runtime preferences and revision for concurrent edits | Until reset |
| v0.6.0 | `profiles` and assignments | Named policy, list selections and unique network prefixes | Until removed |

Use UTC timestamps and index expiry columns and list membership lookups. Add each table with the release that consumes it. Run bounded cleanup hourly, including orphaned domains and abandoned staging revisions. Exclude expired data immediately when reading. Enforce temporary rule expiry during lookup even if cleanup has stalled. A rule added for one hour must stop applying after one hour.

### Deployment and recovery

- **Systemd** — Provision a service-owned `/var/lib/dnsfilter` with mode `0700` and private database files. Update the [unit template](../templates/dns-filter.service.j2) and [Ansible tasks](../tasks/deploy.yml). Keep the binary, YAML and credentials outside the writable state directory.
- **Rootless Podman** — Keep the [image](../Containerfile) and config read-only. Add a dedicated persistent directory mount to the [deployment example](../deploy.yaml.example) and local run instructions, writable by the mapped UID 65532. Mount the directory so WAL and shared-memory files survive alongside the database. Keep state outside release directories and image build contexts.
- **Upgrades** — Check free space and schema compatibility before live changes. Quiesce writes and create a verified [SQLite backup](https://sqlite.org/backup.html) before migration. Never copy just the main file from a live WAL database. Apply migrations transactionally, reject unknown newer schemas and preserve the original on failure.
- **Rollback** — Both deployment paths must pair the previous binary and config with a compatible database. If restoration is needed, stop the candidate, preserve its state for diagnosis, restore the verified snapshot into a clean directory, verify ownership, restart and probe both DNS transports. Retain recovery files on any failure. A first install has no previous database. Never delete unrelated existing state. Config-only deployments must preserve runtime changes.

**Release check** — Exercise fresh install, repeated startup, previous-version upgrade, interrupted migration, incompatible schema, read-only directory, disk exhaustion, backup restore and container replacement. With storage disabled, confirm that no directory or database is created. A startup failure with required state must be explicit. A runtime write failure must leave the last committed policy serving DNS.

## v0.3.0 — Local filtering and public lists

See the [operator guide](local-filtering.md) for supported settings, commands, limits and recovery. [Schema 2](../internal/storage/migrations/002_policy.sql) adds list revisions, domain membership, custom rules and update history. The [policy package](../internal/policy) owns updates and publishes immutable snapshots for [DNS lookups](../lib/policy.go).

### Modes and rule semantics

| Mode | On a local list match | On a miss | Required state |
| --- | --- | --- | --- |
| `upstream` | Public lists inactive | Existing primary and ads resolver behavior | Current config remains sufficient |
| `hybrid` | Block locally | Primary and ads resolver in parallel | SQLite, active lists and ads resolver |
| `local` | Block locally | Primary resolver only | SQLite and active lists |

Keep `filter_ads` as the switch for the ad-filtering strategy. With it disabled, skip public ad lists and the ads resolver. Preserve current primary selection through `filter_porn` and `filter_malware`. The current [resolver validation](../lib/config.go) must stop requiring `resolver_anti_ads` in local mode. Validate the unfiltered resolver whenever an exception can use it.

Use this precedence for the initial global policy.

1. Existing YAML whitelist, which continues to bypass all filters.
2. Active administrator rules. An explicit allow bypasses local lists while retaining primary malware and family filtering. Skip the ads resolver for this exception. A deny blocks immediately. Show the difference between this exception and the YAML whitelist in the UI.
3. Enabled public lists, followed by upstream policy for remaining requests.

Match exact domains or a domain and its subdomains on DNS label boundaries. Prefer the most specific custom rule. Reject contradictory rules at the same scope and specificity. Never infer a parent-domain block from a single observed hostname. Canonicalize case and trailing dots consistently. Validate internationalized names using a defined ASCII conversion and reject invalid list entries. Keep exact and suffix semantics distinct throughout import, lookup and export.

For local blocks, initially synthesize NXDOMAIN with a short, configurable negative lifetime, proposed at 60 seconds. Supply an appropriate SOA for negative caching and [EDE 17 Filtered](https://www.rfc-editor.org/rfc/rfc8914.html#section-4.18) for EDNS clients. Clear AD on synthesized replies. Cover A, AAAA, HTTPS, SVCB, MX and TXT. Preserve existing handling of signed exchanges and define a tested refusal path where a local rewrite would invalidate authentication. A client that already cached an answer may keep it until expiry.

### Sources and refresh worker

Start with one opt-in preset, [HaGeZi Multi Normal](https://github.com/hagezi/dns-blocklists#readme), using its Wildcard Domains format. Document its broad coverage and [license](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE). Fetch the list at runtime. Add other presets after measuring false positives. Support explicit plain-domain and wildcard-domain formats first. Reject unsupported hosts files, browser rules, exception syntax and regular expressions with a clear error.

1. **Bootstrap** — Start in upstream mode and preload a validated revision before switching to local or hybrid. Provide a one-shot import/refresh command using the same updater as the scheduled job. Support a local file for offline setup. Resolve download hosts through an explicit bootstrap path that works when system DNS points to this proxy.
2. **Schedule** — Load the last good revision before serving. Check due lists immediately, then every 24 hours with jitter. Use conditional HTTP requests, preserve data on 304 and retry failures with capped backoff starting at 30 minutes. Coalesce manual and scheduled jobs for the same source.
3. **Fetch** — Limit time, redirects, decompressed bytes, line length and entry count. Use HTTPS with normal certificate verification. Restrict destinations and validate the actual address used to connect, following [OWASP guidance on server-side requests](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html). Limit file imports to a configured directory. Keep source credentials out of URLs, logs and UI responses.
4. **Validate** — Parse into an inactive revision. Reject HTML, empty or truncated files, malformed rules, and suspicious count drops. Hold large changes for explicit review. Record checksum, counts, source revision and outcome. Test representative positive and negative matches against the candidate.
5. **Publish** — Compile a deduplicated immutable index away from DNS handlers. Start with Go maps and label-boundary suffix lookups. Keep all contributing list IDs. Serialize publication with admin edits, recheck the expected revision, commit the active revision pointer, then atomically swap the prepared index. Rebuild from committed state on restart. A failed operation leaves the old index usable.
6. **Recover** — Keep the previous good revision for manual rollback. Report stale lists and update failures. Reject activation when a required source has no usable revision. Continue serving the previous revision when a refresh fails.

### Rule changes and cache expiry

Extend the existing request key with the policy generation and resolution path, including any exception. Change the generation for edits, mode changes, list activation and rollback. Recheck CNAME targets on cache hits. Old in-flight requests may finish under their original snapshot but cannot populate the new generation.

Cap both cache lifetime and downstream TTL by the remaining lifetime of a temporary rule that determined the result. For example, an exception with 20 seconds left overrides a 300-second positive answer for at most 20 seconds. At expiry, the next request must follow the ordinary policy, even if the maintenance worker has not run. Do the same for CNAME exceptions and negative responses to temporary denies. Existing answers already cached by clients before a policy change cannot be recalled.

Deliver a local administration command in this release for listing revisions, refreshing a source, adding or revoking a rule and rolling back a list. Route live operations to the service's single writer through a restricted local socket. Permit offline imports only with exclusive ownership of the state directory. Reuse these operations in v0.5.0 so an operator can still repair a bad rule when the dashboard is unavailable.

**Release check** — Test duplicates across two lists, removal from only one, suffix boundaries, custom exceptions, cached positive answers followed by new blocks, CNAME matches, stale fetches, concurrent updates, cold starts and offline restarts. Confirm zero upstream lookups for direct local matches. Benchmark memory during replacement with both indexes resident.

## v0.4.0 — Attribution, observations and statistics

### Decide what counts as a block

See the [statistics and privacy guide](statistics.md) for configuration, metrics, admin commands and recovery. The [resolver](../lib/resolver.go) preserves legacy selection precedence for NXDOMAIN. The [reporting decision](../lib/decision.go) is kept with the [cached answer](../lib/cache.go) after removing OPT records. [Schema 3](../internal/storage/migrations/003_statistics.sql) stores optional aggregate counts and upstream evidence.

| Evidence | Display and count | Persistent observation |
| --- | --- | --- |
| Local rule or list match | One confirmed block with matching source IDs | None needed |
| Policy EDE on the selected filtering response, including NXDOMAIN | Confirmed policy block with resolver role and EDE code | Eligible if opted in |
| Unspecified address from a filtering resolver without explicit EDE | Show separately as an inferred block | Exclude initially |
| Ordinary NXDOMAIN, NODATA, unfiltered zero address or whitelist response without policy evidence | Ordinary lookup | None |
| Timeout, malformed response or upstream failure without a confirmed block | Failure | None |

Use the label “Family filter” for Cloudflare `1.1.1.3`. It covers [malware and adult content](https://developers.cloudflare.com/1.1.1.1/ip-addresses/). A resolver name alone cannot identify the category. Show the matched list name when available, even when it covers multiple categories. Keep raw EDE text out of stored records and pages.

Save the decision alongside the cached DNS message before stripping OPT. Its expiry follows the answer. Preserve the existing public cache methods. Count cache hits as new client requests. Only a fresh, validated upstream observation may extend `last_seen` and the observation expiry. Never pass an observation back into the rule engine.

### Accounting and privacy

- Count one admitted DNS query with a valid question as a request, whether answered from cache or upstream. A separate TCP retry counts again. Internal resolver attempts, cookie retries, rejected clients, loopback readiness probes and page views do not contribute to peer statistics.
- Assign one primary reason per block using deterministic policy order. Keep all matched sources for explanation. Compute the displayed block percentage from confirmed blocks divided by total admitted requests. Show zero for a new client and report inferred blocks separately.
- Preserve existing global `/metrics` fields and document their legacy semantics. Add clearly named counters for confirmed and inferred decisions, failures, queue drops, update age and active list sizes. Never label metrics with domains, client addresses or arbitrary URLs.
- Batch anonymous hourly counts and opted-in observations through a bounded queue. Flush every five seconds or at a batch limit. On saturation, count dropped events and expose degraded statistics. Configuration and rule edits require acknowledged commits and must never be discarded as telemetry.
- Keep upstream observations disabled by default. Deduplicate using the database key above. Store no client IDs, addresses, complete DNS packets or successful query history. A blocked hostname can still reveal sensitive interests on a small VPN. Limit access to authorized administrators, provide a purge action and document backup retention.
- Audit the current request logger, whitelist messages, resolver errors and panic logs before enabling collection. Remove domain and client IP pairs, raw upstream text and credentials from routine logs. Test captured service and HTTP logs. Database cleanup does not remove copies in journals or backups.

**Release check** — With a fake clock, replay one fresh policy response, two cache hits from different peers and an ordinary NXDOMAIN. Expect four requests, three confirmed blocks, one upstream observation if enabled, and no refresh of its expiry on hits. Verify a later allowed answer is served immediately after DNS expiry. Exercise hour boundaries, retention, queue saturation, storage outages and shutdown during a flush.

## v0.5.0 — Private dashboard and administration

See the [dashboard operator guide](dashboard.md) for deployment, authentication and recovery. [Schema 4](../internal/storage/migrations/004_settings.sql) stores a display preference and the shared edit revision. [Peer history](../lib/peers.go) lives only in memory.

### Client identity and access

Use the source address of each UDP, TCP or HTTP connection. Ignore `Forwarded`, `X-Forwarded-For`, URL selectors and cookies for peer identity. Require stable, unique tunnel addresses under the gateway's [WireGuard AllowedIPs](https://www.wireguard.com/#cryptokey-routing). Both DNS and HTTP must reach the gateway with the peer source preserved. Devices sharing a peer or source NAT share a view. IPv4 and IPv6 addresses have separate views initially. Clear the address's state before reassignment, initially by restarting the service.

| Resource | Access rule |
| --- | --- |
| DNS on port 53 | Existing global `allowed_clients` CIDRs and loopback |
| Personal page on `10.99.0.1:80` | Inherit explicit global CIDRs. An optional dashboard list can only narrow them. An explicitly empty dashboard list denies access |
| Admin entry at `/admin` on port 80 | Only eligible admin addresses get a link or redirect to a fixed configured HTTPS origin. Accept no credentials or mutations here |
| Authenticated management on the VPN HTTPS listener | Dashboard eligibility, explicit nonempty admin CIDRs and a valid authenticated session |
| Health and global metrics | Separate loopback listener at `127.0.0.1:8080` for this gateway |

Do not carry the implicit DNS loopback allowance into either UI. Validate CIDRs, port conflicts and exact private bind addresses. Reject wildcard web listeners and fail startup on a missing configured interface or bind error. Avoid the existing DNS listener's fallback for the web listeners. Require real `wg0` ingress restrictions on the host as well as application checks. Restrict packets claiming the WireGuard source range to the intended interface.

The [Ansible firewall helper](../tasks/web_firewall.py) adds interface-scoped rules for enabled web ports and reconciles tagged web rules on disable or rollback. For Podman, document equivalent host rules, WireGuard startup ordering and read-only mounts for admin secrets. Give each web server bounded read, write and idle timeouts and include it in coordinated shutdown. Verify readiness without reading a peer's private history.

### Personal page

Build a separate read-only `net/http` mux with `html/template`, embedded CSS and optional vanilla JavaScript. Show current totals, confirmed percentage, inferred blocks, breakdown by filter, start of the counting period and recent blocked domains with timestamp and reason. Include an empty state and explain that DNS requests include background app traffic. Refreshing the page reads only that peer's snapshot.

Maintain a concurrency-safe in-memory record per eligible address. Allocate on the first permitted DNS query. Keep up to 50 blocked events for 15 minutes by default. Hide expired events immediately, prune them periodically and evict clients after 24 hours of DNS inactivity. Cap the store at 256 clients and evict the least recently active at capacity. Page views do not extend retention. Counters survive event expiry and reset on eviction or restart. Render a copy outside the lock. Disabling the dashboard disables collection.

Reject unexpected Host values, unknown paths and unsupported methods. Escape domain text, set `Cache-Control: no-store`, restrict framing and content sources, and load no external assets. Expose no client enumeration, global data, admin API or user-selectable address on the personal page. No browser interception is needed. A user can bookmark the page and open it after a failed HTTPS lookup.

### Administration

Ship read-only diagnostics before enabling changes. Reuse management functions from the updater and rule engine. Do not have HTTP handlers edit YAML or issue arbitrary SQL.

| Page | Initial capabilities |
| --- | --- |
| Overview | Aggregate counts, active client count, cache performance, policy revision, list freshness and database health |
| Lists | Inspect sources and job history, preview changes, refresh now, enable, disable and restore the previous revision |
| Rules | Search a domain against the active snapshot, explain matching sources, add or remove a scoped exception or deny with an optional expiry |
| Diagnostics | Resolver status, update errors, queue drops, last successful maintenance and optional aggregate observations |

Admin access is off by default. The implementation keeps the requested port 80 entry point and uses a separate VPN-only HTTPS listener for login and management. Use a configured hostname and certificate or leave admin disabled. A certificate can be obtained externally via [DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge) without exposing the web listener publicly. Keep secrets in restricted files and out of SQLite, the repository and API responses.

Use [Argon2id password hashes](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), rate-limited logins, short-lived [server-side sessions](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html), Secure, HttpOnly and SameSite cookies, origin validation and [CSRF tokens](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html). Check network permissions on every request. Invalidate sessions on logout, expiry or restart. Require revision checks on edits and return a conflict on stale submissions. Show success only after durable commit and policy publication. Keep client histories inaccessible even to administrators.

**Release check** — Use two peers with distinct blocked names and a shared cached answer. Verify both histories and counts, forged identity headers, unexpected hosts, admin CIDR denial, invalid credentials, expired sessions, CSRF failures, empty state, event expiry, escaped page content and outside-VPN denial. Confirm disabling the UI leaves DNS responses unchanged. Test listener bind failures, ordering after WireGuard startup and coordinated shutdown.

## v0.6.0 — Filtering profiles by network

See the [profile operator guide](profiles.md) for the policy document, preview and rollback workflow. [Schema 5](../internal/storage/migrations/005_profiles.sql) persists profiles and assignments. [Schema 6](../internal/storage/migrations/006_list_scope.sql) separates default list membership from availability to profiles. The [profile selector](../internal/policy/profiles.go) and [DNS lookup plan](../lib/policy.go) use one snapshot per request. YAML controls the routing switch. The CLI and authenticated dashboard share the same validation and apply operation.

- Give every admitted peer the default policy automatically. Add optional CIDR assignments for groups such as family devices or work devices. A single address can use a /32 or /128 override.
- Select the longest matching prefix for the normalized client IP. Reject duplicate conflicting assignments, unknown profiles, missing resolver dependencies and invalid rule references. Profile selection never grants DNS or administrative access.
- Start with profile-specific primary resolver selection, ad mode, enabled list IDs and custom rules. Preserve the global YAML whitelist and global administrative restrictions. Resolve profile rules only after global rules. Show the effective policy and winning rule in diagnostics.
- Share immutable domain data across profiles. Include effective profile ID and revision in answer cache keys. Invalidate affected generations on edits. Keep peer statistics address-scoped and expose no other profile's history.
- Preview how many assignments change before an edit. Publish all affected rules and assignments together. Restore the last committed version on restart.

**Release check** — Alternately query the same name from two peers with opposing policies, then reverse query order and run concurrently during a profile change. Verify correct answers, CNAME handling, cache separation, TTLs and attribution. Test IPv4, IPv6, overlapping CIDRs, unassigned clients, disabled profiles and rollback to the default.

## v0.7.0 — Guided WireGuard setup and upgrades

The [WireGuard guide](wireguard-setup.md) covers first installation, preflight and upgrades. Keep the shipped YAML loopback-only for client access. Create a private file only on explicit request. Preserve an existing operator configuration and validate the selected peer against the configured access lists.

- Review settings locally without opening gateway files. Keep the existing JSON configuration checks compatible.
- Verify interface addresses, admin files and stored policy on the gateway before activation. Check dashboard firewall requirements without writing rules.
- Use the same preflight for previews, full deployments and config-only changes. Keep live UDP and TCP probes and rollback after activation.

**Release check** — Exercise fresh and existing state, failed migration or invalid policy, missing WireGuard addresses, an inactive firewall, conflicting local files and a rejected peer. Verify that preview and early rejection leave the unit, resolver, database, firewall and running service alone. Recheck real peer connectivity on staging.

## v0.8.0 — Guided profiles, network assignments and block explanations

See the [guided editor](profiles.md#guided-editor) and [private block explanations](dashboard.md#understand-a-block). This milestone keeps schema 6 and the existing profile CLI.

**User goal** — Give the VPN a family policy, make an exception for one work device and understand why a domain was blocked. The common path should require no YAML, subnet arithmetic for a single device or knowledge of DNS error codes.

### 1. Make the current policy visible

Start at **Administration → Profiles**. Show the effective gateway defaults, whether profile routing is active, each profile's effective filters and the number of assignments. Distinguish **Active**, **Disabled**, **Unassigned** and **Saved, routing off**. When routing is off, explain how to enable `profiles.enabled` and run preflight. Saving a profile must never switch on routing or expand network access.

For an empty installation offer **Create a profile** and **Check a device**. Keep **Advanced YAML** available for bulk edits, import and recovery. The guided editor and YAML view must represent the same complete [policy document](profiles.md). Switching views preserves edits. If YAML cannot be represented, keep the original text and identify the problem before switching.

### 2. Build the guided editor on the existing policy engine

| Step | What the administrator sees | Guardrail |
| --- | --- | --- |
| Create or edit | Profile ID, enabled state, **Duplicate** and **Disable** | New profiles inherit defaults. Duplication copies settings only and requires a new ID. Keep existing IDs stable. |
| Select filters | Show the inherited value alongside each primary resolver and ad mode. Explain what protection changes. | Disable unavailable choices with a reason. Require active lists for local or hybrid mode. Link to **Lists** when empty. Highlight unfiltered DNS and reduced protection. |
| Add a rule | Domain, explicit **Allow** or **Block**, exact or subdomains, duration and UTC expiry | Default to exact and 15 minutes. Require an explicit permanent choice. Freeze the absolute expiry at preview. Explain global precedence and that Allow retains primary protection. |
| Assign devices | Choose **One device** or **Network**, then a profile or **Gateway default** | Accept a plain IP for one device and generate `/32` or `/128`. Require an explicit network prefix for a range. Never discover peers from activity. |
| Review and apply | Show old and proposed values, affected assignments and exceptions that change behavior | Require a fresh preview and explicit **Apply changes**. Enter, Back, mode switches and diagnostic checks must never commit a draft. |

Use server-rendered forms and native controls in [the profile templates](../lib/web/profiles.html). Keep the existing script-free content security policy. Each edit updates a bounded draft and re-renders the form. Preserve the full document when editing a single row. Keep drafts in the authenticated exchange, outside URLs, logs and browser storage. Show inline errors next to the relevant field and a linked error summary. Support keyboard navigation and a 375 px viewport.

Route every draft through the existing [profile validation, preview and apply path](../internal/policy/profile_admin.go). Preserve the 64 KiB document limit, bounded form bodies, session, origin and CSRF checks. Bind approval to the normalized document, revision and gateway settings. On conflict, show the saved version alongside the submitted draft and require another review. Revalidate expiry and dependencies at apply. Publish only after a successful transaction. Keep the existing CLI and schema 6 compatible.

### 3. Show who wins before applying an assignment

- Group assignments by network and show more-specific exceptions underneath. For host bits such as `10.99.0.70/24`, offer **Only 10.99.0.70** or **Entire 10.99.0.0/24**. Require a deliberate choice before widening the assignment. Reject duplicate normalized prefixes. Allow intentional nested ranges.
- Warn about portions outside `allowed_clients`, completely shadowed assignments and disabled winners. Show how deleting an exception reveals the broader policy. Block deletion of a referenced profile until every assignment is removed or reassigned in the same draft. Count assignments only. The server has no inventory of individual devices.
- Add **Test this draft** to the review screen. Accept a hypothetical IP and optional domain via authenticated POST. Compare saved and proposed results using the same [selector](../internal/policy/profiles.go), [lookup logic](../lib/policy.go) and instant in time. Stop at DNS refusal. Otherwise show the winning prefix, inherited settings, winning rule or list, and which upstream checks would still be needed. Never publish the draft, query upstreams, populate caches or record activity.

Use this example as the acceptance fixture. Assign `10.99.0.0/24` to `family`, `10.99.0.64/26` to `work`, and `10.99.0.70/32` to `default`. The global access list admits the /24.

| Source | Saved policy | Preview after removing the /32 |
| --- | --- | --- |
| `10.99.0.8` | Family | Family |
| `10.99.0.69` | Work | Work |
| `10.99.0.70` | Gateway default | Work |
| `10.99.1.8` | DNS refused | DNS refused |

Also test disabling Work while keeping the /26. Its matching devices use the gateway default because the disabled winner stops the search. Removing the /26 instead exposes Family wherever no narrower assignment remains.

### 4. Explain blocks at the point of need

On **My DNS activity**, add an expandable **Why was this blocked?** to each recent block. Show a short explanation, time, confidence and a safe next step. For example, “A rule for your network blocked this domain. If you need it, share the domain and time with your administrator.” Keep the existing per-address retention, eviction and restart behavior.

| Evidence at lookup time | Peer explanation | Admin investigation |
| --- | --- | --- |
| Global rule, profile rule or list | Identify the kind of local policy. Indicate if a DNS alias triggered it. | Show the current winning scope, expiry and matching lists for the supplied IP and domain. |
| Explicit upstream policy code | Explain that the selected resolver reported filtering. Put the numeric code under details. | Show the relevant resolver role. Do not guess the content category or promise a local allow will override it. |
| Unspecified address without a policy code | Mark **Possible block** and explain the uncertainty. | Keep inferred and confirmed counts separate. |
| Ordinary missing name, timeout or resolver failure | Keep these out of recent blocks. | Point to resolver diagnostics for failures. A local simulation cannot prove an upstream verdict. |

Capture a small, bounded reason code and alias indicator from the [original decision](../lib/decision.go) in the [peer event](../lib/peers.go). Preserve attribution on cache hits. Never reconstruct old events from today's rules. Keep raw upstream text, unrelated alias targets, profile IDs, CIDRs and other peers' data out of the personal view. Keep client data out of shared cache entries. Admin diagnostics can explain a supplied example under current policy, with no route to read a peer's history.

### Delivery and release checks

1. Implement draft operations, field errors and saved-versus-proposed diagnostics first. Test guided → YAML → guided round trips, including disabled profiles, profile-only lists and expiring rules. Confirm equivalent CLI and web previews.
2. Ship the guided editor and assignment controls together. Exercise IPv4, IPv6, the fixture above, stale tabs, expired sessions, concurrent CLI edits, a failed database write and a restart. Verify cancellation and failed saves leave the active snapshot unchanged.
3. Add event explanations and test two peers sharing cached answers, direct and alias blocks, multiple matching filters, policy changes after the event, expiry and escaped output. Check mobile and keyboard workflows with scripting disabled.
4. On staging, create, test, apply and reverse a profile change without editing YAML. Export the previous document first. Recover through a fresh preview of that export or suspend routing using the [existing rollback procedure](profiles.md#review-and-apply). Update the profile and dashboard guides with the shipped screens.

## v0.9.0 — Simplified installation, guided setup, health warnings and recovery

**User goal** — Start with a working WireGuard gateway and SSH access. Get verified DNS first, add optional features deliberately and recover when DNS or the dashboard is unavailable. Keep [v0.7.0 setup and preflight](wireguard-setup.md) as the underlying implementation.

### 1. Provide one guided entry point

Use `make setup` on the controller for the existing Ansible/systemd deployment. Keep the individual Make targets and CLI flags usable in automation. Offer **New installation**, **Review or upgrade** and **Diagnose or recover**. With no interactive terminal, require explicit options and stop at a review unless an existing deployment command is invoked deliberately.

1. **Check prerequisites.** Start the quickstart with the command to install Make on supported controllers. Have `make setup` identify missing Go, Ansible, collection, SSH or privilege requirements with the exact next step. Display the target host and selected local file. Inspect the target architecture, service, wg0 addresses and existing state read-only after the operator chooses the host. Never read WireGuard private keys or infer allowed client ranges from an interface mask.
2. **Choose access.** Ask for peer networks and an optional test IP. Explain the gateway address versus the peer range. Generate a private candidate with the existing no-overwrite behavior. If a configuration exists, start from it and show a redacted diff. Stop on conflicting local and remote settings until the operator chooses the intended source.
3. **Choose features.** Default new installs to upstream filtering with no database or web listeners. Offer the personal dashboard, local lists, admin and profiles as separate choices. Explain dependencies and privacy costs before enabling them. Preserve existing settings on upgrades. Provision admin credentials separately and preload a validated default list in upstream mode before changing filtering modes.
4. **Review and install.** Show the target, DNS client ranges, listener exposure, system resolver change, firewall changes, storage path, backup plan and expected restart. Run the existing local and gateway checks. Bind confirmation to the reviewed host and candidate. Repeat preflight on deployment and stop for review if inputs changed. Cancel without changing the gateway. Never silently enable UFW or remove SSH access.
5. **Verify and hand off.** Check service state, UDP and TCP DNS, loopback when selected and enabled web sockets. Give the exact DNS address and dashboard link, a test from a real peer and the rollback location. Mark peer connectivity unverified until tested. Re-running setup should show existing settings and skip a restart when nothing changed.

Keep the first guided installer focused on the tested Linux amd64 and arm64 systemd path. Document the equivalent checks and recovery steps for existing rootless Podman users. Avoid a second installer, a privileged web setup endpoint or a new persistent setup database.

### 2. Turn operational signals into useful warnings

Use `make doctor` for the controller and a local read-only `-doctor` command for SSH sessions. Provide concise human output and stable JSON for automation. Separate checks that require a running service from checks of files and saved state. Expose the runtime subset in **Administration → Overview**, with details under **Diagnostics**. Keep the personal dashboard free of infrastructure details and preserve existing `/health` and `/metrics` contracts.

Each finding needs a stable code, severity, observed time, affected capability, plain-language consequence, suggested action and verification step. Group repeated failures and show the most important action first. Use **Healthy**, **Warning**, **Critical** and **Unknown**. A skipped or unavailable check must never show a green result. Mark disabled features separately.

| Signal | Proposed behavior | Suggested next step |
| --- | --- | --- |
| Service stopped, missing wg0 address, failed UDP or TCP probe | Critical for the affected DNS path. Show which transport failed. | Check the unit and interface, rerun gateway preflight and probe both transports. |
| Resolver errors | Warn on repeated recent failures. Treat an idle resolver as unknown. A single old error cannot establish an outage. | Check connectivity and resolver settings. Offer an explicit bounded live probe. |
| List refresh failure | Show the last success, next retry and whether a previous revision still protects clients. Reuse the existing stale threshold of two update intervals. | Retry or roll back the source. Flag a missing required default list as critical. |
| SQLite space, maintenance or write problems | Distinguish a blocked upgrade, unavailable policy writes and dropped optional statistics. Evaluate recent counter changes so old failures clear after recovery. | Check available space and permissions, then validate policy on a copy. |
| Admin certificate | Warn at 30 days remaining, escalate at 7 days and flag expiry or a mismatched hostname as critical for admin access. | Renew externally, validate credentials and verify the certificate served after restart. |

Use the existing [list status](../internal/policy/manager.go), [storage metrics](../internal/storage/store.go), [statistics counters](../lib/statistics.go) and [resolver status](../lib/dashboard_admin.go). Add bounded recent samples where a last result or lifetime counter is insufficient. Define retry windows and clearing rules alongside fixture tests. No synchronous probes, file reads or database work on the DNS request path. Keep diagnostics free of query histories, credentials, source URLs and raw upstream responses.

### 3. Make recovery available over SSH

Use `make recover` as a guided controller command with equivalent local commands printed for offline use. Begin with diagnosis and a read-only recovery plan. Show the selected target, snapshot timestamp, schema compatibility, potential data loss, expected downtime and exact verification steps. Require explicit confirmation for writes. Keep restore and service control outside the web interface.

| Failure | Recovery path |
| --- | --- |
| Bad profile, rule or list | Prefer the smallest reversal. Use session Undo when valid, preview a saved profile export or restore the previous list revision. Keep unrelated policy and statistics intact. |
| Missing required list while stopped | Guide the operator through [restricted offline list repair](local-filtering.md#recover-a-missing-default-list), then `-checkPolicy` before restarting. |
| Failed deployment | Report whether automatic rollback succeeded. If incomplete, preserve the staging directory and snapshot paths. Inspect the previous binary, YAML, unit and resolver before retrying. |
| Damaged or incompatible database | Verify the backup and matching release on a private copy first. Stop the writer, acquire exclusive ownership and use the [existing restore operation](../internal/storage/backup.go). Preserve the displaced database. Stop on journal conflicts or insufficient space. |

Before a guided upgrade, reserve space for a private, versioned recovery set. Save the **previous** binary and YAML before replacement, then pair them with a verified pre-migration SQLite snapshot when storage is enabled. Reuse the deployment snapshot after the writer stops. Bind these files together with a manifest of versions, timestamps and checksums. Mark the set complete only after verification. If preparation fails, restore the previous service state and report the failure before starting the candidate.

Store recovery sets outside temporary staging and the web root. Restrict access to the operator because SQLite can contain sensitive observations. Keep TLS keys, passwords and WireGuard secrets out of the manifest. Show where external credentials must be reprovisioned. Initially retain the two most recent verified sets and show their sizes. Rotate only after a successful deployment and verification of the replacement set. Preserve incomplete rollback and failed restore artifacts separately until explicitly cleared.

After recovery, run the matching release's supported configuration and policy checks, restore the intended service state, verify both DNS transports and recheck any affected optional feature. Report any remaining fault and exact recovery paths. Avoid restart loops and repeated automatic restores.

### Delivery and release checks

1. Build the shared diagnostic result format and fixture tests first. Cover offline operation, stale versus disabled lists, transient resolver errors, certificate thresholds, clock changes, low space, missing permissions and cleared warnings. Verify JSON stability and redaction.
2. Add the setup flow and admin health summary. Extend [isolated deployment tests](../tests/deployment_test.py) for a fresh host, v0.7.0 and v0.8.0 upgrades, cancellation, unchanged reruns, changed inputs after review and failed activation. Verify no writes during diagnosis and no credential material in output.
3. Exercise recovery with the service and web UI stopped, a wrong backup, a busy writer, leftover journals, interrupted restore and incomplete rollback. Verify a successful restore returns the expected profiles, lists and DNS answers. Repeat the documented recovery with a rootless container.
4. Run the [release checks below](#verification-and-rollout) for both milestones. Before tagging v0.9.0, rehearse a new installation and a failed upgrade on a staging gateway with a real WireGuard peer. Have an operator follow the prompts without opening the source code. Record any manual fixes as failed acceptance steps and update the runbook.

## Example configuration for this gateway

The following is an illustrative overlay for the v0.5.0 and v0.6.0 configurations. To add routing in v0.6.0, follow the [profiles guide](profiles.md). Preload and enable the preset in upstream mode before using hybrid mode. Keep the existing resolver definitions. Do not apply it to v0.1.x through v0.4.0. The v0.4.0 configuration supports the statistics and retention sections and excludes the dashboard section. The v0.2.0 and v0.3.0 database section accepts only `enabled`, `path` and `cleanup_interval`. The example assumes `10.99.0.0/24` and an administrator at `10.99.0.2`. Confirm both against the actual VPN. The [sample](../config.yml) allows DNS from loopback only. Set the actual VPN range before enabling inheritance.

```yaml
listen_addr: 0.0.0.0:53
metrics_addr: 127.0.0.1:8080
allowed_clients: [10.99.0.0/24]
filter_malware: true
filter_porn: true
filter_ads: true

database:
  enabled: true
  path: /var/lib/dnsfilter/dnsfilter.db
  cleanup_interval: 1h
  flush_interval: 5s
  retention:
    update_history: 720h
    statistics: 2160h
    upstream_observations: 168h

blocklists:
  mode: hybrid
  update_interval: 24h
  retry_interval: 30m
  block_ttl: 60s
  seed_presets: [hagezi-normal]

statistics:
  hourly: true
  upstream_observations: false

dashboard:
  enabled: true
  listen_addr: 10.99.0.1:80
  history_size: 50
  history_ttl: 15m
  max_clients: 256
  client_idle_ttl: 24h
  admin:
    enabled: false
    allowed_clients: [10.99.0.2/32]
    listen_addr: 10.99.0.1:8443
    origin: https://admin.example.com:8443
    password_hash_file: /etc/dnsfilter/admin.hash
    tls_cert_file: /etc/dnsfilter/admin.crt
    tls_key_file: /etc/dnsfilter/admin.key
```

**Ownership** — YAML controls listeners, credentials, CIDRs, resolver endpoints, feature flags, filtering mode and resource limits. SQLite owns runtime list selections, imported revisions, operator rules, preferences, profiles and assignments. Seed presets populate a new database once. Reapplying YAML cannot recreate a removed preset. Keep `dashboard` and `blocklists` as the section names. The earlier `block_page` and `adblock` examples were sketches.

**Compatibility** — Omitted sections preserve existing upstream-only filtering. Require storage for managed lists, persisted statistics, administration and profiles. A personal page alone can use memory. Reject an enabled admin area without the dashboard, TLS files or admin CIDRs. Validate syntax and required settings in `-checkConfig`, then verify live file readability under the service identity before activation.

## Verification and rollout

Run these checks at every release, with local fixtures for DNS and list downloads.

```sh
make release-check
```

1. **Establish the baseline.** Save v0.1.1 benchmarks and the current config. Measure p50 and p99 latency, resident memory, allocations, upstream calls and failures with the same test queries at each release. Exercise a list refresh and a stalled writer under load.
2. **Enable storage alone.** Rehearse a backup and restore on staging using both Ansible and a rootless container. Test a config-only redeploy. Verify DNS over UDP and TCP and inspect the loopback health endpoint.
3. **Preload one list.** Compare proposed local decisions with current behavior on a controlled query set before enforcement. Enable hybrid on staging, review false positives, and test a broken download. Hybrid blocks local matches immediately. Use a separate comparison run to measure disagreements.
4. **Decide on local mode.** Switch only after validating family filtering, list coverage, resource use and the exception workflow. A local list miss should produce one primary lookup on a cache miss. Test rollback to upstream mode with the ads resolver still configured.
5. **Enable visibility gradually.** Start with aggregates and the personal page. Confirm source IPs and firewall isolation using real peers. Enable admin separately after provisioning credentials and TLS. Introduce profiles last with a small test CIDR.

For a bad list, restore its previous revision or disable it. For a wrong setting, revert the affected YAML or runtime revision. For a failed schema upgrade, use the paired release and database recovery procedure. Preserve an operator-accessible recovery path even when DNS or the management page is unavailable.

### Deferred scope

Automatic interception of plain HTTP requests remains separate. DNS cannot tell whether a client intends HTTP or HTTPS. Redirecting blocked names to the gateway could deliver third-party cookies and unrelated traffic there. If revisited, use an isolated address and a generic message, keep background ad blocks silent and never expose client history under a third-party hostname. HTTPS interception, full browser filtering syntax and persistent per-client browsing logs are outside this roadmap.
