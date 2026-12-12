# Local filtering and public lists

v0.3.0 keeps upstream filtering as the default. No lists are bundled or downloaded until you configure one. SQLite schema 2 persists sources, revisions, custom rules and update history. The DNS cache stays in memory. v0.4.0 adds [optional anonymous statistics and upstream evidence](statistics.md). Named observations default to off. [Network profiles](profiles.md) can select a subset of enabled sources. Remove profile references before disabling or deleting a list. A profile-only source refreshes on the same schedule and applies only to profiles that select it explicitly.

## Choose a mode

With `filter_ads: true`, the configured mode controls the ad check.

| `blocklists.mode` | On a public list match | On a miss |
| --- | --- | --- |
| `upstream` (default) | Lists are inactive | Primary and ads resolvers in parallel |
| `hybrid` | Local NXDOMAIN | Primary and ads resolvers in parallel |
| `local` | Local NXDOMAIN | Primary resolver only |

The primary resolver still follows the family and malware settings. Keep `resolver_anti_ads` configured in upstream and hybrid modes. Local mode can omit it. Setting `filter_ads: false` skips both public lists and the ads resolver. Explicit custom rules still apply. Enabled lists still refresh so they can be preloaded.

## Preload before enforcement

First install the new binary and retain the old binary and YAML. For upgrades from v0.2.0 through v0.5.0, [take a backup](../README.md#database-checks-and-recovery). Startup or the first offline operation migrates older databases to [schema 6](profiles.md) with a verified snapshot. Downgrading requires the matching old database.

Merge these settings into your existing YAML, keeping the resolver definitions, listener and access restrictions. The example opts into one list. For a file-only setup, omit `seed_presets` and set `import_dir` to a directory readable by the service user.

```yaml
database:
  enabled: true
  path: /var/lib/dnsfilter/dnsfilter.db
  cleanup_interval: 1h

blocklists:
  mode: upstream
  seed_presets: [hagezi-normal]
  update_interval: 24h
  retry_interval: 30m
  block_ttl: 60s
  bootstrap_dns: 1.1.1.1:53
  # import_dir: /var/lib/dnsfilter/imports
```

[HaGeZi Multi Normal](https://github.com/hagezi/dns-blocklists#normal) covers ads, tracking, telemetry, phishing, malware and other categories. The preset fetches the [Wildcard Domains file](https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/multi-onlydomains.txt) at runtime. Review the [upstream GPLv3 license](https://github.com/hagezi/dns-blocklists/blob/main/LICENSE) before redistributing lists. The database records seed application once. Removing the preset from YAML leaves the database selection intact. Removing it with the CLI prevents future YAML reseeding. Use disable and enable for reversible changes.

Start dnsfilter in upstream mode. The service loads committed policy first, then checks due lists in the background. Use the same binary and configuration as the service. In these examples the Bash function targets the Ansible installation.

```bash
dnsfilter_admin() {
  sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -admin "$@"
}
dnsfilter_admin list
dnsfilter_admin refresh hagezi-normal
dnsfilter_admin check example.org
```

`list` reports enabled state, the `profiles_only` flag, revision IDs, unique entries, SHA-256, failure count, last error, staleness and Unix timestamps. Check that the enabled lists have nonzero revision IDs and the expected sizes. `check` previews global custom rules and default list matches even in upstream mode. It omits the YAML whitelist and upstream calls. An empty action indicates no local match.

After review, switch `blocklists.mode` to `hybrid` and restart. Keep the upstream ads resolver until you have tested your traffic. For local-only ad checks switch to `local`. With ad filtering enabled, either mode rejects startup if no default list is active or an enabled default source lacks a usable revision. To recover, restore upstream mode or preload while stopped. An upstream-mode restart preserves custom rules.

## Local administration

With SQLite enabled the service listens on a private Unix socket at `<database.path>.sock` (mode `0600`). Keep the path short enough for a Linux Unix socket. Run commands as the service user. In Podman use `podman exec dns-filter /dns-filter -configFile /etc/dnsfilter.yml -admin list`. There is no new HTTP listener.

When **stopped**, insert `-offline` before `-admin` for direct use under the same exclusive database lock. For example, run `sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -offline -admin refresh hagezi-normal`. Offline refers to service ownership. HTTPS refreshes still need connectivity. Use a file source to avoid network access.

### Recover a missing default list

With `filter_ads: true`, local and hybrid modes need an active default list. Live and offline commands reject changes that would disable, remove or move the last one to profiles only.

If an existing installation cannot start because this list is missing, keep the service **stopped**. Inspect the sources and choose a trusted list. Replace `LIST_ID` below with its ID. Skip the refresh if a usable revision already exists.

```bash
sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -offline -recoverLists -admin list
sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -offline -recoverLists -admin refresh LIST_ID
sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -offline -recoverLists -admin enable LIST_ID
sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -checkPolicy
```

Recovery permits only `list`, `add`, `refresh`, `enable` and `disable`. If needed, register a source with `-offline -recoverLists -admin add` using the arguments below. Drop `-recoverLists` as soon as the default list is healthy. Restart only after `-checkPolicy` succeeds.

### Add a file or HTTPS feed

```bash
# With import_dir configured and team.txt in that directory
dnsfilter_admin add team domains file:team.txt
dnsfilter_admin refresh team
dnsfilter_admin export team
dnsfilter_admin list
```

New sources start disabled. Refresh them once, inspect the normalized JSON export and choose a scope.

- `dnsfilter_admin enable team` includes the source in default local and hybrid filtering. Profiles using `ads: inherit` follow the gateway policy.
- To restrict a feed to selected profiles, run `dnsfilter_admin enable-profiles team`. This activates scheduled updates without changing the default policy. Then select `team` in a profile’s `lists` array.
- Either command also switches the scope of an enabled list. A scope change is immediate. The gateway needs at least one default feed while global local or hybrid ad filtering is active.

The export includes the format, revision and canonical names. Use `wildcard` in place of `domains` to cover subdomains. For a remote source replace `file:team.txt` with its public HTTPS URL. Use lowercase source IDs containing letters, digits, hyphens or underscores.

- `domains` matches only the exact domain. `wildcard` accepts bare names and `*.example.org`. Both wildcard forms cover the apex and descendants on DNS label boundaries.
- Supply one domain per line, including a final newline. Blank lines and lines beginning with `#` are ignored. IDNA lookup conversion, lowercase and removal of a trailing dot canonicalize names. Hosts mappings, browser rules, exceptions, IP addresses, regexes and malformed entries reject the whole revision.
- Paths after `file:` must be relative to `import_dir`. Keep that directory dedicated to feeds. In containers mount it read-only when managed on the host. Write to a temporary file and rename it into place after download.
- HTTPS uses certificate verification and port 443. Redirects, credentials, query strings and fragments are rejected. Keep secrets out of source paths. Download DNS uses the literal `bootstrap_dns` endpoint so the machine can point system DNS at dnsfilter. Choose a reachable resolver independent of this proxy. The updater connects directly to vetted public addresses.
- Downloads are limited to 60 seconds, 32 MiB after decompression, 4 KiB per line and one million entries per feed. Size memory for both the current and replacement indexes, parsed names and SQLite work during refresh.

### Add or revoke rules

```bash
dnsfilter_admin allow checkout.example.org exact 1h
dnsfilter_admin deny tracker.example.org suffix
dnsfilter_admin rules
dnsfilter_admin revoke tracker.example.org suffix
```

The optional duration uses Go duration syntax, with a minimum of one second. Omit it for a permanent rule. Revoke a conflicting rule before changing its action.

1. An exact YAML whitelist entry bypasses every filter using `resolver_unfiltered`.
2. The most specific custom rule wins. An exact rule wins a tie with a suffix rule. `allow` keeps primary malware and family filtering and skips public ad lists and the ads resolver. `deny` blocks immediately.
3. Public lists apply according to the selected mode. A direct block requires no upstream lookup. DNS answers are also checked for CNAME targets, including on cache hits.

Local blocks return NXDOMAIN with an SOA and a configurable negative TTL (whole seconds from 1 to 3600). EDNS clients receive EDE 17 (Filtered). The proxy clears AD and refuses a local rewrite that would invalidate message authentication. Changes switch the DNS cache generation immediately. Temporary rules cap answer lifetimes and stop applying at expiry, independently of cleanup. Clients may retain earlier answers until their own TTLs expire.

### Review updates and roll back

Enabled sources are checked when due, with five percent scheduling jitter. Conditional requests use the stored ETag and Last-Modified values when available. HTTP 304 preserves the current revision. Failures back off from the retry interval, doubling up to 64 times that interval or the update interval, whichever is shorter. A list is marked stale after two update intervals without success. The last committed revision stays available during outages and across restarts.

A count drop over 25% requires review. For revisions with at least 100 entries in either version, losing over 25% of previous names or growing over 50% also requires review. Inspect the source independently. To approve the exact reviewed content, run `dnsfilter_admin refresh ID SHA256` using the checksum in the error. A different download cannot use that approval.

```bash
dnsfilter_admin rollback team
dnsfilter_admin disable team
dnsfilter_admin remove team
```

Rollback swaps the active and previous revisions and defers the next check for one update interval. Disable suspends enforcement and scheduled refresh. Remove deletes that source and its revisions. Other sources retain their memberships. Switch to upstream mode before disabling the last required list. Cleanup removes expired rules, unreferenced domains and update history older than 30 days in bounded batches.
