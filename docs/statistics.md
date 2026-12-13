# DNS block attribution and statistics

v0.4.0 reports the outcome of each admitted request in memory. Both forms of persistent collection are off by default. v0.5.0 adds an optional [private dashboard](dashboard.md).

## Understand the counters

The proxy keeps the existing DNS answer selection order. The selected reply and local policy determine one final outcome. The same attribution is stored with the cached DNS message before EDNS options are removed.

| Outcome | Evidence |
| --- | --- |
| Confirmed | A local deny rule, public list match or policy Extended DNS Error (EDE 15, 16, 17 or 18) on the selected filtering reply. This includes NXDOMAIN with policy EDE. |
| Inferred | A filtering resolver returned a successful answer containing `0.0.0.0` or `::` without explicit policy evidence. |
| Ordinary | Includes normal answers, plain NXDOMAIN, NODATA, unfiltered zero addresses and successful whitelist responses. |
| Failure | Includes timeouts, malformed or incomplete upstream replies, failed resolution without a confirmed block and a refused local rewrite of a signed exchange. |

Only the winning reason contributes to the hourly count. Global custom rules precede [profile rules](profiles.md), which precede selected lists. Profile denies use the generic source `profile-rule` without identifying the assigned network. Exact list matches precede suffix matches, more specific suffixes come first and list IDs break ties in alphabetical order. The decision retains contributing sources for explanation. When the primary resolver confirms a block, only evidence already available from the ad resolver can contribute. A local block of a CNAME, HTTPS or SVCB alias target takes precedence over upstream attribution. For an upstream block, the selected filtering resolver supplies the evidence. The family resolver, including Cloudflare `1.1.1.3`, uses the label **Family filter**. Its role alone cannot establish which category triggered the block.

Each admitted, valid DNS query contributes one request. A cached reply and a separate TCP retry each count again. When concurrent requests share an upstream lookup, each admitted request counts separately. Only the original exchange can create a named observation. Waiting for an in-flight reply does not count as a cache hit. Resolver fan-out, cookie retries, rejected clients, malformed questions, loopback root NS readiness probes and HTTP requests add nothing to these counters. The readiness exclusion covers loopback IN NS requests for `.`. Counters are process-wide. Only the optional personal dashboard keeps per-address history, in memory.

## Enable optional storage

Merge these settings into your existing `config.yml`. This example enables only anonymous hourly counts. For an existing installation, [back up the database and configuration](../README.md#database-checks-and-recovery) first. Startup or an offline admin operation migrates an older database to schema 7 in v0.13.0. Restoring an older binary requires the compatible snapshot.

```yaml
database:
  enabled: true
  path: /var/lib/dnsfilter/dnsfilter.db
  cleanup_interval: 1h
  flush_interval: 5s
  retention:
    update_history: 720h
    statistics: 2160h
    upstream_observations: 168h
statistics:
  hourly: true
  upstream_observations: false
```

- `hourly` groups anonymous counts by UTC hour, outcome and primary source. The default window is 90 days, measured from each bucket's start. Configure a positive whole number of hours. The current hour can be incomplete.
- `upstream_observations` separately opts into storing sensitive blocked hostnames for seven days by default. Each unique canonical name, resolver role, EDE code and DNS query type has a first-seen time, last-seen time, count and expiry. Only fresh, validated upstream policy evidence updates it. Local blocks, cache hits, inferred blocks and ordinary lookups never extend that history. A later allowed answer takes effect as soon as the DNS cache permits it. Observation records never authorize blocking.
- `update_history` controls the [list updater](local-filtering.md) history, with a default of 30 days. Update and observation windows accept positive whole seconds. Reads exclude expired observations and hourly counts immediately. Scheduled cleanup deletes expired data in batches even if collection has since been disabled.

DNS resolution never waits for a statistics write. A queue of 2,048 events feeds one writer. It flushes at 128 events or every five seconds by default. Shutdown allows a final bounded drain. A full queue or failed transaction can leave gaps in persisted data. Policy edits still require an acknowledged transaction. They bypass the statistics queue.

## Read and purge

Use the [local administration socket](local-filtering.md#local-administration) as the service account. Commands return JSON. The HTTP metrics endpoint contains aggregate counters only.

```bash
sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -admin statistics
sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -admin observations
sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -admin purge-observations
```

The first command returns retained hourly buckets. The second returns up to 1,000 most recent unexpired observations. Timestamps are Unix seconds. Live reads reflect committed batches and can lag by one flush interval. To inspect the stopped service, add `-offline` before `-admin`. For Podman use `podman exec dns-filter /dns-filter -configFile /etc/dnsfilter.yml -admin statistics`.

### Privacy and backups

A blocked hostname can reveal browsing activity on a small VPN. Keep database files, backups, admin output and socket access private. Neither table stores client identifiers, IP addresses of clients, DNS packets, successful query names or upstream EDE text. Routine resolution logs omit query names, client IPs, raw errors and panic values.

Turning off collection stops new writes after restart. Previously collected rows remain until expiry or purge. To stop and erase observation history, disable `upstream_observations`, restart, then run `purge-observations`. Purge deletes current observation rows and invalidates queued observations while preserving anonymous counts and filtering rules. Fresh evidence can be recorded again while collection is enabled. Purging rows does not securely erase database pages, journals, previous snapshots, exported output or backups. Apply an appropriate retention schedule to those copies. Restoring a backup can reintroduce observations.

## Read the metrics

`GET /metrics` reports process counters that reset at restart. Keep the listener on loopback. For block rates, use the admitted-request counters below.

| JSON field | Meaning |
| --- | --- |
| `admitted_requests_total` | Valid admitted requests, including cache hits and failures |
| `confirmed_blocks_total` | Final confirmed decisions |
| `inferred_blocks_total` | Inferred blocks, kept separate |
| `resolution_failures_total` | Final failed decisions |
| `confirmed_block_percentage` | 100 × confirmed / admitted, or zero when empty |
| `statistics_queue_drops_total` | Events lost because the queue was full |
| `statistics_write_drops_total` | Events lost during failed or interrupted flushes |
| `statistics_flush_errors_total` | Failed batches |
| `statistics_degraded` | True after any lost event in this process |

With storage enabled, `blocklists` includes `active_lists`, `active_list_entries` (sum of memberships across active lists), `lists_with_errors`, `lists_pending` and `oldest_update_age_seconds`. Age is zero when no active list has a successful update. Use `-admin list` for individual list names, sizes and timestamps.

### Legacy counters

The four original fields remain available for existing monitoring.

| JSON field | Legacy behavior |
| --- | --- |
| `requests_total` | DNS handler invocations before question and client checks, including rejected requests and probes |
| `blocked_total` | Local block synthesis and upstream answers selected by the legacy filter signal, including plain NXDOMAIN and zero addresses. A cached upstream verdict does not increment it again. A later local alias rewrite can add another increment. |
| `errors_total` | Resolver errors returned to the network handler and recovered handler panics |
| `cache_hits` | DNS answer cache hits. Loopback root NS readiness probes bypass the cache. |
