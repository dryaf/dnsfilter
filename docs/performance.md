# v0.10.0 performance and resilience

## What changes on a gateway

The existing YAML settings and SQLite schema 6 still apply. The DNS cache now keeps recently used answers when it reaches `cache_size`. Reading an expired entry removes it. Replacing a key leaves other entries intact. Existing TTL limits, including the shorter ad-filter verdict and temporary rule expiry, still apply.

Simultaneous misses for the same cache key share one lookup. With upstream ads enabled, this normally means one primary and one ad exchange. The key includes the original question, DNS flags, policy generation, profile and revision. Signed queries, exchange-specific EDNS options and loopback readiness probes bypass sharing. Each caller gets its own message, transaction ID, deadline and UDP or TCP response limits. The number of pending keys is bounded by cache capacity. New keys above that limit resolve independently.

A waiting client can leave without canceling the other requests. If the initiating lookup is canceled, remaining callers can retry within their own deadlines. Upstream failures and zero-TTL answers can be shared within the current burst. They cannot authorize a later lookup. See [statistics](statistics.md) for how shared lookups count.

A primary filtering resolver that explicitly confirms a block has priority. The proxy returns that answer immediately and cancels outstanding ad resolution. An already completed ad result can still supply an additional reason. A canceled exchange does not mark its resolver unhealthy. A fast ad verdict cannot displace the primary. A positive primary answer still needs a successful ad check when that check is enabled.

## Reproduce the measurements

Run these commands from the repository root with Go 1.27.5 or later. They use mock upstreams and a temporary SQLite database. Neither command needs a gateway or a public DNS service.

```bash
make bench
make bench-lists
```

`make bench` runs each case three times with one and four Go workers. The hot case repeats a warmed A query. The two miss cases generate a new name per request with a 10,000-entry cache. The test exercises the Go handler through a mock response writer. Throughput includes query generation, and latency measures the handler call. Each worker retains its last 4,096 timings for p50, p95 and p99. The burst case releases 32 requests for a new name together and simulates a 2 ms delay per upstream.

`make bench-lists` creates a synthetic wildcard list with one million names. It swaps one name, imports the new revision through SQLite and retains the old snapshot while sampling policy matches every millisecond. It checks that an unchanged name stays blocked throughout the refresh and that the old and new snapshots disagree on the removed name. The benchmark reports live Go heap after garbage collection with one and two snapshots resident. Allow room for the database, WAL and temporary allocations in addition to the reported live heap.

## Local measurements

The baseline used the same benchmarks on the working tree after the health fixes and refactor, before the v0.10 changes. Both runs used Go 1.27.5 on Linux amd64 with an AMD Ryzen 9 7900X. The table shows medians of three runs with four workers. These are in-process measurements. Network latency, TLS, packet handling and a gateway's other workloads affect real client results.

| Handler workload | Queries/s before | Queries/s v0.10 | p99 before | p99 v0.10 | Allocations/query before → v0.10 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cache hit | 1,646,369 | 1,905,981 | 12.7 µs | 5.7 µs | 15 → 10 |
| One upstream, cold | 239,255 | 514,524 | 206.4 µs | 130.6 µs | 35 → 20 |
| Two upstreams, cold | 180,946 | 551,338 | 83.5 µs | 56.2 µs | 56 → 39 |

The burst required **2 upstream exchanges instead of 64**. Median time for the whole burst moved from 2.28 ms to 2.19 ms. The main gain here is reduced upstream traffic.

| Million-entry replacement, one run per version | Before | v0.10 |
| --- | ---: | ---: |
| Live Go heap with one snapshot | 150.7 MiB | 103.6 MiB |
| Live Go heap with both snapshots | 300.6 MiB | 206.6 MiB |
| Refresh time | 5.35 s | 4.17 s |
| Concurrent policy match p99 | 6.41 µs | 2.31 µs |

The list index shares immutable source references between names. Overlapping lists require additional references, so memory depends on overlap, name lengths and the number of sources. The heap samples exclude transient peaks and memory outside Go's heap. Repeat the benchmarks on the intended hardware before sizing a gateway.
