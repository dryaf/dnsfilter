# Private WireGuard dashboard

dnsfilter has two optional web listeners. Both are off by default. A peer can bookmark the personal page and check a failed lookup without installing a certificate on the device. DNS continues to answer blocked queries normally. There is no browser redirection or HTTPS interception.

## Start with the personal page

Merge this example into the existing configuration. Keep the resolver definitions. The sample allows DNS from loopback only. Set the global access list to your actual WireGuard ranges. This example assumes a gateway at `10.99.0.1` and peers in `10.99.0.0/24`.

```yaml
allowed_clients: [10.99.0.0/24]
metrics_addr: 127.0.0.1:8080
dashboard:
  enabled: true
  listen_addr: 10.99.0.1:80
  history_size: 50
  history_ttl: 15m
  max_clients: 256
  client_idle_ttl: 24h
```

Open [My DNS activity](http://10.99.0.1/) from a connected peer. Use the literal listener address. The service checks the HTTP Host header. Keep both DNS and HTTP inside the tunnel and preserve their source addresses. The HTTP page relies on the VPN for transport privacy.

- **Identity** comes from the source IP of each DNS or web connection. Use a unique, stable address per peer in WireGuard [AllowedIPs](https://www.wireguard.com/#cryptokey-routing). Proxy headers, cookies and URL parameters cannot select a peer. Devices behind the same NAT or peer see a shared history. IPv4 and IPv6 addresses have separate views. Restart the service before reassigning an address.
- **Access** inherits explicit global `allowed_clients`. An optional `dashboard.allowed_clients` can narrow this further. Use `[]` to deny everyone. Web access never inherits the DNS loopback exception. Dashboard settings cannot grant DNS access. Blank or null access lists are invalid. Use network addresses for subnets and `/32` or `/128` for one device.
- **Privacy** starts with the first eligible DNS request. Each admitted request counts once, including a shared cache hit. The [confirmed rate](statistics.md) excludes inferred blocks. One primary filter gets the count and events show contributing sources. Only blocked names enter history. Page views do not extend retention. The dashboard needs no database.
- **Limits** above are defaults and upper bounds. Set smaller positive values if desired. Expired events disappear on read and are pruned every minute. Totals outlive events. DNS inactivity, eviction of the least recently active peer at capacity, or restart resets totals. Disabling the dashboard stops collection.
- **Listeners** require a specific private or loopback IP and a nonzero port. Web listeners never fall back to another address. An occupied port, unavailable address or invalid admin files prevent service startup. Keep health checks and aggregate metrics on loopback.

## Read your activity

**Last 24 hours** covers the current UTC hour and the previous 23 hours. Each bar shows total requests, with confirmed blocks in green. Open **View exact counts** for the numbers, including inferred blocks. The cards above the chart cover the entire period since counting began for this address. Empty hours can include time before startup or after eviction.

Search **Recent blocks** by part of a domain and choose all, confirmed or inferred blocks. The search ignores case and filters only the events still in memory. It leaves totals and charts unchanged. Searches use same-origin POST forms so the text stays out of URLs. No scripts or external chart services are involved.

## Understand a block

Expand **Why was this blocked?** in **Recent blocks** to see what happened at the time of the request. A gateway rule applies to everyone. A profile rule applies to the selected network policy. A list match identifies a local filtering source. If a DNS alias triggered the block, the page explains that another domain in the response matched a rule or list. It keeps the requested name and omits the alias target. This covers CNAME and priority-zero HTTPS and SVCB aliases. Scheduled blocks indicate that a recurring rule was active.

An explicit filtering code confirms that the resolver reported filtering. It does not establish a specific content category. **Possible block · Inferred** means the resolver returned an unspecified address without an explicit code. Ordinary missing names and resolver failures stay out of this history.

Later policy edits leave the original explanation intact until the event expires. If a site seems incorrectly blocked, you can share the affected domain and UTC time directly with your administrator.

### Request an exception

When administration is enabled, expand the block and select **Request an exception**. The administrator receives the requested domain. Your address, alias target, filter, event time and other history stay out of the inbox. A shared domain can itself reveal sensitive information. The administrator can review it and decide whether to create a rule. Sending a request leaves filtering unchanged.

The gateway accepts a single submission per event using a random token tied to the source address and the unexpired block. Each address can have three pending requests. The inbox exists only in memory. Dismissal, expiry, history rotation, peer eviction or restart removes the request. **Request sent** confirms submission only. If the event has expired, contact the administrator directly.

## Enable optional administration

1. [Back up existing state](../README.md#database-checks-and-recovery) with the matching binary and retain the old YAML. Startup or an offline command with v0.13.0 upgrades SQLite to [schema 7](../internal/storage/migrations/007_filtering.sql), even with both web listeners disabled. A verified pre-upgrade snapshot is kept. To downgrade, restore the compatible snapshot with its matching configuration and binary.
2. Arrange for a dedicated DNS hostname such as `admin.example.com` to resolve to the private gateway on the VPN. Install a browser-trusted certificate chain and matching private key. You can obtain a certificate externally with [Let's Encrypt DNS-01](https://letsencrypt.org/docs/challenge-types/#dns-01-challenge). Certificate issuance and renewal stay outside dnsfilter. Restart after replacing credentials or renewing the certificate.
3. Create a password hash on the gateway with the installed binary. Use a strong unique password of 12 to 1024 bytes. The following Bash example assumes a root shell, the installed service group and a private directory. The hash and key must be readable by the service with mode `0600` for service ownership or `0640` for root and a dedicated service group. Keep secrets outside the repository, database directory and list import directory.

```bash
install -d -o root -g dnsfilter -m 0750 /etc/dnsfilter
(
  set -e
  umask 077
  read -r -s -p 'New admin password ' password
  printf '\n'
  printf '%s\n' "$password" | /usr/local/bin/dns_filter -hashPassword > /etc/dnsfilter/admin.hash.new
  chgrp dnsfilter /etc/dnsfilter/admin.hash.new
  chmod 0640 /etc/dnsfilter/admin.hash.new
  mv /etc/dnsfilter/admin.hash.new /etc/dnsfilter/admin.hash
)
```

4. Add the following settings. Preserve your existing dashboard limits. Replace `10.99.0.2/32` with the operator's actual tunnel address. Use an origin without path or trailing slash, including the listener port unless it is 443.

```yaml
database:
  enabled: true
dashboard:
  enabled: true
  listen_addr: 10.99.0.1:80
  admin:
    enabled: true
    allowed_clients: [10.99.0.2/32]
    listen_addr: 10.99.0.1:8443
    origin: https://admin.example.com:8443
    password_hash_file: /etc/dnsfilter/admin.hash
    tls_cert_file: /etc/dnsfilter/admin.crt
    tls_key_file: /etc/dnsfilter/admin.key
```

Startup requires at least one address in the admin listener’s address family that passes the global, dashboard and admin access lists. A multi-address admin network triggers a warning. Prefer a single administrator device such as `10.99.0.2/32`.

Only eligible administrators see the link at `/admin`. Port 80 redirects them to the fixed HTTPS origin. It accepts no login or edit requests. Every HTTPS request requires both dashboard eligibility and a matching admin network. The service checks the certificate hostname and validity dates on startup and requires TLS 1.3.

Login uses [Argon2id](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) with 64 MiB, three iterations and one lane. Verification runs one at a time, limited to five attempts per address and twenty overall per minute. Server-side [sessions](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) bind to the peer IP, expire after 15 minutes and end on logout or restart. Cookies are Secure, HttpOnly and SameSite Strict. Forms require the configured Origin and a [CSRF token](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).

| Page | What you can do |
| --- | --- |
| Overview | Check aggregate decisions, cache hits, active dashboard peer count, policy revision, list freshness, database health and a 24-hour chart. With `statistics.hourly` enabled, a second chart shows saved counts for the current UTC day and the preceding six days. Retention and delayed or dropped writes can leave gaps. The history row limit applies only to the raw table. |
| Lists | Preview a registered source, compare membership counts, approve its SHA-256, enable it for the default policy or for profiles only, disable it and restore its previous revision. Approval fetches the source again. Use the [local CLI](local-filtering.md) to register, export or remove sources. |
| Rules | Check a domain against global policy. Choose **Allow** or **Block** for all clients. Rules default to this domain only and expire after 15 minutes. Change the duration or explicitly select **Permanent**. Allow skips ad filtering while retaining primary protection. The YAML whitelist bypasses all filtering. |
| Profiles | Use the [guided editor](profiles.md#guided-editor) for profiles, rules and network assignments. Test a device against saved and proposed policies, then apply the draft atomically. Advanced YAML is available for bulk edits. |
| Diagnostics | Expand [operational checks](operations.md#health-checks) and review suggested actions. Trace a hypothetical lookup from client access through profile selection and configured filters to the local decision or upstream route. Compare resolver performance and review update failures, queue drops and maintenance. Choose 10, 25 or 50 history rows. [Upstream observations](statistics.md) require collection to be enabled and a separate **View retained observations** action because they may reveal sensitive domains. |
| Requests | Select **Review policy** to check a shared domain and prefill the global rule editor. Choose an action and scope explicitly. Use **Dismiss** when finished. |
| History | Review the latest dashboard edits across sessions, including rule changes, profile applications, list changes and display preferences. Up to 50 summaries are held in memory until restart. CLI edits and automatic updates can cause revision gaps. |

**Resolver performance** compares the last 64 completed exchanges per resolver. Median and p95 use nearest ranks on successful replies, including confirmed blocks. Failures count toward the sample size. Canceled exchanges and cache hits contribute no timings. All samples reset on restart. The simulator makes no network requests and cannot predict an upstream decision or a future alias response.

To set a [weekly rule](local-filtering.md#schedule-a-rule), expand **Repeat on a schedule** in Rules or the profile editor. Select the starting weekdays and both UTC times. The default 15-minute duration still limits the whole rule. Choose **Permanent** to keep repeating until revoked. Enter **Test time** in Rules, Diagnostics or a draft comparison to check the current policy at a different UTC time. Leave it empty to use gateway time. The test clock never changes the rule expiry or the live policy.

Domain checks in **Rules** and **Diagnostics** use authenticated POST forms. The values stay out of request URLs and the checks send no upstream queries.

**Undo revision** reverses the latest eligible dashboard change from the session that made it. It requires the current policy revision to match. The server keeps the previous values and checks them again before restoring them. Global rules preserve their original expiration. Expired profile rules can prevent restoration. A list refresh needs a prior revision to restore. Undo creates a new revision and is itself recorded. The dashboard history is temporary and does not replace a database backup.

No admin page enumerates peer addresses or reads peer histories. SQLite stores configured CIDRs, profile policies, the history row preference and an edit revision. A concurrent CLI edit, changed list or web edit can invalidate a form. On HTTP 409 in **Profiles**, compare your draft with the saved configuration and choose **Review again** before applying. Reloading discards the draft.

## Deploy and verify

- Run `dns_filter -checkConfig -configFile /etc/dnsfilter.yml` to validate settings. JSON includes `dashboard_addr` and `admin_addr` when enabled. The check opens no listeners or secrets. Use [`-checkPolicy`](../README.md#database-checks-and-recovery) on the gateway to also validate stored policy. Live startup validates readability under the service identity.
- **[WireGuard setup](wireguard-setup.md)** includes `make check WG=yes PEER=10.99.0.2` to review access and `make preflight WG=yes` to check the gateway, credentials and firewall before activation. Upgrade the binary to v0.7.0 before using config-only deployment with the new playbook.
- **Ansible** uses `make deploy WG=yes` for the first upgrade and `make deploy-config WG=yes` for later configuration changes. Provision secrets separately. Ensure UFW is active with working SSH access before enabling the dashboard. The playbook checks the dependency on `wg-quick@wg0.service`, adds a TCP allow on wg0 followed by a deny for other ingress to each exact web address and port, and probes the sockets without requesting a page. It removes obsolete rules after activation and restores previous rules on rollback. Reserve the UFW comment `dnsfilter-web-wg0` for this deployment. Review existing rules for overlapping grants.
- **Rootless Podman** uses host networking, the SQLite directory if enabled and a private read-only secrets mount as in [deploy.yaml.example](../deploy.yaml.example). The mapped UID 65532 needs access. Start WireGuard before the user service, verify the tunnel address is assigned on boot and configure host firewall rules before activation. A user service cannot directly order the system manager's WireGuard unit. Use a host startup dependency or a user service pre-start check for the gateway address.
- **Host ingress** should reject packets claiming VPN source addresses on other interfaces, including DNS traffic. For a manually managed host with active UFW, the following example adds the deny first, then puts the wg0 allow above it. Omit 8443 when admin is disabled. Adapt the addresses and verify ordering against existing rules. Do not mix these manual web rules with Ansible management.

```sh
for port in 80 8443
do
  sudo ufw insert 1 deny to 10.99.0.1 port "$port" proto tcp
  sudo ufw insert 1 allow in on wg0 to 10.99.0.1 port "$port" proto tcp
done
sudo ufw status numbered
```

Check UDP and TCP with `dns_filter -checkDNS 10.99.0.1:53` and service readiness at `http://127.0.0.1:8080/health`. Verify two real peers see only their own activity, a non-admin peer cannot sign in, and both listeners are unreachable outside WireGuard. Keep CLI access available for recovery.
