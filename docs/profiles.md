# Filtering profiles by network

The gateway selects filtering policies by WireGuard tunnel address. The HTTPS admin page includes a guided editor and draft comparison. v0.13.0 adds an optional weekly schedule to each rule. All peers start on the default policy. Routing by profile is opt-in. The [personal dashboard](dashboard.md) is optional.

## Enable routing

1. [Back up the database](../README.md#database-checks-and-recovery), binary and configuration before upgrading. With SQLite enabled, startup or an offline command upgrades the database to [schema 7](../internal/storage/migrations/007_filtering.sql) and creates a verified pre-upgrade snapshot. A downgrade needs the matching older database.
2. Keep the existing resolver definitions and merge the following settings into the service configuration. Use your actual WireGuard CIDRs. If you have enabled the dashboard, preserve its separate access restrictions.

```yaml
allowed_clients: [10.99.0.0/24]
database:
  enabled: true
profiles:
  enabled: true
```

3. Run `sudo -u dnsfilter /usr/local/bin/dns_filter -configFile /etc/dnsfilter.yml -checkPolicy` before restarting. This [preflight](../README.md#database-checks-and-recovery) checks stored profiles against configured resolvers and lists on a temporary database copy. Use `-checkConfig` for YAML alone.
4. Use the [guided editor](#guided-editor) or submit a separate policy document through Advanced YAML or the CLI. You can also stage a policy with `profiles.enabled: false` and activate it later. The switch is the only profiles setting in the service YAML.

## Guided editor

Sign in to [HTTPS administration](dashboard.md#enable-optional-administration) and open **Profiles**. The page shows the gateway defaults and whether routing is active. The following example uses `10.99.0.0/24` as the permitted VPN range. Substitute your own addresses.

1. Choose **Create a profile**. Enter `family`, choose **Family** for primary protection and leave ad filtering on **Inherit**. Select **Save to draft**. If a resolver or list is unavailable, the editor explains which dependency you need.
2. On the family profile, choose **Assign → Network** and enter `10.99.0.0/24`. Save to draft. Use **Manage profile → Duplicate** to create `work` with malware protection and upstream ad filtering. Duplicating copies the rules and settings. The original assignments stay in place.
3. Assign `10.99.0.64/26` to `work`. To exempt one device, choose **Add assignment → One device**, enter `10.99.0.70` and select **Gateway default**. The editor adds the single-address prefix for you. If a network contains host bits, choose explicitly between one address and the entire network.
4. To block a domain for one group, choose **Add rule** on its profile. Select **Block** or **Allow**, then choose the scope. New rules cover just the entered name for 15 minutes by default. **Add and preview** fixes the expiry in UTC. **Keep editing** preserves that time. Choose **Permanent** explicitly for a lasting change. Global rules still take precedence.
5. Choose **Preview changes**. Under **Test this draft**, enter the device address and optionally a domain, then choose **Compare policies**. Look for the winning prefix and effective settings in **Saved** and **Proposed**. Test `10.99.0.69` and `10.99.0.70` to check the exception. Only **Apply changes** writes the complete draft to SQLite. **Discard draft** leaves the saved version intact.

Expand **Repeat on a schedule** to set starting weekdays and UTC times. For example, add `schedule: "mon,tue,wed,thu,fri@18:00-20:00"` alongside a rule’s `action` in the YAML below to restrict it to weekday evenings. Omit the schedule to keep a rule continuous. A separate `expires_unix` deadline limits the whole rule. See [schedule syntax and precedence](local-filtering.md#schedule-a-rule).

**Check a device** opens the same comparison without requiring an edit. Use **Test time** to compare saved and proposed rules at the same UTC instant, including overnight windows. A refused IP stops the test. The simulation makes no upstream requests, reads no peer histories and changes no cache entries or counters. It cannot predict an upstream response or an unknown DNS alias. With routing off, both sides use gateway defaults.

**Changing a network** — Review warnings for networks outside the DNS access list or fully covered by smaller assignments. Removing `10.99.0.70/32` exposes the work policy. Disabling work leaves its assignments in place and falls back to the gateway default. Deleting a profile requires removing or reassigning its networks in the draft first. Use **View rules** to remove a rule before replacing it.

Drafts travel in authenticated forms and have no persistent autosave. Apply or copy your draft before leaving the page or signing out. The session expires after 15 minutes. A rule that expires before commit must be removed or renewed and previewed again, including when restoring an older export.

## Example policy document

This example uses the family resolver for most peers, the malware resolver for a smaller work network, and the original gateway policy for one device. The reserved `default` assignment overrides the wider network.

```yaml
profiles:
  - id: family
    primary: family
    ads: inherit
    rules:
      - domain: games.example
        scope: suffix
        action: deny
  - id: work
    primary: malware
    ads: upstream
    rules:
      - domain: updates.example
        scope: exact
        action: allow
assignments:
  - cidr: 10.99.0.0/24
    profile: family
  - cidr: 10.99.0.64/26
    profile: work
  - cidr: 10.99.0.70/32
    profile: default
```

| Example source | Selected policy |
| --- | --- |
| `10.99.0.8` | `family` |
| `10.99.0.69` | `work` |
| `10.99.0.70` | Gateway default |
| `10.99.1.8` | DNS refused by the sample access list |

- The most specific prefix wins. Use `/32` or `/128` for one device. IPv4-mapped clients use their IPv4 address. Write IPv4 assignments in ordinary IPv4 notation. IPv6 clients need their own assignments. Host bits are masked during preview. Duplicate normalized prefixes are rejected.
- An unmatched address, an explicit `default` or a winning profile with `disabled: true` uses the gateway default. A disabled winner stops the search. Removing an assignment can allow a broader one to take effect.
- Profile IDs use up to 64 lowercase letters, digits, hyphens or underscores. The built-in `default` cannot be redefined. Assignments never grant DNS, dashboard or admin access.
- Preserve the original source address. Devices sharing a tunnel IP share a profile and personal view. Review single-address assignments and clear in-memory history before reassigning a WireGuard address.

## Profile fields

| Field | Behavior |
| --- | --- |
| `primary` | `inherit` uses the global primary. `family`, `malware` and `unfiltered` select `resolver_anti_porn`, `resolver_anti_malware` and `resolver_unfiltered` respectively. |
| `ads` | `inherit` uses the global ad switch and list mode. `off` skips ad filtering. `upstream` uses `resolver_anti_ads`. `local` checks selected lists. `hybrid` checks those lists and uses the ads resolver on a miss. |
| `lists` | Required for `local` and `hybrid` only. Use active, enabled IDs such as `lists: [hagezi-normal]`. [Preload and enable](local-filtering.md) each source first. A referenced source must remain enabled until its references are removed. |
| `rules` | Optional list of domain rules. Each needs a domain, `exact` or `suffix` scope and `allow` or `deny` action. Optional `expires_unix` is an absolute Unix time in seconds. Zero or omission makes the rule permanent. |
| `disabled` | Defaults to false. Set true to keep a profile and its assignments while reverting its peers to the gateway default. |

For a feed that should apply only to a group, [register and refresh](local-filtering.md#add-a-file-or-https-feed) it while disabled. Choose **Enable for profiles only** on the Lists page or run `dns_filter -configFile /etc/dnsfilter.yml -admin enable-profiles team` for a feed called `team`. Add `lists: [team]` and `ads: local` or `ads: hybrid` to the intended profile. The feed refreshes automatically. Unassigned clients, disabled profiles and profiles using `ads: inherit` keep the default lists. Existing feeds retain their scope on upgrade. Use **Enable for default policy** or `-admin enable team` to include the feed in default local and hybrid filtering.

Use whole decimal seconds for `expires_unix`. Explicit nulls, fractional values and empty sequence entries are rejected. Quote IDs such as `"123"` or `"true"` that YAML would treat as numbers or booleans. Use `[]` for an empty collection.

Omitting `primary` or `ads` means `inherit`. An explicit choice can reduce filtering, including selecting an unfiltered primary. Review both fields before applying a change. All referenced resolver roles must exist when submitting profiles, including inactive ones. Keep list references valid even when profile routing is switched off.

The exact YAML whitelist wins first and bypasses all filtering. Global custom rules win next, even over more specific profile rules. Profile rules then precede list checks. Within each scope of administration, exact beats suffix, and the longest matching suffix wins. An allow skips ad filtering while retaining the selected primary. A deny blocks locally. The same selection travels through cache lookup, upstream attribution and CNAME, HTTPS and SVCB alias checks. Temporary exceptions cap the returned lifetime. Previously cached answers on a device can remain until their TTL expires.

## Review and apply

**Advanced YAML** — Choose **Profiles → Advanced YAML** to edit or paste a complete policy. Choose **Use guided editor** to validate and normalize the document, or **Preview changes** to review it directly. Normalization removes comments and formatting. Correct invalid YAML in place before switching. Review the changes, normalized prefixes and counts, then choose **Apply changes**. **Diagnostics** accepts a hypothetical source IP and domain and displays the effective profile, winning prefix, resolver, mode, matching sources and winning local rule. It sends no DNS queries and reads no peer histories. **Rules** continues to edit global rules.

If another edit changes the policy during review, the page keeps your submitted draft. Expand **Compare with saved configuration**, copy any changes you want to retain into your draft, then choose **Review again**. **Discard draft** opens the saved version. There is no automatic merge or draft storage across sessions. A scheduled check that finds no list changes does not invalidate your preview.

**Local CLI** — Run as the service user. Keep exports private because they contain administrative network assignments and domain rules. The CLI accepts YAML or its own JSON export, with a 64 KiB limit on input and normalized YAML. Use `-` for stdin. Put `-offline` before `-admin` only while the service is stopped.

```sh
umask 077
dns_filter -configFile /etc/dnsfilter.yml -admin profiles > previous-profiles.json
dns_filter -configFile /etc/dnsfilter.yml -admin profile-preview profiles.yml
dns_filter -configFile /etc/dnsfilter.yml -admin profile-apply profiles.yml REVISION SHA256
```

Replace `REVISION` and `SHA256` with the preview's `revision` and `sha256` values. The hash covers the policy revision, the normalized document and the gateway settings that affect it, including routing state, inherited filters, resolver endpoints, client networks and whitelist. Preview again after a configuration change. Browser line endings are normalized before the 64 KiB check. The counts measure network assignments added, removed or changed, including changes to the policy behind an existing assignment. They do not measure devices. Each submission replaces both collections together. A concurrent policy change or different candidate requires a fresh preview.

**Reset or roll back** — To restore a saved document, preview it again and apply it with its new revision and checksum. To clear all assignments and profiles, submit the following document. To suspend routing while retaining the stored configuration, set `profiles.enabled: false` in the service YAML and restart. This also allows recovery if a required resolver was removed.

```yaml
profiles: []
assignments: []
```

## Persistence and privacy

Profile edits share the existing SQLite writer and edit revision. The service publishes the new immutable snapshot only after the transaction succeeds. Requests already in flight finish with their original snapshot. Global domain data is shared. Cache keys include the global generation, profile ID and profile revision. A profile-only edit preserves cache entries for unchanged profiles.

SQLite contains configured prefixes and operator rules. It does not collect which devices used them. The personal dashboard stays scoped to one address. [Statistics](statistics.md) label profile denies as **Profile rule** without profile IDs, CIDRs or peer addresses.
