# Writing the policy

[日本語](policy_ja.md)

The policy file (TOML) tells the audit server the thresholds and what is correct for each server. It is not placed on the servers. Without it, the defaults are used.

```bash
hell-audit evaluate --host web1 --policy policy.toml report.json
hell-audit cve --host web1 --cache ~/.local/state/hell-audit/cve --policy policy.toml report.json
hell-audit report reports --policy policy.toml > report.md
```

A sample with every setting and its default is in [examples/policy.toml](../../examples/policy.toml). Copy it and remove the `#` from the lines you want to change. Copying it as is does not change the evaluation.

```bash
cp examples/policy.toml policy.toml
```

`policy.toml` is in the repository's `.gitignore`. It holds values for your own environment, so do not put it in git.

## Shape

```toml
# report_stale if the report is older than this many hours (default 36)
max_age_hours = 36

# settings per module that apply to all hosts
[modules.host]
disk_warning_pct = 80
disk_critical_pct = 90

[modules.ports]
allowed = ["tcp/22", "tcp/443"]

# overrides per host
[hosts.web1]
max_age_hours = 30

[hosts.web1.modules.ports]
allowed = ["tcp/22", "tcp/80", "tcp/443"]

[hosts.db1]   # even with no keys, a host written here gets report_missing if no report arrives
```

## How settings combine

Host settings are laid over the global settings key by key. They do not replace a whole module section.

```mermaid
flowchart TD
  D["Module defaults<br>disk_warning_pct = 80<br>disk_critical_pct = 90"] --> G["[modules.host]<br>disk_warning_pct = 85"]
  G --> H["[hosts.web1.modules.host]<br>disk_critical_pct = 95"]
  H --> R["Values used for web1<br>disk_warning_pct = 85<br>disk_critical_pct = 95"]
```

In the example above, `db1` uses `disk_warning_pct = 85` and `disk_critical_pct = 90` (the default).

The value of one key (a list, for example) is replaced, not merged. If you write `allowed = ["tcp/22"]` globally and `allowed = ["tcp/443"]` for web1, web1 allows only `tcp/443`.

## How mistakes are handled

| Mistake | What happens |
| --- | --- |
| Unknown top-level key (`max_age_hour`, for example) | The policy cannot be read; exit code 2 |
| Unknown module name (`[modules.hots]`) | The policy cannot be read; exit code 2 |
| Unknown key inside a module | `evaluation_failed` (warning) for that module only. The other modules are evaluated |
| `enabled` on a core module, or an `enabled` that is not true or false | The policy cannot be read; exit code 2 |

A misspelling never makes a setting silently have no effect.

## Turning modules off

[Bundled modules](../modules_en.md#bundled-modules) and external modules can be turned off with `enabled`. Core modules cannot.

```toml
[modules.docker]
enabled = false              # not used on any host

[hosts.web1.modules.docker]
enabled = true               # required on web1
```

| Value | Meaning |
| --- | --- |
| (not set) | Used. If the server has turned it off, `module_disabled` (info) says so |
| `false` | Even if it is in the report, it is not used for evaluation, trends or the CVE check |
| `true` | Required. If the server turns it off, `module_disabled` becomes a warning |

The server keeps collecting when you turn a module off here. To stop collecting too, turn it off on the server as in the [deployment guide](deploy_en.md#choosing-the-modules). Writing `enabled = true` for modules that matter lets you notice when someone who took over a server turns them off.

## Where the keys are

The meaning and default of each key are in the "Policy key" column of each module's table in the [specification](../SPEC_en.md).

| Section | Keys | Typical use |
| --- | --- | --- |
| (top level) | `max_age_hours` | You changed the collection interval |
| `host` | `disk_warning_pct`, `disk_critical_pct`, `memory_available_warning_pct`, `swap_warning_pct` | Servers that use a lot of disk |
| `updates` | `security_pending_reports`, `metadata_max_age_hours`, `restart_pending_reports` | Grace period before updates are applied |
| `pro` | `pending_reports` | Grace period for ESM updates |
| `services` | `required` | Services that should be running |
| `ports` | `allowed`, `ignore_processes` | Ports that may be open |
| `firewall` | `required`, `internal_ports` | A firewall is always needed; ports open only on the inside |
| `blocks` | `required_sets`, `ignore_outbound` | The automatic blocking sets must exist |
| `nftables` | `required_tables`, `ignore_tables` | Tables that should exist; tables not compared |
| `logins` | `trusted_networks` | Trusted source ranges |
| `auditd` | `alert_keys`, `immutable`, `required`, `boot_param`, `trusted_networks` | Assumptions about the audit rules |
| `time` | `max_offset_seconds` | Allowed clock offset |
| `certs` | `warning_days`, `critical_days` | When to warn about certificate expiry |
| `configs` | `ignore` | Configuration files that may change |
| `integrity` | `expected_unowned` | Files confirmed to be fine without an owning package |
| `lynis` | `index_drop` | How far the hardening index may drop |
| `correlate` | `skip` | Correlations that do not apply |
| `cve` | `internet`, `kernel_subsystems`, `update_warning_hours`, `epss_critical`, `acknowledged`, `kev_names`, `go_modules`, `ghsa`, `check_max_age_hours`, `watch_max_age_hours`, `packages_max_age_hours` | Parts reachable from outside, CVEs confirmed to have no effect, when the check counts as stopped |

Modules not listed here (sshd, nginx and others) have no policy keys. Every bundled and external module accepts [`enabled`](#turning-modules-off).

## Common settings

### Name the parts reachable from outside

`cve` makes severe CVEs in parts reachable from outside critical. Which parts are reachable from outside depends on how the server is used, so write it per host.

```toml
[hosts.web1.modules.cve]
internet = ["kernel", "openssl", "nginx", "app1"]   # app1 is the name written in hellaudit_cargo_locks
```

### Be told when the CVE check stops

```toml
[modules.cve]
check_max_age_hours = 36       # default; cve_check_stale when the last check is older than this
watch_max_age_hours = 6        # cve_watch_stale when the last short-interval check is older; not checked if absent
packages_max_age_hours = 6     # cve_packages_stale when the checked package list is older; not checked if absent
```

All are warnings, in hours from 1 to 8760. Write the last two only when you [check CVEs several times a day](ai_en.md#check-cves-several-times-a-day). While the daily check runs, `cve_check_stale` does not appear, so use `watch_max_age_hours` to notice that the short-interval check stopped. On a server that does not send its package list several times a day, `packages_max_age_hours` would raise a finding every day.

### Acknowledge a CVE confirmed to have no effect

Always write a reason and an end date. After the end date, it appears as a finding again.

```toml
[[hosts.web1.modules.cve.acknowledged]]
package = "nginx"
cve = "CVE-2026-0000"
reason = "this feature is not used"
until = "2027-03-01"
```

### Exclude a single file with no owner

Some packages create files or links in their install scripts without recording them as their own (for example `screen` on Debian-based systems, which creates `screen-cleanup.service` as a link to `/dev/null`). Once you have checked the file, exclude it by its path.

```toml
[hosts.web1.modules.integrity]
expected_unowned = ["/usr/lib/systemd/system/screen-cleanup.service"]   # link to /dev/null created by screen
```

Only a file whose whole path matches is excluded; any other new file is still reported. `acknowledged` does not suit this finding: it has no subject, so until the end date other new files would not be reported either.

An excluded file is not reported here even if its content is replaced at the same path (the content of files with no owner was never compared). By default `aide` does not watch `/usr/lib` either. To notice a replacement, add the file to `hellaudit_aide_paths`.

### Check against advisories published by the authors on GitHub

OSV.dev includes the advisories GitHub has reviewed, but not the ones that authors only published in their own repository (such as those without a CVE number). For each component you care about, write the repository and the product names used in the "Package" field of its advisories.

```toml
[hosts.web1.modules.cve.ghsa]
modsecurity = { repo = "owasp-modsecurity/ModSecurity", packages = ["libmodsecurity3", "libmodsecurity", "ModSecurity", "OWASP ModSecurity", "owasp-modsecurity/ModSecurity"] }
docker-ce = { repo = "moby/moby", packages = ["Docker Engine", "docker-ce"] }
certbot = { repo = "certbot/certbot", packages = ["certbot"] }
```

- The left side is a source package or snap name. Nothing happens on hosts that do not have it
- One product can be named differently from one advisory to the next. Names you did not list appear in `cve_ghsa_not_checked`; add them if they mean the same product
- Distributions often take a fix without raising the version. Matches by upstream version are therefore reported separately as `cve_upstream_advisory` and never become critical. Check the package changelog, and if there is no effect, write the GHSA number in `acknowledged`
- Only the repository name goes to GitHub. No authentication is used, so the limit is 60 requests per hour from one address (lists are cached for 12 hours)

### Acknowledge a finding you accept

For a finding you decided not to fix, such as a setting that is intended, write a reason and an end date. Until that date (UTC, inclusive) it drops to info and does not count in notifications or the exit code. After that it is reported again, with the old reason.

```toml
[[hosts.web1.acknowledged]]
module = "host"
code = "disk_high"
subject = "/backup"
reason = "kept full on purpose to hold old generations"
until = "2027-03-01"
```

| Item | What to write |
| --- | --- |
| `module`, `code` | The 所見 (finding) column of the report (`host/disk_high`) |
| `subject` | The 対象 (subject) column of the report. Leave it out when the column is empty. There is no way to acknowledge every subject at once |
| `reason`, `until` | Required. An empty reason or a date that does not exist is an error |
| `severity` | The severity you accept. The default is `warning`: if the finding becomes critical, it is reported even before the end date. Write `critical` to acknowledge a critical finding |

- To acknowledge it on every server, use `[[acknowledged]]`. It also applies to servers you add later, so prefer writing it per server
- Acknowledged problems appear in every report under 承認済みの問題 with their reason and end date. Notifications only give their number
- A finding with an empty subject (one that puts several things together, such as `updates/security_updates_pending`) stays the same finding when its contents grow. Keep the end date short so that new contents are not missed
- CVEs cannot be written here. Write them as a pair of package and CVE in `modules.cve.acknowledged` above

### Services that should run, and ports

```toml
[hosts.web1.modules.services]
required = ["nginx.service", "chrony.service"]

[hosts.web1.modules.ports]
allowed = ["tcp/22", "tcp/80", "tcp/443"]
```

Without `allowed`, you are told only when a port appears that was not in the previous report.

### Choose the hosts to watch

A host written as `[hosts.<name>]` appears in `hell-audit report` with `report_missing` even if no report has ever arrived. This shows hosts you forgot to set up, or where sending has stopped. Use the same name for `--host`, the folder under `reports/`, and the name registered in hell-mon.
