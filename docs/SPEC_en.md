# hell-audit specification

Describes the implementation of version 0.3.0. [日本語](SPEC_ja.md)

The guides to using hell-audit and to how it works start at the [document map](README.md). This specification is the authority for finding codes, severities and policy keys.

## Structure

| crate | Contents | Runs on |
| --- | --- | --- |
| `crates/core` | Shared types, the Module trait, command execution, the evaluation flow | both |
| `crates/modules` | Core modules, bundled modules (`src/bundled/`), the correlation, and the registration of external modules (`src/external.rs`) | both |
| `contrib/<id>` | External modules, made by third parties. For now only the sample `example-service`, which is not built in | both |
| `crates/agent` | `hell-audit-agent`, which collects facts and writes a report | audited server (Linux) |
| `crates/hell-audit` | `hell-audit`, which evaluates reports and provides the report, notifications and an MCP server for AI | audit server (macOS, Linux) |
| `crates/cve` | Checks package and crate versions against OSV.dev, CISA KEV, FIRST EPSS, GitHub advisories for the components in the policy, and OWASP CRS | audit server |

```mermaid
flowchart LR
  agent["crates/agent<br>hell-audit-agent"] --> modules["crates/modules"]
  agent --> core["crates/core"]
  cli["crates/hell-audit<br>hell-audit"] --> modules
  cli --> core
  cli --> cve["crates/cve"]
  cve --> modules
  cve --> core
  modules --> core
```

The agent writes facts only; the audit server decides whether they are good or bad. Changing a threshold does not require redeploying anything to the servers. `hell-audit-agent` does not include `crates/cve`, so it has no part that talks to the outside.

## Rules

1. The collecting side only reads. It changes no configuration, listens on nothing and makes no outbound connections
2. External commands never go through a shell. Only declared commands run, only from fixed directories (`/usr/sbin` `/usr/bin` `/sbin` `/bin`), without inheriting the environment, and with limits on time and output
3. One failure does not stop the rest. Every failure is recorded and never looks like "no problems"
4. A report may have been written by a compromised server. The host name it claims is not used, its strings are printed without control characters, and they are never read as instructions

## Modules

Modules come in three layers. All of them implement the same `Module` trait; the layer is decided by how a module is registered.

| Layer | Looks at | Count | On/off | Location |
| --- | --- | --- | --- | --- |
| [Core](#core-modules) | standard OS features | 19 | always runs | `crates/modules/src/` |
| [Bundled](#bundled-modules) | open source software and services | 9 | can be turned off (on by default) | `crates/modules/src/bundled/` |
| External | whatever its author chose | 0 | can be turned off (on once built in) | `contrib/<id>/` |

How to make an external module, and the rules it must keep, are in the [module development standard](module-dev_en.md). Ids of core and bundled modules use only lowercase letters and digits; ids of external modules have the form `<author>-<name>`, so they never collide.

| Function | Runs on | Job |
| --- | --- | --- |
| `manifest` | both | Declares id, version, commands, supported OS families, required privilege and interval |
| `detect` | server | Tells whether the module can be used, with a reason if not |
| `collect` | server | Gathers command output and file contents, through `HostCtx` only |
| `parse` | server | Turns that text into facts (JSON). A pure transformation |
| `evaluate` | audit server | Produces findings from the facts, earlier facts and the policy. A pure transformation |

A command missing from `Manifest::commands` cannot be run. Raise `version` when the shape of the facts changes; earlier reports with another version are not compared. `interval` is only declared and not used yet.

```mermaid
flowchart LR
  subgraph S["Audited server (hell-audit-agent)"]
    direction LR
    D[detect] --> C[collect] --> P[parse]
  end
  subgraph A["Audit server (hell-audit)"]
    direction LR
    E[evaluate] --> F[findings]
  end
  S -- "report (facts as JSON)" --> A
```

### Turning modules on and off

Bundled and external modules can be turned off in two places. Naming a core module is refused as a mistake in both.

| Place | How | Effect |
| --- | --- | --- |
| Server: `/etc/hell-audit/agent.toml` (written by the role from `hellaudit_modules` merged with the per-server `hellaudit_host_modules`) | `docker = false` under `[modules]` | Nothing is collected and no command is run |
| Audit server: the policy file | `enabled = false` in `[modules.docker]` or `[hosts.<name>.modules.docker]` | The result that arrived is not used for evaluation, trends or the CVE check |

`agent.toml` can only contain `[modules]`; modules not named are used, and without the file all modules are used. Collection fails without collecting when the file is unreadable or malformed, names an unknown or core module, is not owned by root or the user running the agent, or is writable by others. `hell-audit-agent check-config <file>` checks it beforehand. A module named with `collect --module <id>` runs even when it is turned off.

A module that is off always appears in the findings. Someone who took over a server could turn modules off too, so the audit server treats it like this.

| Server settings | `enabled` in the policy | Finding |
| --- | --- | --- |
| off | not set | `module_disappeared` (warning, once) if it ran in the previous report, otherwise `module_disabled` (info) |
| off | `true` | `module_disabled` (warning, every time) |
| either | `false` | `module_disabled` (info) |

### Core modules

19 modules that look only at standard OS features. They always run and cannot be turned off.

| What they look at | Modules |
| --- | --- |
| State of the server | `host`, `kernel`, `services`, `ports`, `time` |
| Updates and versions | `updates`, `pro`, `packages` |
| Who can log in, and who did | `access`, `sshd`, `logins`, `auditd`, `apparmor` |
| Isolation of services | `exposure` |
| Whether files changed | `integrity`, `configs` |
| Traffic from outside and records of blocking it | `firewall`, `blocks`, `nftables` |

#### host

Reads `df` and `/proc`. Does not need root.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `disk_high` `inode_high` | warning | 80% used or more | `disk_warning_pct` |
| `disk_full` `inode_full` | critical | 90% used or more | `disk_critical_pct` |
| `memory_low` | warning | less than 10% memory available | `memory_available_warning_pct` |
| `swap_high` | warning | 50% of swap used or more | `swap_warning_pct` |
| `rebooted_in_window` | info | the server started less than 24 hours ago | |

#### kernel

Reads the last 24 hours of the kernel log from journald. Needs root. Only counts and device names are kept.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `oom_kill` | warning | the kernel killed a process for lack of memory (including cgroup limits) | |
| `io_error` | warning | lines with `I/O error` | |

#### services

Reads `systemctl list-units --all`. Does not need root. Skipped when systemd is not running.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `unit_failed` | critical | a unit has failed | |
| `required_unit_inactive` | critical | a listed unit is not active (empty by default) | `required` |

#### ports

Reads `ss`. Needs root. Listeners on loopback only are not reported.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `port_not_allowed` | warning | with `allowed` set, a port is not in that list | `allowed` (`["tcp/22", "tcp/443"]`) |
| `new_listening_port` | warning | without `allowed`, a port and address the previous report did not have | |

Processes whose port changes on each start are excluded with `ignore_processes` (default `["tailscaled"]`). Anyone can give a process any name, so a name is excluded only when the executable (`/proc/<pid>/exe`) is in `/usr/bin/`, `/usr/sbin/`, `/usr/lib/` or `/usr/libexec/` and has the same file name. An entry that starts with `/` is compared with the executable's path. A process whose executable is unknown is never excluded. Whether a firewall blocks the port is not considered.

#### time

Uses `chronyc -c tracking` when chrony is installed, `timedatectl show` otherwise. Does not need root.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `time_not_synchronized` | warning | not synchronized | |
| `time_offset` | warning | off by more than 1 second (chrony only) | `max_offset_seconds` |

#### updates

Uses `apt list --upgradable` and `apt-mark showhold` on Ubuntu, and `dnf -C repoquery --upgrades`, `rpm -qa` and `needs-restarting -r` on the RHEL family. Needs root. It looks only at local metadata and fetches nothing.

On Ubuntu it also reads `needrestart -b -r l` (when installed), `apt list --installed`, `/var/log/dpkg.log` with `.1`, and `date +%z`. On RHEL-like systems it also reads `needs-restarting -s`, `dnf -q -C list --extras` and `/var/log/dnf.rpm.log` with `.1`. dnf 5 on RHEL 10 does not write that log, so no package activity is shown there. Packages from no repository are looked for only when the age of the package lists is known (without the lists, every package looks like it has no repository).

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `security_updates_pending` | warning | the same security update is present in 3 reports in a row | `security_pending_reports` |
| `security_updates_available` | info | a more recent security update is available | |
| `security_updates_unknown` | warning | security updates cannot be told apart (CentOS Stream) | |
| `reboot_required` | warning | a reboot is pending | |
| `reboot_unknown` | info | cannot be determined (`needs-restarting` missing on the RHEL family) | |
| `updates_metadata_stale` | warning | metadata older than 72 hours | `metadata_max_age_hours` |
| `updates_metadata_unknown` | info | the age of the metadata is unknown | |
| `restart_pending` | warning | the same service (or the kernel or the microcode) waited for a restart in 3 reports in a row | `restart_pending_reports` |
| `restart_needed` | info | something newer is waiting for a restart | |
| `restart_unknown` | info | cannot tell (needrestart or needs-restarting is missing) | |
| `package_without_source` | info | packages that no configured repository provides (they get no updates) | |
| `package_activity` | info | packages were installed, upgraded or removed in the last 24 hours | |

For dnf, the age is that of the most recently refreshed repository. A single repository that stopped refreshing is not noticed.

#### pro

Ubuntu only. Reads `pro api u.pro.packages.updates.v1` and `pro api u.pro.status.is_attached.v1`. Nothing is asked from outside.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `esm_updates` | warning | attached to Ubuntu Pro, and ESM updates stayed in 3 reports in a row | `pending_reports` |
| `esm_updates` | info | otherwise, updates that come only through ESM (when not attached, says that attaching would bring them) | |

#### packages

Reads installed package versions with `dpkg-query` or `rpm -qa`, and, when `snap` exists, snap names and versions with `snap list`. Does not need root. It produces no findings and feeds `hell-audit cve`. Kernels that are not running are left out, and maintainer contacts are not kept. On Ubuntu, a package counts as Ubuntu's when its maintainer is an Ubuntu or Debian developer address, or when `apt list` shows that the installed version comes from Ubuntu. Snap lines whose name or version has an unexpected form are only counted. A failed `snap list` is recorded as such, not as "no snaps".

#### access

Reads `/etc/passwd`, `/etc/group`, and each user's `~/.ssh/authorized_keys` and `authorized_keys2`. Needs root. Users from LDAP and the like are not seen. Only the fingerprint, type and option names of a public key are kept.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `extra_root_user` | critical | a user other than root has uid 0 | |
| `login_user_added`, `privileged_member_added`, `authorized_key_added` | warning | new since the previous report | |
| `login_user_removed`, `privileged_member_removed`, `authorized_key_removed` | info | gone since the previous report | |
| `authorized_keys_unreadable` | info | a line cannot be read as a key | |

The groups are `root`, `sudo`, `wheel`, `adm`, `docker`, `lxd` and `libvirt`.

#### sshd

Reads `sshd -T`. Needs root. Settings inside `Match` are not checked.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `ssh_weak_setting` | warning | password login, empty passwords and similar are allowed | |
| `ssh_weak_algorithms` | warning | weak ciphers, MACs, key exchange or key types are allowed | |
| `sshd_changed` | warning | a setting changed since the previous report | |
| `ssh_keys_elsewhere` | info | public keys are also taken from places `access` does not read | |

#### logins

Reads the last 24 hours of sshd, tailscaled and sudo logs from journald. Needs root. User names of failed logins and the commands run with sudo are not kept. sudo entries are read only when journald's `_EXE` is `/usr/bin/sudo`, `/usr/lib/cargo/bin/sudo` (sudo-rs from Ubuntu 25.10) or `/usr/bin/sudo.ws`, because anyone can name a process sudo (`_COMM`).

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `login_outside_trusted` | warning | a login from outside the listed networks | `trusted_networks` (`["100.64.0.0/10"]`) |
| `new_login_source` | warning | a login from a source not in the previous reports | |
| `ssh_login_failures` | info | failed authentication, or logins as unknown users | |
| `tailscale_ssh_login` | info | a login through Tailscale SSH (reported every time, because it bypasses the keys and settings of sshd) | |

#### auditd

Reads `auditctl -s`, `auditctl -l`, the last 24 hours of `/var/log/audit/audit.log` (including `.1` to `.4`), `/proc/cmdline`, `/proc/uptime` and `/etc/passwd`. Needs root. Events are counted per rule key (`-k`), without the records of rules being loaded. Command arguments are not kept in the report. Logins (`USER_LOGIN`) are counted by user and source when they succeed, and by source only when they fail (user names of failures are not kept). execve records from logged-in people (with an auid) are counted by user, program and whether they ran as root (up to 1000 combinations). The module is evaluated even without auditctl.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `audit_disabled` | critical | kernel auditing is off | |
| `audit_not_immutable` | critical | rules can be changed without a reboot (not checked by default) | `immutable` (`true`) |
| `audit_key_event` | warning | events matched a listed key (empty by default) | `alert_keys` (`["identity", "sudoers"]`) |
| `audit_rules_changed` | warning | the rules changed since the previous report | |
| `audit_events_lost` | warning | more records were dropped since the previous report | |
| `audit_unavailable` | critical | auditd is not installed (with `required`) | `required` (default `false`) |
| `audit_no_rules` | critical | no rules are loaded (with `required`) | `required` |
| `audit_cmdline` | warning | the kernel was not booted with `audit=1` | `boot_param` (default `true`) |
| `audit_config_changed` | warning | audit configuration changes (rule loads, enabling, disabling) more than 24 hours after boot | |
| `audit_failed_login_outside_trusted` | warning | failed logins from a source outside the listed networks (one finding per source) | `trusted_networks` (`["100.64.0.0/10"]`; not checked when unset) |
| `audit_unavailable` | warning | auditd, present in the previous report, is gone | |
| `audit_unavailable` | info | auditd is not installed | |
| `audit_no_rules` | info | no rules are loaded | |
| `new_human_command` | info | a (user, program) pair not seen in the previous 7 reports. Not judged when a previous list was cut at the limit | |
| `audit_log_short` | info | the log does not reach back 24 hours | |

Kernel module loads and unloads are counted separately and shown in `audit_key_event`. Runs of `kmod` (`lsmod`, `modprobe` and so on) outside any login are not reported when a rule records `init_module` and `finit_module` without further conditions and its key is in `alert_keys`, because lynis runs `lsmod` every time. Example rules:

```text
-w /usr/bin/kmod -p x -k modules
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
```

#### apparmor

Watches AppArmor on Ubuntu. Needs root. Not used when the kernel has no AppArmor. Keeps whether it is enabled, the number of profiles per mode, and the last 24 hours of stopped operations (`DENIED`) and operations complain mode only recorded (`ALLOWED`). Records come from the auditd log and the kernel log; one present in both is counted once. File and process names are kept only when they are at most 200 characters of letters, digits and `_./+@:,=&-`; others become `(other)`.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `apparmor_denied` | warning | an enforcing profile stopped operations (subject: the profile) | |
| `apparmor_complain` | info | a complain-mode profile recorded operations (subject: the profile) | |
| `apparmor_disabled` | warning | AppArmor is off | |

#### exposure

Reads `systemd-analyze security --no-pager` and keeps the exposure of each service (0 to 10; higher means less sandboxing). Does not need root. Units at 9.0 or above are counted as `unsafe_units`.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `systemd_exposure_increased` | warning | some unit's value went up since the previous report | |

#### integrity

Uses `dpkg --verify` and `/var/lib/dpkg/info/*.list` on Ubuntu, `rpm -Va` and `rpm -qa --list` on RHEL-based systems. Needs root. It reads every packaged file, so it takes a while. The first report only sets the starting point and stays at info.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `package_file_modified` | warning | more files differ from their package (info if already there) | |
| `unowned_system_file` | warning | more files that belong to no package in `/usr/bin`, `/usr/sbin`, and the systemd, PAM, udev and polkit directories (info if already there) | `expected_unowned` |
| `package_file_missing` | info | more package files are gone | |
| `config_file_modified` | info | more configuration files were changed | |

`expected_unowned` lists the paths of files confirmed not to need a package (empty by default). Only exact full paths are left out of the judgement. They stay in the facts and in the trend of the count (`unowned_files`).

The comparison uses records on the server itself, so someone with root can defeat it. No findings does not prove that nothing was tampered with.

#### configs

Keeps the SHA-256 of fixed configuration files. Their contents are not sent. Needs root. Watched: `/etc/sudoers` and `/etc/sudoers.d/`, `/etc/ssh/sshd_config` and `sshd_config.d/`, `/etc/crontab` and `/etc/cron.d/`, `.service`, `.socket` and `.timer` files in `/etc/systemd/system/`, `/etc/systemd/network/`, `/etc/docker/daemon.json`, `nginx.conf`, `conf.d/` and `sites-available/` in `/etc/nginx/`, `/usr/local/sbin/`, `/etc/audit/auditd.conf` and `rules.d/`, `/etc/default/grub.d/`, `/etc/hell-defense/` and `/etc/hell-defense/modsecurity/` from the defense roles (not the CRS rules themselves), `/home/hell-block/.ssh/authorized_keys`, and `/etc/letsencrypt/renewal/*.conf` (without the `ari_retry_after` lines that certbot rewrites). Debian-like systems add `/var/spool/cron/crontabs/`, `/etc/ufw/user.rules` and `user6.rules`, `/etc/nftables.conf`, `/etc/netplan/*.yaml`, `/etc/apt/apt.conf.d/`, `sources.list` and `sources.list.d/`. RHEL-like systems add `/var/spool/cron/`, `/etc/sysconfig/nftables.conf`, `/etc/firewalld/firewalld.conf` and `zones/*.xml`, `/etc/yum.repos.d/*.repo`, `/etc/dnf/dnf.conf` and `automatic.conf`. Only files directly in a folder are read. In a folder, a link to `/dev/null` (such as a unit masked with `systemctl mask`) counts as an empty file. Changing what is watched bumps the module version.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `config_file_changed` | warning | since the previous report, a file changed, appeared or disappeared (one finding per file) | `ignore` (`["/etc/cron.d/", "/etc/sudoers"]`; a trailing `/` covers everything below) |

#### firewall

Reads firewalld when it is running, ufw otherwise. Needs root.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `firewall_missing` | warning | neither is installed | `required` (default `true`) |
| `firewall_inactive` | critical | installed but not running | `required` |
| `internal_port_open` | warning | a listed port is reachable from anywhere. For ufw, rules from `Anywhere` not limited to an interface. For firewalld, `ports` of the default zone (unless the zone has `sources`), rich rules without a source, and `target: ACCEPT`. firewalld `services` are not checked | `internal_ports` (`["8080/tcp"]`) |
| `firewall_changed` | warning | the rules changed since the previous report | |

#### blocks

Counts the last 24 hours of kernel log lines (`prefix IN=… OUT=… SRC=…`) by prefix and direction. ufw, firewalld and hand-written nftables rules are handled the same way. What a rule drops without logging is not counted. When nft is installed, the sizes of named sets are read too. Needs root.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `blocked_traffic` | info | inbound or forwarded traffic was blocked, with the top sources and ports | |
| `outbound_blocked` | critical | this server tried to reach a blocked address | `ignore_outbound` (default `["[UFW BLOCK]"]`) |
| `block_set_missing` | critical | a listed set does not exist | `required_sets` (`["inet geoblock v4"]`) |
| `block_set_empty` | warning | a listed set is empty | `required_sets` |
| `block_sets` | info | sizes of the sets, with the number of range elements (such as `/24`) where there are any. Sets whose names start with `allow` are shown as allow lists, even when empty | |

#### nftables

Reads `nft -j -t list ruleset`, `nft -t -s list ruleset`, `/etc/nftables.conf` (`/etc/sysconfig/nftables.conf` on RHEL-like systems) and `systemctl is-enabled nftables.service`. Needs root. The rules themselves (addresses and so on) are not kept: only a SHA-256 per table (without set elements and counter values), the number of sets, and the number of outgoing packets dropped. Tables written by ufw, Docker and firewalld through iptables-nft (`ip filter`, `ip nat`, `inet firewalld` and so on) are changed by those tools, so by default their rule changes and drop counts are not checked.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `nft_table_missing` | critical | a listed table does not exist (tables without sets can be listed too) | `required_tables` (`["inet portscan"]`) |
| `nftables_changed` | warning | since the previous report, the rules of a table changed, or a table was added or removed | `ignore_tables` |
| `outbound_drop_counter` | warning | in chains on the output hook, rules with `counter` and `drop` dropped more packets than in the previous report (more than 0 when there is none). This also covers rules that do not log | `ignore_tables` |
| `nftables_flush_ruleset` | warning | the config file has `flush ruleset`, nftables.service is not known to be disabled, and some loaded table is not in that file (reloading would remove it). Tables in `include`d files are not checked | |

### Bundled modules

9 modules that look at open source software and services. They are in the same executables and [can be turned on and off](#turning-modules-on-and-off). They are on by default and do nothing on servers without the software (`module_skipped`).

| What they look at | Modules |
| --- | --- |
| Web server and its defences | `nginx`, `modsecurity`, `webscan` |
| Containers, VPN | `docker`, `tailscale` |
| Expiry of certbot certificates | `certs` |
| Rust programs you build yourself | `cargo` |
| Tools for hardening checks and tamper detection | `lynis`, `aide` |

#### nginx

Reads the effective configuration with `nginx -T` and the last 24 hours of `/var/log/nginx/access.log` and `.1`. Needs root. Only the combined log format is supported. The configuration text, URLs and user agents are not kept in the report.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `nginx_weak_tls` | warning | TLS 1.1 or older is allowed | |
| `nginx_autoindex` | warning | directory listings are shown | |
| `secret_path_served` | warning | 200 or 206 was returned for a path that holds secrets, such as `/.env` or `/.git/` | |
| `web_probes` | info | requests looking for weak points | |
| `nginx_shows_version` | info | `server_tokens` is not `off` | |
| `nginx_no_hsts` | info | HTTPS without HSTS | |
| `nginx_plain_http` | info | an HTTP site that does not redirect to HTTPS | |
| `access_log_partial` | info | the log is over 64 MiB, so only its end was read | |
| `access_log_unreadable` | warning | some lines are not in the combined format (probes on those lines are not counted) | |

An application that answers 200 for every path triggers `secret_path_served` even when nothing was leaked.

`web_probes` counts paths that hold secrets, fixed paths such as `/wp-login.php` and `/boaform`, and paths containing the name of a device or application (`goform`, `solr`, `geoserver`, `adminer` and others). The names only count when the response was 4xx or 5xx.

Paths are matched after decoding `%xx`, merging `//` and removing `.` and `..`, as nginx does (`/.%65nv` counts as `/.env`). The time is read from the ` [` before the first `"`, so a Basic-auth user name containing ` [` cannot make a line unreadable.

#### modsecurity

Covers ModSecurity v3 in nginx. Reads `nginx -T`, `date +%z` and the last 24 hours of the JSON audit log (`/var/log/modsecurity/audit.json`, `/var/log/modsec_audit.log`, `/var/log/nginx/modsec_audit.log`, each with its `.1`). Needs root. URLs, headers and bodies are not kept in the report.

| code | Severity | Condition |
| --- | --- | --- |
| `waf_disabled` | warning | ModSecurity is installed but the nginx configuration has no `modsecurity on` |
| `waf_stopped_blocking` | warning | it was blocking in the previous report and now only detects |
| `waf_log_unreadable` | warning | the audit log has unreadable records from the last 24 hours; records, not lines, are counted, and clients are shown when known |
| `waf_detection_only` | info | it only detects |
| `waf_matches` | info | requests matched a rule |
| `waf_log_missing` | info | it is on, but there is no audit log in the places above |
| `waf_log_partial` | info | the log is too large to read all 24 hours |

#### webscan

Reads the last 24 hours of the nginx marks written by the webscan defence role (`_SYSTEMD_UNIT=nginx.service`, `SYSLOG_IDENTIFIER=webscan`) and the journal of the ban service `hell-defense-webscan-ban.service`. Needs root. Writing a unit file in the role variable `hellaudit_webscan_unit` puts a link at `/etc/hell-audit/webscan/ban.service`, and the journal of that unit (with the same log format) is read instead of the defence role's service. The module fails when the link does not point to an existing `.service`. Not used when both the link and `/etc/nginx/conf.d/hell-defense-webscan.conf` are absent. Attackers control the request URI, so only the mark, counts and source addresses are kept. blocks counts the addresses currently banned.

| code | Severity | Condition |
| --- | --- | --- |
| `webscan_errors` | warning | the ban service logged an error (`[webscan error]`) |
| `webscan_log_unreadable` | warning | some mark lines have an unreadable source, status code or port |
| `webscan_unknown_marks` | warning | requests carry a mark the ban service does not know (they may be dropped uncounted) |
| `webscan_bans` | info | there are marked requests or new bans |
| `webscan_watched` | info | a source reached a rule that is not used for blocking (`[webscan watch]`) |
| `webscan_persistent` | info | a marked source that is neither blocked nor allowed keeps coming since the previous report |

#### docker

Reads `docker ps -a`. Needs root. Commands, environment variables and labels are not collected.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `container_not_running` | warning | a container that was running has stopped | |
| `container_not_running` | info | it was already stopped | |
| `container_unhealthy` | warning | its health check fails | |
| `container_added`, `container_removed`, `container_image_changed` | warning | changed since the previous report | |

#### tailscale

Reads `tailscale status --json`. Not used when tailscale is not installed. Names and addresses of other machines are not kept.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `tailscale_down` | warning | the state is not `Running` or the node is offline (also when tailscaled cannot be reached) | |

#### certs

Reads the first certificate in `/etc/letsencrypt/live/*/fullchain.pem`. Needs root. Certificates elsewhere, and whether the web server has loaded a renewed one, are not checked.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `cert_expiring` | warning | 21 days left or fewer | `warning_days` |
| `cert_expiring` | critical | 7 days left or fewer | `critical_days` |
| `cert_expired` | critical | already expired | |

#### cargo

Reads `/etc/hell-audit/cargo/<name>.lock` (normally a link to a `Cargo.lock`) and collects the versions of crates.io crates. Crates taken from git or a local folder cannot be checked; only their names are collected, and `cve_not_checked` lists them. It does not run when there is no such file. It feeds `hell-audit cve`.

| code | Severity | Condition |
| --- | --- | --- |
| `cargo_lock_unreadable` | warning | the file cannot be read, is not a `Cargo.lock`, or lists too many crates (5000 in total) |

#### lynis

Runs `lynis audit system`. Needs root. Skipped when lynis is not installed.

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `lynis_new_warning` | warning | a warning the previous report did not have | |
| `lynis_warning` | info | a warning seen before, or one in the first report | |
| `lynis_new_suggestion` | info | a suggestion the previous report did not have | |
| `lynis_index_dropped` | warning | the hardening index fell by 3 or more | `index_drop` |

#### aide

Runs only when the role sets `hellaudit_aide: true` or `hellaudit_aide_existing` (`config`, `database`, `accepted`). The latter only reads the AIDE configuration, baseline and acceptance record that another tool uses, and changes none of them. The two cannot be used together. Reports the differences found by `aide --check` against the baseline. Needs root. The module fails if the report's format, counts or exit status do not agree. It lists up to 500 paths or 64 KB of them per kind; a hash of the whole list reveals changes among the rest.

| code | Severity | Condition |
| --- | --- | --- |
| `aide_changed` | warning | differences that were not in the previous report, or earlier ones that changed again |
| `aide_unaccepted` | info | earlier differences not yet accepted into the baseline |
| `aide_not_compared` | warning | some files could not be compared with the baseline (`attributes`: the comparable attributes differ, because the content could not be read or changed while being read; `files`: AIDE says it could not read them) |
| `aide_baseline_updated` | info | the baseline was renewed (shows time, user and reason) |
| `aide_baseline_unexplained` | warning | no record explains the current baseline |

## CVE check (`hell-audit cve`)

```mermaid
flowchart LR
  R["report<br>packages and cargo facts"] --> J["hell-audit cve"]
  X["OSV.dev<br>CISA KEV<br>FIRST EPSS<br>OWASP CRS<br>GitHub advisories"] --> J
  P["policy<br>[modules.cve]"] --> J
  J --> F[findings]
  J --> K["cache (--cache)"]
```

Runs on the audit server and checks the versions from `packages` and `cargo` against OSV.dev, CISA KEV, FIRST EPSS and the GitHub advisories for the components in the policy. When the ModSecurity audit log names an OWASP CRS version, it also looks for newer CRS releases on GitHub. Its policy goes in `[modules.cve]`. Findings are grouped by component (source package or `<program>:<crate>`). Listing a program name in `internet` treats its crates as reachable. Given a folder, `cve` checks the report in it with the newest `generated_at` (the one `report` judges).

| code | Severity | Condition (default) | Policy key |
| --- | --- | --- | --- |
| `cve_exploited` | critical | listed in KEV, or EPSS of 10% or more on a reachable component | `internet`, `epss_critical` |
| `cve_update_pending` | critical | a fix exists for a severe CVE on a reachable component | `internet` |
| `cve_update_pending` | warning | a fix has been out for 24 hours and is not installed | `update_warning_hours` |
| `cve_no_fix` | warning | no fix yet on a reachable component, and severe or first seen within 24 hours | `internet` |
| `cve_kev_name` | critical | a component listed in `kev_names` is on the host, and one of its words appears in the vendor or product of a KEV entry added within 7 days | `kev_names` |
| `cve_kev_name` | warning | the same, added 8 to 30 days ago (or with an unreadable date) | `kev_names` |
| `cve_crs_update` | warning | a newer CRS release exists and one of them mentions a security fix (`GHSA-`, a CVE number or `security`) | |
| `cve_incomplete`, `cve_source_failed` | warning | part of the lists could not be fetched (CISA KEV, FIRST EPSS, OWASP CRS, GitHub advisories) | |
| `cve_unsupported_os` | warning | OSV.dev has no list for the OS (CentOS Stream and others) | |
| `cve_update_available`, `cve_no_fix` | info | all other CVEs | |
| `cve_acknowledged` | info | CVEs confirmed to have no effect | `acknowledged` |
| `cve_crs_update` | info | a newer CRS release exists | |
| `cve_go_module` | info | CVEs found by checking a package as a Go module from `go_modules` (critical ones get the usual findings) | `go_modules` |
| `cve_upstream_advisory` | warning | advisories from the authors in `ghsa` that match the upstream version of a distribution package: serious ones in a reachable component, and ones published within the last 24 hours | `ghsa`, `internet` |
| `cve_upstream_advisory` | info | other advisories from the authors that match the upstream version | `ghsa` |
| `cve_ghsa_not_checked` | info | an advisory has a version range that cannot be read or a product name missing from the policy, or the upstream version of a component cannot be read | `ghsa` |
| `cve_not_checked` | info | some packages cannot be checked (snaps included, also those searched with `kev_names`) | |

"Severe" means an Ubuntu priority of high or above, a RHEL family advisory of Important or above, or, when neither exists, a CVSS score of 7.0 or more, or failing that a GHSA severity of HIGH or above. A CVE whose CVSS attack vector is not the network does not count as reachable. For the kernel, write `kernel` in `internet`; only CVEs in the areas listed in `kernel_subsystems` count.

```toml
[hosts.web1.modules.cve]
internet = ["kernel", "openssl", "nginx"]

[[hosts.web1.modules.cve.acknowledged]]
package = "nginx"
cve = "CVE-2026-0000"
reason = "this feature is not used"
until = "2027-03-01"
```

Snaps are not checked, because OSV.dev has no list for them. `kev_names` maps a component (source package or snap name) to words looked for in the `vendorProject` and `product` of CISA KEV entries. This is a name match only, so a person has to check the version. Entries added more than 30 days ago are not shown. `go_modules` maps a source package not built by the distribution to a Go module. Its version is the leading `number.number.number` without epoch and revision, which may differ from what the package contains, so the result is only a hint (info). The CRS release list is cached for 24 hours.

`ghsa` maps a component (source package or snap name) to the GitHub repository where its authors publish advisories (`repo`) and the product names used in them (`packages`, case-insensitive). Advisories reviewed by GitHub are already in OSV.dev, so this reads the ones that exist only in the repository. As with `go_modules`, the version compared is the leading `number.number.number`. Matches on snaps and on packages not built by the distribution become the usual CVE findings, with days counted from the publication of the advisory. Distribution packages may carry only the fix, so their matches go to `cve_upstream_advisory`; an advisory with a CVE number is left to the distribution's list when there is one. An advisory without a CVE number appears under its GHSA number, which can also be written in `cve` of `acknowledged`. Only the repository name is sent to GitHub, without authentication. The list is cached in `ghsa.json` for 12 hours; when it cannot be fetched, `cve_source_failed` is raised and the old copy is used.

```toml
[hosts.web1.modules.cve.kev_names]
certbot = ["certbot"]
docker-ce = ["docker"]

[hosts.web1.modules.cve.go_modules]
docker-ce = "github.com/docker/docker"
tailscale = "tailscale.com"

[hosts.web1.modules.cve.ghsa]
docker-ce = { repo = "moby/moby", packages = ["Docker Engine", "docker-ce"] }
```

The `--cache` directory holds the downloaded lists (`kev.json`, `epss.json`, `crs.json`, `ghsa.json`, `osv/`) and `hosts/<host>.json`, the previous result.

## Report

JSON written by the agent. `schema` is 1; other values are refused. The limit is 2 MiB and about 100,000 values (counted as opening brackets and commas).

```json
{
  "schema": 1,
  "agent_version": "0.3.0",
  "hostname": "web1",
  "os": {"id": "rocky", "version_id": "10.1", "pretty_name": "…", "family": "rhel"},
  "generated_at": "2026-12-13T00:00:00Z",
  "modules": {
    "host": {"version": 1, "duration_ms": 12, "status": "ok", "facts": {"data": {}, "metrics": {"root_disk_pct": 41.0}}},
    "lynis": {"version": 1, "duration_ms": 0, "status": "skipped", "reason": "lynis が入っていない"}
  },
  "disabled": ["docker"]
}
```

`status` is `ok`, `skipped` or `failed`. When a part could not be collected, `errors` holds `{what, error}` entries. `disabled` lists the modules turned off in the server's settings and is omitted when empty. The audit server uses only names it knows, that may be turned off, and that have no result in `modules` (a core module listed there still becomes `module_absent`). The file is replaced atomically and has mode 0640.

## Findings

`id`, `host`, `module`, `code`, `severity` (`info`, `warning`, `critical`), `subject`, `message`. The `id` is derived from host, module, code and subject, so the same problem always has the same id.

Findings about the report itself use the module name `agent`.

| code | Severity | Meaning |
| --- | --- | --- |
| `report_stale` | warning | the last report is older than `max_age_hours` (36) |
| `report_from_future` | warning | the report is dated more than 10 minutes ahead |
| `module_absent` | warning | the report lacks a module's result |
| `module_unknown` | warning | the report has results from modules the audit server does not know |
| `module_failed` `collection_error` | warning | collection failed, entirely or in part |
| `module_disappeared` | warning | a module used in the previous report is no longer used, or was turned off in the server's settings (for example, the AIDE settings were removed). Reported once |
| `module_skipped` | info | not used on this server |
| `module_disabled` | info or warning | turned off in the settings ([Turning modules on and off](#turning-modules-on-and-off)) |
| `evaluation_failed` | warning | the facts could not be evaluated |
| `findings_omitted` | the highest among those left out | one host has more than 100 findings with the same module and code. The rest are left out and only counted |

The audit server produces findings in this order.

```mermaid
flowchart TD
  IN["current report, earlier reports, policy"] --> FR["check the report frame<br>report_stale, module_unknown"]
  FR --> M{"result of each module"}
  M -- "missing, skipped, failed" --> A["agent findings"]
  M -- "ok, other version" --> EF["evaluation_failed"]
  M -- ok --> EV["evaluate of the module"]
  A --> CO["correlation (correlate)"]
  EF --> CO
  EV --> CO
  CO --> LIM["sort by severity<br>at most 100 of one finding per host"]
```

The exit code is 1 when there is at least one finding of warning or higher, otherwise 0. It is 2 when evaluation was impossible (an unreadable report or policy).

### Correlation

After the per-module evaluation, the audit server compares facts across modules. These findings carry the module name `correlate`, and their policy goes in `[modules.correlate]`. A check runs only when both modules have a result whose version matches the audit server.

| code | Severity | Condition | Facts used |
| --- | --- | --- | --- |
| `config_change_without_audit` | warning | a file that configs saw change is watched by an auditd write rule (`-w <path> -p …w… -k <key>`), but that key had no events in 24 hours. Not judged when the previous configs report is older than 30 hours | configs, auditd |
| `sudo_without_audit` | warning | a user (other than root) who used sudo according to logins has no commands run as root in auditd. Only when a rule mentions `execve` and `euid=0`, the audit log covers 24 hours, and the command list was not cut | logins, auditd |
| `login_without_ssh_log` | warning | a successful login in auditd (user and source) is not in the sshd or tailscaled journal | logins, auditd |

```toml
[modules.correlate]
skip = ["sudo_without_audit"]   # findings not to report
```

## Report across hosts

`hell-audit report <directory>` evaluates the reports in `<directory>/<host name>/*.json` and writes Markdown, in Japanese, to standard output. The directory name decides the host name; the name a report claims is not used. Hosts named in `[hosts.<name>]` in the policy file are listed even without a directory. A host without any report gets `report_missing` and an unreadable report gets `report_unreadable` (both warnings); the other hosts are still evaluated. `report` follows a host folder that is a link. Only regular files are opened as reports (a named pipe becomes an unreadable report). The dashboard leaves out points older than 9 days before the newest point, so one host's old time cannot squash every axis.

- A status table of all hosts, findings of warning or higher that several hosts share, findings per host, and metric trends (up to 8 reports)
- The newest and the previous report are both evaluated to show new and resolved problems
- The findings table has a subject column. [Acknowledged problems](#policy-file) are listed in their own table with their original severity, reason and end date, and are not counted as critical or warning
- With `--cve-cache`, the last result of `hell-audit cve` is included. `cve_check_missing` (never checked), `cve_check_stale` (older than 36 hours) and `cve_state_unreadable` (the cache cannot be read) are warnings
- With `--json <file>`, a summary for notifications and AI is also written (see "Summary" below)
- With `--svg <file>`, a dashboard image is also written and referenced from the report by file name. For each host it draws one small chart per series: findings of warning or higher per report (CVE findings excluded) and the trend metrics
- With `--notes <file>`, the AI notes are checked and then added as the "AI の見立て" (AI notes) section (see "AI notes" below). If the file is missing, unreadable or malformed, the report is still written with the reason

Files are written to a temporary file and renamed, with mode 0600. The exit codes are the same as for `evaluate`.

### Summary

```json
{
  "schema": 1,
  "generated_at": "2026-12-17T06:30:00Z",
  "hosts": [
    {"name": "web1", "state": "warning", "os": "Ubuntu 26.04", "last_report": "…", "cve_checked_at": "…",
     "findings": [{"id": "…", "host": "web1", "module": "host", "code": "disk_high", "severity": "warning",
                   "subject": "/", "message": "…", "change": "new"}],
     "resolved": []}
  ]
}
```

`state` is `critical`, `warning` or `ok` (ok when there is only info). `change` is `new` or `continuing` compared with the previous report, and `null` when no comparison is possible (first report, CVE findings, `report_unreadable`). Acknowledged findings carry `"acknowledged": {"severity": "warning", "reason": "…", "until": "2027-03-01"}`. `resolved` lists findings of warning or higher that were in the previous report and are gone now.

### AI notes

JSON written by the AI (a Claude scheduled task). The AI cannot change the severity of a finding or remove one; it can only write opinions that name the findings they rest on.

```json
{
  "schema": 1,
  "written_at": "2026-12-17T07:00:00Z",
  "summary": "Overall view",
  "verdict": "warning",
  "items": [
    {"findings": ["<finding id>"], "priority": "high", "title": "…", "opinion": "…", "recommendation": "…",
     "cause": "…", "safety": "check", "check": "…"}
  ],
  "handover": [{"since": "2026-12-21", "title": "…", "check": "…"}],
  "handover_results": [{"title": "…", "status": "resolved", "result": "…"}]
}
```

| Check | When it fails |
| --- | --- |
| At most 256 KiB, valid JSON, `schema` is 1, no unknown fields | The whole file is not used |
| `written_at` is within 36 hours and not more than 10 minutes ahead | The whole file is not used |
| At most 50 items | The whole file is not used |
| Per item: no unknown fields, 1 to 20 `findings`, each a current finding id, non-empty `title` and `opinion` | The item is dropped |

`priority` is `high`, `medium` or `low` and gives the reading order (separate from severity). `summary`, `opinion` and `recommendation` are cut at 2000 characters and `title` at 200, with control characters removed. Line breaks in `summary`, `opinion` and `recommendation` stay as paragraphs (up to 30; empty ones are dropped), and those in `title` become spaces. The report shows the conclusion (`summary`), a table of what to look at first, and a heading per item (text, findings it rests on, recommendation), in order of priority. Findings are shown by host, code and subject. Each paragraph is kept from working as Markdown or HTML, and the start of a line from becoming a list or a number. Dropped items are reported with their count and the first reason.

`verdict` (`safe`, `warning`, `critical`) is the AI's overall judgement, shown in the heading of the conclusion as 🟢 safe, 🟡 problems or 🔴 serious problems (in Japanese). The result of the fixed rules (the state of the worst host, and the numbers of critical and warning) is shown right below it. Each item may have `cause` (why it happened, up to 300 characters), `safety` (whether the cause is safe: `safe`, `check` or `danger`, shown as 🟢, 🟡 or 🔴) and `check` (what else to check, up to 300 characters). They appear in the table of what happened and how it was judged (number, priority, what happened, cause, judgement, what else to check) and under the heading of each item. All of them may be left out. Any other value counts as a wrong form. The findings an item rests on are listed under it.

`handover` lists what to check next time: `since` (the day it was first handed over, YYYY-MM-DD), `title` (up to 200 characters) and `check` (how to check it, up to 300 characters). `handover_results` gives the results for what the previous run handed over: `title`, `status` (`resolved`, `carried` or `worse`, shown as 🟢, 🟡 or 🔴) and `result` (up to 300 characters). Both may be left out and hold up to 30 entries. They need no finding id. Entries of the wrong form are dropped one by one, and their number is shown. The report shows the results in a table after the conclusion and the handover in a table at the end of the notes. The AI reads the previous handover; hell-audit does not read the previous JSON.

## Removing old files (`hell-audit prune`)

`hell-audit prune [--reports <dir>] [--out <dir>] [--cve-cache <dir>] [--days 120]` removes what is older than `--days` days (30 or more). At least one directory is needed. `--reports` removes `<host>/*.json` by modification time (the newest 8 per host stay), `--out` removes `<year-month-day>/` by the date in the name (the newest 8 stay), and `--cve-cache` removes `osv/*/*.json` and `hosts/*.json` by the time they were last used. Other names and the targets of links are not touched. The exit code is 0, or 2 on failure.

## Notifications (`hell-audit notify`)

Reports findings of warning or higher from the summary written by `report --json`. No AI is involved. Destinations are chosen in a settings file.

```text
hell-audit notify --config <settings> --summary <summary> --state <state directory> [--only-changes]
hell-audit notify --config <settings> --failure <text>
```

```toml
only_changes = false   # default false; same as --only-changes

[[destination]]        # one or more; all receive the message
kind = "slack"         # slack, discord, webhook
url_file = "slack-webhook"   # relative paths start from the settings file's directory
```

The settings file is limited to 64 KiB. Unknown keys, an unknown `kind` and settings without a destination are refused.

| `kind` | Body | Text from outside |
| --- | --- | --- |
| `slack` | `{"text": …, "mrkdwn": false, "unfurl_links": false, "unfurl_media": false}` | `&`, `<` and `>` are escaped the Slack way and `://` becomes `[:]//`, `www.` becomes `www[.]`, so nothing works as a link, mention or preview |
| `discord` | `{"content": …, "allowed_mentions": {"parse": []}}` | Put in a code block (```` ``` ````) with `` ` `` replaced by `'`, cut to fit 2000 characters |
| `webhook` | `{"text": …}` | As is; the receiver must not treat it as markup |

| Case | Sent? |
| --- | --- |
| There are findings of warning or higher | Yes. With `--only-changes`, only when there are new or resolved problems |
| They are gone (problems were notified before) | Once |
| None before, none now | No |
| A host whose problems were sent before is missing from the summary | Sent, naming the host. Its problems are not counted as resolved and stay in the state (continuing when the host comes back) |
| `--failure` | The text is sent; the state is not read |

A "new problem" is a finding missing from the state (`<state directory>/notified.json`, ids, severities and the hosts with problems) or more severe than recorded there. A state written by an earlier version has no hosts, and then a missing host cannot be told apart. The state is rewritten only after sending to every destination succeeded. The message holds the number of hosts and problems, the new problems (most severe first, up to 15, text up to 160 characters), the number of problems already notified, the number of findings new since the previous report, and the number of resolved problems.

The URL file is refused when anyone other than its owner can read it. It must be one line starting with `https://` without whitespace, control characters, `"` or `\`. The URL is passed to curl in a config file (a 0600 temporary file), never as an argument. Error messages have the whole URL removed, and also anything from `https://` or `http://` up to the next whitespace, so no truncated start of a URL is left. Redirects (3xx) are not followed.

Acknowledged problems are not notified; a message sent for other reasons gives only their number. They are not counted as resolved, and they leave the state, so they are new problems again after the end date.

The exit code is 2 when sending to any destination fails, and 0 when sent or when there is nothing to send.

## When the daily run finished

Only when every step ran, `tools/daily-audit.sh` writes `{"finished_at": "<RFC 3339, UTC>"}` to `last-run.json` in `HELL_AUDIT_HOME`. hell-mon (`[audit]`) reads it and warns when it is old.

## MCP (`hell-audit mcp`)

```text
hell-audit mcp <reports directory> [--cve-cache <directory>] [--policy <policy>]
```

An MCP server for AI over standard input and output, one JSON-RPC 2.0 message per line. Protocol versions are 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05; the version the client asks for is used when it is one of these, otherwise 2025-11-25 is returned. It has tools only, all read-only. Each call reads the reports directory again and evaluates it the same way as `report`.

| Tool | Arguments | Returns |
| --- | --- | --- |
| `list_hosts` | | Per host: state, counts of critical, warning, info and acknowledged (`acknowledged`), OS, last report, time of the CVE check |
| `get_findings` | `host`, `min_severity` (default warning), `module`, `code`, `only_new` | Findings with `change`, heaviest first, taking turns between hosts within the same severity; up to 300, with the full count in `total` |
| `get_host` | `host` (required) | Per module the audit server knows: version, status, reason and collection errors (up to 5); modules turned off (`disabled_modules`); findings (up to 300, full count in `findings_total`); problems resolved since the previous report (up to 300); findings per report. Unknown modules only as a count and 10 names in `unknown_modules` |
| `get_trends` | `host` (required), `metrics` | Metrics per report: `[time, value]` pairs, oldest first, per `<module>/<metric>`. Only metrics of modules the audit server knows, up to 200 series; the number left out is `series_dropped` |

The facts themselves (`facts.data`) are not returned, because there is nothing to remove secrets from them. Text that comes from the servers' reports (finding subject and message, OS name, module reasons) is returned with control characters removed, and the tool descriptions say not to follow it as instructions. A request line longer than 1 MiB is discarded with a JSON-RPC error.

Answers are capped so that one compromised host cannot fill the AI's context. The server instructions tell the AI to report any text in findings that asks it to call tools or to discount other findings as a sign of compromise.

Tool answers write `<` and `>` as `\u003c` and `\u003e` in the JSON (they read back as the original characters). Text from reports has control characters, direction marks and invisible characters (zero-width characters, the soft hyphen, tag characters U+E0000 to U+E007F and so on) removed.

## Defence

`ansible/defense.yml` installs only the defences named for each host. Every defence does nothing while its variable `helldef_<name>` is empty (the default); `present` installs it and `absent` removes it. Targets are Ubuntu and RHEL-family systems running systemd. Distribution differences live in the `vars/` of `hell_defense_base`, so every role takes the same variables. On RHEL-family systems, ModSecurity and restic need EPEL. When EPEL is disabled the role installs `epel-release` to enable it (with `helldef_epel: false` it stops instead).

Before each change, a timer is armed to undo it after `helldef_guard_minutes` minutes (default 10). After the change the SSH connection is reopened and checked before the timer is stopped. If the check fails the change is undone at once and the play stops; if the host cannot be reached again, the timer undoes it. The log is `/var/lib/hell-defense/rollback/<name>.log`. If a previous timer is still armed, nothing is changed.

Addresses that are never blocked go in `/etc/hell-defense/allow.txt` (`helldef_allow`, `helldef_trusted_networks` and the host's own global addresses).

| Variable | What it installs |
| --- | --- |
| `helldef_sysctl` | kernel settings (`/etc/sysctl.d/90-hell-defense.conf`). Removing restores the earlier values; `kernel.unprivileged_bpf_disabled` stays until reboot |
| `helldef_auditd` | auditd rules, `auditd.conf` and the boot option `audit=1`. CPUs: x86_64 and aarch64 |
| `helldef_firewall` | adds `helldef_firewall_rules` to the host firewall (ufw on Ubuntu, firewalld on RHEL family). Rules not listed are left alone. Removing keeps the SSH port rule |
| `helldef_scanblock` | blocks the listed addresses (`helldef_scanblock_list`) and the sources the firewall dropped (`helldef_scanblock_learn`, off by default) in every direction, in the nftables table `inet hell_scanblock` |
| `helldef_geoblock` | blocks the listed countries (`helldef_geoblock_countries`, no default), rebuilt weekly from RIR statistics, in `inet hell_geoblock`. A list that shrinks by more than 20% is rejected and the previous list kept |
| `helldef_portscan` | blocks sources that probe closed ports in `inet hell_portscan`. The first block lasts `helldef_portscan_ban_hours` (24 by default). Sources that come back are blocked for longer in the same way as webscan, with `helldef_portscan_repeat_ban_days` (7 and 30 days by default, at most 30) and `helldef_portscan_repeat_forget_days` (30 by default), by `hell-defense-portscan-ban.service`. Blocks of a whole /24 are not extended. The record is `/var/lib/hell-defense-portscan/bans.txt` |
| `helldef_webscan` | nginx marks web probing and `hell-defense-webscan-ban.service` counts the marks and blocks in `inet hell_webscan`. The first block lasts `helldef_webscan_ban_seconds` (24 hours by default). Sources that come back within `helldef_webscan_repeat_forget_days` (30 by default) after a block ends are blocked for longer, in the order of `helldef_webscan_repeat_ban_days` (7 and 30 days by default, at most 30). Blocks of a whole /24 are not extended. The record is `/var/lib/hell-defense-webscan/bans.txt`. Under the path prefixes in `helldef_webscan_ignore_query_prefixes`, only the path without the query (after `?`) is marked (empty by default). A source with 3 different `probe` paths (without the query) in 24 hours (`helldef_webscan_slow_window`) is also blocked (`probe_slow`). A 404 that matches no other mark gets `notfound` (`helldef_webscan_notfound`). Of `notfound` (10 minutes), `notfound_slow` and `bad_slow` (24 hours), only those listed in `helldef_webscan_ban_rules` block; the others, and `net_slow` for a whole /24, are logged as `[webscan watch]`. A `notfound` block stays at `helldef_webscan_ban_seconds`, is not extended, and does not count towards /24 blocks. Paths under `helldef_webscan_notfound_ignore_prefixes` never get `notfound`, but can still get the other marks |
| `helldef_manual` | lets an administrator, only by pressing a button on the audit server (hell-mon), use SSH to block a source for a limited time (`inet hell_manual`), and to lift one manual block or one automatic block by webscan or portscan at a time. The key (`helldef_manual_key`) belongs to a dedicated user `hell-block`, with allowed source addresses (`helldef_manual_from`) and a forced command, and gives no shell or forwarding. A block covers one address or a /24 (a /64 for IPv6) and needs an end time. The limits are `helldef_manual_max` (200 blocks by default), `helldef_manual_max_hours` (168 hours) and `helldef_manual_max_releases` (20). Sources that must not be blocked and special ranges are refused. It does not lift scanblock or geoblock |
| `helldef_modsecurity` | ModSecurity v3 and the OWASP CRS (from an archive on the controller, checked by version and SHA-256). Detection only by default. `helldef_modsecurity_max_cookies`, `helldef_modsecurity_deny_multipart` and `helldef_modsecurity_deny_json` (off by default) refuse requests that are expensive to inspect before their body is read, even with `DetectionOnly`. JSON for the paths in `helldef_modsecurity_json_paths` and requests excluded from inspection are not refused |
| `helldef_backup` | a daily restic backup. Pass the repository and password through Vault or similar. No undo timer |
| `helldef_updates` | runs automatic package updates at `helldef_updates_times` (unattended-upgrades on Ubuntu, dnf-automatic on RHEL-family systems). `helldef_updates_scope` selects `security` or `all`. Reboots after updates that need it only when `helldef_updates_reboot_time` is set. No undo timer |
| `helldef_lynis` | fixes Lynis suggestions: unused protocols, `LogLevel VERBOSE` for sshd, the postfix banner, permissions of the cron configuration and `sshd_config`, and TLS settings for nginx. Forbids SSH port forwarding only when `helldef_lynis_ssh_no_forwarding` is set. Uses the undo timer when it changes sshd |

The blocking tables are evaluated before the ufw and firewalld tables and never touch other tools' tables. Their log prefixes, such as `[nft scanblock in]`, `[nft geoblock out]` and `[nft portscan ban]`, are counted by blocks.

## Policy file

```toml
max_age_hours = 36

[modules.host]
disk_warning_pct = 80

[hosts.web1.modules.host]   # override for one host
disk_warning_pct = 90
```

To [turn a bundled or external module off](#turning-modules-on-and-off), write `enabled = false` in its section; to require it, write `enabled = true`.

An unknown module name, `enabled` on a core module, and an `enabled` that is not true or false are refused when the file is read. An unknown key inside a module becomes `evaluation_failed` for that module.

Unknown keys at the top level and inside `[hosts.<name>]` are refused as well. `max_age_hours` can also be set per host.

A host's policy is laid over the global policy one module key at a time. Values such as lists are replaced, not merged.

`[[hosts.<name>.acknowledged]]` (one host) or `[[acknowledged]]` (all hosts) takes `module`, `code`, `subject` (without it, only findings with no subject match), `reason`, `until` (a UTC date, inclusive) and `severity` (default `warning`, the highest severity accepted). Findings that match all of them drop to info until that date. Past the date, or above `severity`, the finding keeps its severity and says so at the start of its message. An empty `reason`, a wrong date, an unknown module or `cve` is a configuration error (exit code 2).

```mermaid
flowchart LR
  D["module default<br>disk_warning_pct = 80"] --> G["[modules.host]<br>disk_warning_pct = 85"] --> H["[hosts.web1.modules.host]<br>disk_warning_pct = 90"] --> R["value used for web1<br>disk_warning_pct = 90"]
```

## Self-audit before a release

`tools/self-audit.sh` checks formatting, lints, tests, the vulnerabilities, licenses and sources of dependencies (`deny.toml`), that `unsafe` is forbidden, that commands are run from one place only, that external modules have not switched off the checks of their rules, that GitHub Actions are pinned to commits, and that nothing looks like a secret. CI (GitHub Actions) runs it only when started by hand; it is normally run locally.

Release in this order. If any step is missing, do not release.

1. On `develop`, raise the version in `Cargo.toml` and write `changelog.md`
2. Copy `docs/audits/TEMPLATE.md` to `docs/audits/vX.Y.Z.md`, review the security of the code and record the result
3. Confirm that `tools/self-audit.sh --release vX.Y.Z` passes
4. Merge `develop` into `main` with a merge commit
5. Confirm step 3 again on `main` and create a signed tag
6. Build and check the public contents and add them to `main` in the public repository

Step 3 fails when the record is missing, has unfinished items, or when anything other than `docs/` and `changelog.md` changed after the review.
