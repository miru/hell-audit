# Module list

[日本語](modules_ja.md)

hell-audit collects facts with 28 modules, 19 core and 9 bundled, and runs one correlation on the audit server. Every module only reads and does not change the server's configuration. If a tool is not installed, that module is only `skipped`, and the other modules still run.

| Layer | Looks at | On/off |
| --- | --- | --- |
| [Core modules](#core-modules) | standard OS features | always run |
| [Bundled modules](#bundled-modules) | open source software and services such as nginx and Docker | [can be turned off](guide/policy_en.md#turning-modules-off); on by default |
| External modules | made by third parties | can be turned off; [how to make one](module-dev_en.md) |

Finding codes, severities, conditions and policy keys are in the [specification](SPEC_en.md). `hell-audit modules` prints the list for your local build.

"root" marks modules that do not give correct results unless run as root. All modules support Ubuntu and the RHEL family; only `pro` and `apparmor` are for Ubuntu.

## Core modules

They look only at what comes with the OS. They cannot be turned off.

### State of the server

| Module | What it looks at | Tools used | root |
| --- | --- | --- | --- |
| `host` | Kernel, uptime, memory, disk, reboots in the last 24 hours | `df`, `/proc` | |
| `kernel` | Processes killed for lack of memory, I/O errors (24 hours) | `journalctl` | needed |
| `services` | Failed services, services that should be running | `systemctl` | |
| `ports` | Listening ports | `ss` | needed |
| `time` | Time synchronization | `chronyc`, `timedatectl` | |

### Updates and versions

| Module | What it looks at | Tools used | root |
| --- | --- | --- | --- |
| `updates` | Pending updates, pending restarts, packages in no repository, package changes in the last 24 hours | `apt`, `dnf`, needrestart, needs-restarting | needed |
| `pro` | Updates that come only through Ubuntu Pro ESM | `pro` | |
| `packages` | Versions of installed packages (used by `hell-audit cve`) | `dpkg-query`, `rpm`, `snap` | |

The vulnerability check itself is done by `hell-audit cve` on the audit server. The servers only write out versions.

### Who can log in, and who did

| Module | What it looks at | Tools used | root |
| --- | --- | --- | --- |
| `access` | Users who can log in, privileged groups, SSH public keys (fingerprints only) | `/etc/passwd` etc. | needed |
| `sshd` | The sshd configuration actually in effect | `sshd -T` | needed |
| `logins` | Logins, failed logins, sudo, Tailscale SSH (24 hours) | `journalctl` | needed |
| `auditd` | Kernel audit state, counts per rule, logins, commands run by people (24 hours) | `auditctl`, `audit.log` | needed |
| `apparmor` | Whether AppArmor is on, operations its profiles stopped, and operations complain mode only recorded (24 hours) | `audit.log`, `journalctl` | needed |

### Isolation of services

| Module | What it looks at | Tools used | root |
| --- | --- | --- | --- |
| `exposure` | How isolated systemd services are, and when that gets worse | `systemd-analyze security` | |

### Whether files changed

| Module | What it looks at | Tools used | root |
| --- | --- | --- | --- |
| `integrity` | Tampering with package files, files with no owner | `dpkg --verify`, `rpm -Va` | needed |
| `configs` | Changes to important configuration files such as sudoers, sshd, cron, systemd units and the firewall (SHA-256) | reads files | needed |

### Traffic from outside and records of blocking it

| Module | What it looks at | Tools used | root |
| --- | --- | --- | --- |
| `firewall` | Whether ufw or firewalld is running, ports that should be open only on the inside | `ufw`, `firewall-cmd` | needed |
| `blocks` | Traffic blocked automatically (24 hours), and how many are currently blocked | `journalctl`, `nft` | needed |
| `nftables` | Changes to nftables tables and rules, number of dropped outgoing packets | `nft`, `systemctl` | needed |

## Bundled modules

They can be turned on and off in the settings. Even when on, they do nothing on servers without the software.

| Module | What it looks at | Tools used | root |
| --- | --- | --- | --- |
| `nginx` | Configuration (showing the version, staying on HTTP, etc.) and requests probing for weak spots (24 hours) | `nginx -T`, access logs | needed |
| `modsecurity` | Whether ModSecurity (WAF) is in blocking mode, matched requests and attack types (24 hours) | `nginx`, audit log | needed |
| `webscan` | Web probing marked by the webscan defence role, automatic bans, sources that reached record-only rules, sources that keep coming, and service errors (24 hours) | `journalctl` | needed |
| `docker` | Container state | `docker` | needed |
| `tailscale` | Tailscale connection | `tailscale` | |
| `certs` | Expiry of certbot certificates | `/etc/letsencrypt` | needed |
| `cargo` | Crates in Rust programs you built yourself (used by `hell-audit cve`) | `Cargo.lock` | needed |
| `lynis` | Hardening checks of the configuration (warnings, suggestions, hardening index) | `lynis` | needed |
| `aide` | Changes to other files from the baseline | AIDE (installed by the Ansible role) | needed |

## Correlation

| Name | What it looks at | Runs on |
| --- | --- | --- |
| `correlate` | A configuration changed but there is no audit record, a sudo record missing from the audit log, a login in the audit log missing from the journal | audit server only |

## Tools worth installing

The agent does not install tools. It uses them if they are installed.

| Tool | Used by | Ubuntu | RHEL family |
| --- | --- | --- | --- |
| lynis | `lynis` | standard repository | EPEL |
| auditd | `auditd`, `correlate` | `auditd` | `audit` |
| needrestart / needs-restarting | `updates` | `needrestart` | `yum-utils` |
| ModSecurity (nginx) | `modsecurity` | `libnginx-mod-http-modsecurity` | `nginx-mod-modsecurity` from EPEL |
| AIDE | `aide` | installed by the Ansible role (`hellaudit_aide: true`), or `hellaudit_aide_existing` to read an existing baseline | same |

The steps to enable EPEL on the RHEL family are in [Getting started](guide/getting-started_en.md#2-prepare-the-server).

## What is not put in the report

Things that would cause trouble if they left the server are discarded on the server before the report is written.

- Raw command output, full logs and full configuration files
- User names of failed logins
- Public key bodies, comments and option contents (only fingerprints are kept)
- Container commands, environment variables and labels
- nginx URLs and User-Agents, ModSecurity request contents
- auditd command arguments

## Adding a module

For third-party modules, see the [module development standard](module-dev_en.md). For core and bundled modules, see the [developer guide](development_en.md#adding-a-module).
