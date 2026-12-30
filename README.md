# hell-audit

A set of tools for auditing multiple Linux servers. **Core modules** look at standard OS features, and **bundled modules** add software such as nginx and Docker; all share one interface and are evaluated in one place. Bundled modules can be turned on and off, and modules made by third parties can be built in. You can see across many servers whether vulnerabilities remain, whether software is up to date, and which attacks were blocked automatically.

[日本語](README_ja.md) · [Documents](docs/README.md) · [Specification](docs/SPEC_en.md) · [Changelog](changelog.md) (Japanese)

## How it works

The servers only collect facts. The audit server decides what is a problem. Nothing on the servers is changed.

```mermaid
flowchart LR
  subgraph S["Audited server"]
    direction TB
    T["Timer<br>once a day"] --> A["hell-audit-agent<br>root, read only"] --> R[("Report JSON")]
  end
  subgraph M["Audit server"]
    direction TB
    HM["hell-mon receive"] --> HA["hell-audit<br>evaluation, CVE check"] --> MD["Markdown<br>report"]
  end
  S -- "sent over HTTPS<br>or fetched over SSH" --> M
  M -- "names and<br>versions only" --> X["OSV.dev<br>CISA KEV<br>FIRST EPSS"]
```

An Ansible role installs the agent and the timer on the audited servers. A dedicated non-root user sends the report to [hell-mon](https://github.com/miru/hell-mon), or the audit server fetches it over SSH. Only package names and versions and CVE numbers leave the audit server.

## What works today

- `hell-audit-agent` collects facts from 19 core and 9 bundled modules on an audited server and writes them as JSON
- `hell-audit evaluate` evaluates a report and prints findings. It compares with earlier reports to catch new problems and things getting worse
- `hell-audit cve` checks installed packages and Rust crates against OSV.dev, CISA KEV and FIRST EPSS. For the components you choose, it also checks the advisories their authors published on GitHub (GHSA). It also looks for OWASP CRS releases newer than the one ModSecurity uses
- `hell-audit report` combines several hosts into one Markdown report with new and resolved problems, trends, and problems that several hosts share
- The audit server compares modules with each other and reports mismatches (for example, a changed config file with no audit record)
- An Ansible role installs the agent and a daily timer, and can send the reports to hell-mon
- A separate playbook installs defences, such as the firewall, automatic blocking, a WAF and backups, chosen per server ([defence guide](docs/guide/defense_en.md))
- A daily audit, notifications of problems to Slack or other webhooks, and cross-host notes written by AI (Claude) that reads the results over MCP, arranged so the audit and notifications keep running when the AI is down ([guide](docs/guide/ai_en.md))

Showing reports in the hell-mon web UI does not exist yet. Messages and command help are in Japanese.

## Sample report

An excerpt of a daily report with AI notes (`report-ai.md`). The server names, addresses, packages and CVE number are all fictional. **The tool writes its reports in Japanese; this excerpt is translated.** The full report as written is [examples/ai-report/report-ai.md](examples/ai-report/report-ai.md) (Japanese).

> **Server audit report**
>
> Audited 2 hosts and found 0 critical and 7 warning findings. Times are in UTC; this report was made at 2026-01-15 22:55.
>
> | Host | State | critical | warning | OS | Last report | CVE check |
> | --- | --- | --- | --- | --- | --- | --- |
> | db1 | 🟡 warning | 0 | 3 | Rocky Linux 9 | 2026-01-15 21:15 | 2026-01-15 22:30 |
> | web1 | 🟡 warning | 0 | 4 | Ubuntu 26.04 LTS | 2026-01-15 21:15 | 2026-01-15 22:30 |
>
> **Conclusion: 🟡 problems found**
>
> This is the AI's judgement. The fixed rules say 🟡 warning (0 critical, 7 warning).
>
> Nothing suggests an intrusion. The one thing to look at soon is the security update still missing on both hosts.
>
> **Results of checking the previous handover**
>
> | # | Handed over | Result | What was checked |
> | --- | --- | --- | --- |
> | 2 | Security updates on both hosts | 🟡 keep watching | Still pending on both hosts. |
> | 3 | Growth of /var on web1 | 🔴 got worse | Rose from 79% to 86% and passed the warning threshold. |
>
> **What happened and how it was judged**
>
> | # | Priority | What happened | Cause | Judgement | What else to check |
> | --- | --- | --- | --- | --- | --- |
> | 1 | high | A security update fixing the same CVE is pending on both hosts | Neither host has installed the available update for 3 days. | 🟡 needs checking | Whether services using libexample1 and example-libs can be reached from outside. |
> | 2 | medium | /var on web1 reached 86% | Not known yet. Probably logs or the package cache (a guess). | 🟡 needs checking | Which directories under /var grew in the last 3 days. |
> | 4 | low | nginx.conf changed on web1 | alice made the change written in the work log. | 🟢 safe | — |
>
> **Handover (to check next time)**
>
> | # | Since | What | How to check |
> | --- | --- | --- | --- |
> | 2 | 2026-01-14 | Growth of /var on web1 | See whether disk_high went down or the cause was found. |

The report goes on with an explanation and advice for each item, the findings of each host, and the trends. To make the same kind of report for your servers, follow the [AI report template](examples/ai-report/README.md). Without AI you still get the report, only without the AI notes.

## Modules

| Layer | Looks at | Count | On/off |
| --- | --- | --- | --- |
| **Core** | standard OS features | 19 | always runs |
| **Bundled** | open source software and services | 9 | can be turned off; on by default |
| **External** | made by third parties | 0 (you build them in) | can be turned off |

### Core modules

They look only at what comes with the OS.

| What they look at | Modules |
| --- | --- |
| State of the server | host, kernel, services, ports, time |
| Updates and versions | updates, pro, packages |
| Who can log in, and who did | access, sshd, logins, auditd, apparmor |
| Isolation of services | exposure |
| Whether files changed | integrity, configs |
| Traffic from outside and records of blocking it | firewall, blocks, nftables |

### Bundled modules

On servers without the software they do nothing, even when left on.

| Module | What it looks at |
| --- | --- |
| nginx | configuration, and requests probing for weak spots |
| modsecurity | state of the WAF (ModSecurity) and the attacks it stopped |
| webscan | automatic blocking of web probing |
| docker | state of containers |
| tailscale | VPN connection |
| certs | expiry of certbot certificates |
| cargo | dependencies of Rust programs you build yourself |
| lynis | hardening checks by lynis |
| aide | file changes found by AIDE |

Details are in the [module list](docs/modules_en.md).

### Turning modules on and off

To stop collecting on a server, write it in the Ansible inventory. It becomes `/etc/hell-audit/agent.toml` on the server.

```yaml
# group_vars/audited.yml (all servers)
hellaudit_modules:
  webscan: false
```

```yaml
# host_vars/web1.yml (web1 only, merged into the above item by item)
hellaudit_host_modules:
  docker: false
```

To only ignore the result on the audit server, write it in `policy.toml`.

```toml
[modules.docker]
enabled = false
```

Modules that are off appear in the findings, so auditing never shrinks unnoticed. See [writing the policy](docs/guide/policy_en.md#turning-modules-off) and the [deployment guide](docs/guide/deploy_en.md#choosing-the-modules).

### Making a module

There are rules and a sample, so you can ask an AI to write one. The [module development standard](docs/module-dev_en.md) has an example request, the rules, the automatic checks, and what a person checks before building a module in. Modules run as root, so build in only what you have read.

## Supported systems

| Role | OS |
| --- | --- |
| Audited server | Ubuntu, RHEL family (RHEL, Rocky Linux, AlmaLinux, CentOS Stream) |
| Audit server | macOS, Linux |

On the RHEL family, lynis and the nginx ModSecurity module come from EPEL, so enable EPEL. On Rocky Linux and AlmaLinux:

```bash
sudo dnf config-manager --set-enabled crb
sudo dnf install epel-release
```

On RHEL itself, enable CodeReady Builder with your subscription first, then install `epel-release` as described in the [EPEL documentation](https://docs.fedoraproject.org/en-US/epel/getting-started/).

## Installing and updating servers

Run this on the distribution machine (macOS or Linux, with `ansible-core` and `rustup`). Ansible builds, deploys and configures.

```bash
git clone https://github.com/miru/hell-audit.git
cd hell-audit/ansible
cp -R inventories/example-basic inventories/mine   # write your servers and their modules
ansible-playbook -i inventories/mine audited.yml --check --diff
ansible-playbook -i inventories/mine audited.yml
```

To update, run `git pull` and then the same playbook. See the [deployment guide](docs/guide/deploy_en.md).

Commented samples of every configuration file (the inventory, `policy.toml`, `notify.toml` and so on) and where each one goes are in [examples/](examples/README.md).

## Trying it by hand

Build with Rust 1.88 or later.

```bash
cargo build --release --locked
```

On the audited server, collect facts as root.

```bash
sudo install -d -m 0700 /var/lib/hell-audit
sudo /usr/local/bin/hell-audit-agent collect --output /var/lib/hell-audit/report.json
```

Move the report to the audit server and evaluate it. `--host` is the name you chose on the auditing side.

```bash
hell-audit evaluate --host web1 report.json
```

The exit code is 0 for no problems, 1 for findings of warning or higher, and 2 when the evaluation could not be done.

Check the same report against public vulnerability lists. This needs `curl` 7.66 or later. Only package names and versions go to OSV.dev, only CVE numbers go to FIRST, and only the repository names written in the policy go to GitHub.

```bash
hell-audit cve --host web1 --cache ~/.local/state/hell-audit/cve report.json
```

Write one Markdown report (in Japanese) for several servers from `reports/<host name>/*.json`.

```bash
hell-audit report reports --cve-cache ~/.local/state/hell-audit/cve > report.md
```

The next steps are in [Getting started](docs/guide/getting-started_en.md). To install with Ansible and collect every day, see the [deployment guide](docs/guide/deploy_en.md).

## Documentation

| Topic | Document |
| --- | --- |
| Audit one server by hand | [Getting started](docs/guide/getting-started_en.md) |
| Install with Ansible and collect every day | [Deployment](docs/guide/deploy_en.md) |
| Handle findings, find out why reports do not arrive | [Operations](docs/guide/operations_en.md) |
| Thresholds and per-host settings | [Policy file](docs/guide/policy_en.md) |
| Finding codes and conditions | [Specification](docs/SPEC_en.md) |
| How it is built | [Architecture](docs/architecture_en.md) |
| Install defences | [Defence guide](docs/guide/defense_en.md) |
| Audit automatically every day, notify Slack, have AI write notes | [Daily audit, notifications and AI notes](docs/guide/ai_en.md) |
| Run only the CVE check several times a day | [Check CVEs several times a day](docs/guide/ai_en.md#check-cves-several-times-a-day) |
| Make a module (by asking an AI) | [Module development standard](docs/module-dev_en.md) |
| Change hell-audit itself | [Development](docs/development_en.md) |

Every document is listed in the [document map](docs/README.md).

## Development

```bash
tools/self-audit.sh
```

This checks formatting, lints, tests, dependency vulnerabilities and more. It needs [cargo-deny](https://github.com/EmbarkStudios/cargo-deny). See [Development](docs/development_en.md) for more.

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

Either MIT or Apache-2.0, at your choice ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)), the same as [hell-mon](https://github.com/miru/hell-mon). Unless stated otherwise, changes sent to this repository (pull requests and so on) are taken to be under the same two licenses. External modules in `contrib/` are under the license written in their own `README.md` and `Cargo.toml`.
