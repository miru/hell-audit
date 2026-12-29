# Getting started

[日本語](getting-started_ja.md)

This guide walks through one server by hand: collect facts on it, evaluate them on your audit server, check them for vulnerabilities, and write a report. To run this automatically every day, see the [deployment guide](deploy_en.md).

## Flow

```mermaid
flowchart TB
  subgraph S["Audited server"]
    direction LR
    A["sudo hell-audit-agent collect"] --> R[("report.json")]
  end
  subgraph M["Audit server"]
    direction LR
    D["reports/web1/#lt;time#gt;.json"] --> E["hell-audit evaluate<br>findings on screen"]
    D --> C["hell-audit cve<br>CVE findings<br>and cache"]
    D --> P["hell-audit report<br>report.md"]
  end
  S -- "moved with scp<br>or similar" --> M
```

| Command | Runs on | Reads | Writes |
| --- | --- | --- | --- |
| `hell-audit-agent collect` | audited server (root) | OS commands and files | report (JSON) |
| `hell-audit evaluate` | audit server | report, previous report, policy | findings (standard output) |
| `hell-audit cve` | audit server | report, cache | findings (standard output), cache |
| `hell-audit report` | audit server | report directory, cache, policy | Markdown (standard output) |

## 1. Build

Rust 1.88 or later is required.

```bash
cargo build --release --locked
```

This creates `hell-audit` and `hell-audit-agent` in `target/release/`. `hell-audit-agent` is for Linux. If you build the copy for the audited servers on Linux with static linking, the servers need neither Rust nor any libraries.

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
```

For ARM servers, use `aarch64-unknown-linux-musl`. If you deploy with Ansible, you do not need to do this by hand: the playbook builds for the CPU of each server ([deployment guide](deploy_en.md#1-install)).

## 2. Prepare the server

The agent reads the output of the OS and of the tools installed on it. A module whose tool is not installed only becomes `skipped`; it does not stop the run.

On the RHEL family (RHEL, Rocky Linux, AlmaLinux, CentOS Stream), lynis and the nginx ModSecurity module (`nginx-mod-modsecurity`) are not in the standard OS repositories but in EPEL. Enable EPEL before installing them.

```bash
# Rocky Linux, AlmaLinux
sudo dnf config-manager --set-enabled crb
sudo dnf install epel-release
```

The EPEL documentation recommends also enabling CRB (CodeReady Builder), which some EPEL packages use. On the test VM (Rocky Linux 9.9), lynis and `nginx-mod-modsecurity` installed without enabling CRB.

On RHEL itself, enable CodeReady Builder with your subscription first, then install `epel-release` from EPEL. The steps are in the [EPEL documentation](https://docs.fedoraproject.org/en-US/epel/getting-started/). EPEL is a repository made by the Fedora project, separate from the OS, so decide for each server whether you may use it.

## 3. Collect facts

Run this as root on the audited server. Create the output directory first. It must be owned by root and not writable by anyone else.

```bash
sudo install -d -m 0700 /var/lib/hell-audit
sudo /usr/local/bin/hell-audit-agent collect --output /var/lib/hell-audit/report.json
```

Most of the time goes to `lynis` and `integrity` (which reads the files of every package). On the test VM (Ubuntu 26.04) the whole run took about 1 minute. `integrity` grows with the amount of package files; on a system with about 10 GB it took 8 minutes. To try a single module, add `--module host` (you can give it more than once). `host` alone does not need root.

To list the modules:

```bash
hell-audit-agent modules
```

## 4. Evaluate

Move the report to the audit server. If you keep it at `reports/<host name>/<time>.json`, `hell-audit report` can read it later as it is.

```bash
mkdir -p reports/web1
scp web1:/var/lib/hell-audit/report.json "reports/web1/$(date -u +%Y%m%dT%H%M%SZ).json"
```

If `scp` cannot read it (the report is readable only by root), use the size-limited method in the [deployment guide](deploy_en.md#fetching-over-ssh).

Evaluate it. For `--host`, give the name you chose on the auditing side. The host name inside the report is not used.

```bash
hell-audit evaluate --host web1 reports/web1/20261216T050000Z.json
```

It prints one finding per line, most severe first. The messages are in Japanese.

```text
critical web1 firewall/firewall_inactive ufw が動いていない
warning  web1 auditd/audit_cmdline カーネルを audit=1 で起動していない (auditd が動くまでの出来事が残らない)
warning  web1 certs/cert_expiring 証明書 example.test の期限まで 9 日
warning  web1 correlate/sudo_without_audit admin の sudo が journal に 56 回あるのに、監査の記録に root のコマンドが無い
info     web1 agent/module_skipped tailscale は使っていない: tailscale が入っていない
info     web1 nginx/nginx_shows_version nginx の版を見せるサイト (server_tokens): _
```

(Part of the output on the test VM)

From the left: severity, host, module/code, description. Look up what a code means in the [specification](../SPEC_en.md). With `--format json`, the output is JSON that also includes the id and subject.

| Exit code | Meaning |
| --- | --- |
| 0 | no findings of warning or higher |
| 1 | at least one finding of warning or higher |
| 2 | evaluation was not possible (unreadable report, broken policy, and so on) |

If you pass a previous report with `--history`, it also looks for new warnings and values that got worse. To change thresholds, pass a policy file with `--policy` ([sample](../../examples/policy.toml), [writing a policy](policy_en.md)).

```bash
hell-audit evaluate --host web1 --policy policy.toml \
  --history reports/web1/20261215T050000Z.json \
  reports/web1/20261216T050000Z.json
```

## 5. Check for vulnerabilities

This checks the versions of installed packages and crates against OSV.dev, CISA KEV and FIRST EPSS. `curl` 7.66 or later is required.

```bash
hell-audit cve --host web1 --cache ~/.local/state/hell-audit/cve reports/web1/20261216T050000Z.json
```

- `--cache` holds the downloaded lists and the previous result. Use the same directory every time
- The first check takes about 5 minutes on Ubuntu, which has many kernel records
- Only package names and versions go to OSV.dev, only CVE numbers go to FIRST, and only the repository names written in the policy's `ghsa` go to GitHub. Nothing says which server they come from
- Advisories that authors only published on GitHub, which OSV.dev does not have, can be checked too. Write them per component in the [policy](policy_en.md#check-against-advisories-published-by-the-authors-on-github)
- CentOS Stream cannot be checked, because OSV.dev has no list for it. A finding says that the check was not possible

## 6. Write a report

Combine several hosts into one Markdown report.

```bash
hell-audit report reports --cve-cache ~/.local/state/hell-audit/cve > report.md
```

For each host it lists the findings of the newest report, the problems that are new or resolved since the previous report, trends of values, and problems that several hosts share. Hosts with more severe problems come first.

## What to read next

- Collect and send every day automatically: [deployment guide](deploy_en.md)
- What to do about findings: [operations](operations_en.md)
- Thresholds and per-host settings: [writing a policy](policy_en.md)
- What each module looks at: [module list](../modules_en.md)
