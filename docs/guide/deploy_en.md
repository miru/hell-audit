# Deployment guide

[日本語](deploy_ja.md)

Get the repository on the distribution machine; from there Ansible alone builds the agent, deploys it, updates it and switches modules. The role `hell_audit_agent` installs the agent and a once-a-day timer on the audited servers. By default it only collects and sends nothing anywhere. The collected reports are either sent by the servers to the hell-mon receive endpoint, or fetched over SSH from the audit server.

## Overview

```mermaid
flowchart LR
  subgraph C["Distribution machine (runs Ansible)"]
    direction TB
    G["git clone / git pull"] --> B["Build the agent<br>for each CPU"]
    I["Inventory<br>servers and their modules"]
  end
  subgraph S["Audited server"]
    direction TB
    T["Timer"] --> COL["Collect (root)"] --> R[("report.json")] --> SEND["Send<br>(hell-audit user)"]
  end
  subgraph M["Audit server"]
    direction TB
    HM["hell-mon receive"] -- "export" --> DIR["reports/#lt;host#gt;/"] --> HA["hell-audit report"]
  end
  C -- "ansible-playbook" --> S
  S -- "sent over HTTPS<br>or fetched over SSH" --> M
```

## Requirements

| Where | What is required |
| --- | --- |
| Distribution machine (runs Ansible; macOS or Linux) | `git`, `ansible-core` 2.14 or later, [rustup](https://rustup.rs) with Rust 1.88 or later, a C linker (the Xcode Command Line Tools on macOS, `gcc` or similar on Linux), SSH access to the servers. The build downloads crates and the standard library, so it needs outbound access |
| Audited server | Ubuntu or the RHEL family, systemd. For sending, systemd 244 or later (RHEL 9 and Ubuntu 22.04 are new enough) and `curl` |
| RHEL family servers | EPEL, if you use lynis or ModSecurity ([getting started](getting-started_en.md#2-prepare-the-server)) |
| Audit server | For sending, the hell-mon receive endpoint (`hell-mon receive`) |

## 1. Install

1. Get the repository on the distribution machine

   ```bash
   git clone https://github.com/miru/hell-audit.git
   cd hell-audit/ansible
   ```

2. Copy the example to make your own inventory (directories that do not start with `example-` are kept out of git, so they never conflict with `git pull`)

   ```bash
   cp -R inventories/example-basic inventories/mine
   ```

   | File | What to write |
   | --- | --- |
   | `hosts.yml` | The servers to audit, in the `audited` group |
   | `group_vars/audited.yml` | Settings for all servers |
   | `host_vars/<server>.yml` | Settings for that server only, such as the [modules to use](#choosing-the-modules). Copy `web1.yml` and name it after the server |

   Each file lists the available settings as comments. Remove the `#` from the lines you use. Samples of the other configuration files are in [examples/](../../examples/README.md)

3. Look at what would change first, then install on one server at a time. On servers where sudo needs a password, add `-K`

   ```bash
   ansible-playbook -i inventories/mine audited.yml --check --diff --limit web1
   ansible-playbook -i inventories/mine audited.yml --limit web1
   ```

4. Install on the remaining servers

   ```bash
   ansible-playbook -i inventories/mine audited.yml
   ```

At the end, one line per server shows its OS, the SHA-256 of the agent and the modules that are off.

### What the build does

Before touching the servers, the playbook does the following on the distribution machine (also with `--check`).

- It looks at the CPU in `ansible_facts` and builds only what is needed (`x86_64`, `aarch64`) into `target/<CPU>-unknown-linux-musl/release/`. A missing standard library is installed with `rustup target add`
- It builds `hell-audit` (the one used on the audit server) of the same version into `target/release/`. If you do not need it, set `hellaudit_build_cli: false`

No build per distribution is needed. The agent is statically linked, and the same file runs on Ubuntu and the RHEL family as long as the CPU is the same. The agent detects differences in commands (apt, dnf and so on) when it runs.

No compiler or Rust is installed on the servers, and the servers never download anything from outside.

To deploy a binary built elsewhere, set both `hellaudit_agent_src` and `hellaudit_agent_sha256`. Nothing is built then, and if the SHA-256 does not match, the role stops before touching the server. The file differs per CPU, so with mixed CPUs set them in `host_vars`.

### Updating

```bash
git pull
cd ansible
ansible-playbook -i inventories/mine audited.yml --check --diff
ansible-playbook -i inventories/mine audited.yml
```

Only what changed is rebuilt, and only servers whose content changed are updated. Keep the agent and `hell-audit` on the audit server at the same version. If the audit server is a different machine, run `git pull` and `cargo build --release --locked` there too. To go back, run `git checkout <earlier commit>` and then the same playbook.

[External modules](../module-dev_en.md) you build in are deployed with the same playbook.

### Main settings

All settings and their defaults are in [defaults/main.yml](../../ansible/roles/hell_audit_agent/defaults/main.yml).

| Variable | Default | Meaning |
| --- | --- | --- |
| `hellaudit_state` | `present` | `absent` removes it. The collected report is deleted too |
| `hellaudit_agent_src` | `""` | Empty means the distribution machine builds it. Set a path (on the distribution machine) only to deploy a binary built elsewhere |
| `hellaudit_agent_sha256` | `""` | SHA-256 of `hellaudit_agent_src`. Required when `hellaudit_agent_src` is set |
| `hellaudit_build_cli` | `true` | When building, also build `hell-audit` for the audit server |
| `hellaudit_on_calendar` | `*-*-* 05:00:00` | When to collect. Each server is shifted by up to 30 minutes, but keeps the same time every day |
| `hellaudit_packages_on_calendar` | `""` | When to collect and send only package versions ([below](#sending-only-the-package-list-several-times-a-day)). Empty means not used |
| `hellaudit_modules` | `{}` | Modules to turn off ([below](#choosing-the-modules)). Empty means all are used |
| `hellaudit_host_modules` | `{}` | Differences for that server only, merged into `hellaudit_modules` item by item |
| `hellaudit_cargo_locks` | `{}` | `Cargo.lock` files to check ([below](#rust-programs-you-build-yourself)) |
| `hellaudit_aide` | `false` | Watch file changes with AIDE ([below](#watching-file-changes-with-aide)) |
| `hellaudit_aide_existing` | `{}` | Watch an AIDE baseline owned by another tool, read-only ([below](#watching-an-aide-baseline-owned-by-another-tool)) |
| `hellaudit_webscan_unit` | `""` | Watch web probe blocking done by a tool other than the defence role ([below](#watching-web-probe-blocking-by-another-tool)) |
| `hellaudit_receive_url` | `""` | Where to send. Empty means nothing is sent ([below](#sending-to-hell-mon)) |

Some modules (logins, blocks, nginx and others) count "the last 24 hours", so collect once a day. Only package versions may be collected more often.

### Choosing the modules

If you write nothing, all modules are on, and those whose software is not installed do nothing. [Bundled modules](../modules_en.md#bundled-modules) and external modules can be turned off in the inventory. Write the common settings in `hellaudit_modules` and the differences of one server in `hellaudit_host_modules`.

```yaml
# group_vars/audited.yml (all servers)
hellaudit_modules:
  webscan: false
  lynis: false
```

```yaml
# host_vars/web1.yml (web1 only)
hellaudit_host_modules:
  webscan: true
  docker: false
```

Here `lynis` and `docker` are off on web1, and `webscan` and `lynis` are off on the other servers. Writing `hellaudit_modules` in `host_vars` replaces the common settings entirely instead of merging (that is how Ansible variables work).

After a change, run the same playbook again.

The role writes `/etc/hell-audit/agent.toml` and has the agent check it before putting it in place. An unknown name or a core module makes the role fail without placing the file. You also cannot turn `aide` off while `hellaudit_aide: true`. Remove a line and run the role again to turn the module back on.

Modules that are off appear in the findings on the audit server as `module_disabled` or `module_disappeared`. To turn one off only on the audit server, see [writing the policy](policy_en.md#turning-modules-off).

## 2. What is placed on the server

```mermaid
flowchart TD
  subgraph ROOT["root"]
    BIN["/usr/local/bin/<br>hell-audit-agent"]
    CU["hell-audit-collect.service<br>hell-audit-collect.timer"]
    DIR["/var/lib/hell-audit/<br>report.json (0640)"]
  end
  subgraph SENDER["User hell-audit<br>(only when sending)"]
    SU["hell-audit-send.service"]
    SB["/usr/local/bin/hell-audit-send"]
    TK["/etc/hell-audit/receive-header<br>token<br>root:hell-audit 0640"]
  end
  CU --> BIN --> DIR
  SU --> SB
  SB -- "reads" --> DIR
  SB -- "reads" --> TK
```

| Path | Owner and mode | Contents |
| --- | --- | --- |
| `/usr/local/bin/hell-audit-agent` | `root:root 0755` | the agent |
| `/etc/systemd/system/hell-audit-collect.{service,timer}` | `root:root 0644` | units that collect |
| `/var/lib/hell-audit/` | `root:root 0700` when only collecting, `root:hell-audit 2750` when sending | the report `report.json` |
| `/etc/hell-audit/agent.toml` | `root:root 0644` | settings of the modules to use (`hellaudit_modules`, `hellaudit_host_modules`) |
| `/etc/hell-audit/receive-header` | `root:hell-audit 0640` | token for sending |
| `/etc/hell-audit/receive-ca.pem` | `root:root 0644` | self-signed certificate of the receive endpoint (only when set) |
| `/usr/local/bin/hell-audit-send`, `hell-audit-send.service` | `root:root` | command and unit that send |
| `/etc/hell-audit/cargo/<name>.lock` | | links to the `Cargo.lock` files to check |
| `/etc/hell-audit/webscan/ban.service` | | link to the unit of another tool's blocking service, when that is watched |
| `/usr/local/sbin/hell-audit-aide-accept` | | command that rebuilds the AIDE baseline (only when AIDE is used) |

The collecting unit runs as root with `Nice=19` and a lowered I/O priority. Its time limit is 3 hours.

## 3. Gathering reports on the audit server

There are two ways.

| Method | Suits | Requires |
| --- | --- | --- |
| Let servers send to hell-mon | many servers; you do not want to log in to the servers from the audit server | the hell-mon receive endpoint |
| Fetch over SSH | few servers; you do not want to run a receive endpoint | sudo access on the servers |

### Sending to hell-mon

Run the receive endpoint of [hell-mon](https://github.com/miru/hell-mon) (`hell-mon receive`) on the audit server. The hell-mon README explains how to install it.

1. On the receive endpoint, run `hell-mon receive add web1`, encrypt the token it prints with `ansible-vault`, and put it in `hellaudit_receive_token` in `host_vars/web1.yml`. Use a different token for each server
2. Set `hellaudit_receive_url` (`https://<address>:8318`) in `group_vars/audited.yml`. If the receive endpoint uses a self-signed certificate, set `hellaudit_receive_ca_src` to the location of its `cert.pem`
3. Run the role in the same way as in "1. Install"

Each time collection finishes, the sending unit sends the report.

```mermaid
sequenceDiagram
  participant T as Timer
  participant C as Collect (root)
  participant F as report.json
  participant S as Send (hell-audit)
  participant R as hell-mon receive
  T->>C: At a fixed time every day
  C->>F: Write and replace
  C->>S: Start on success
  S->>F: Read
  S->>R: POST over HTTPS
  alt 201 or 200
    R-->>S: Success
  else Other answer, or no connection
    R-->>S: Failure
    Note over S: Send again after 30 minutes
  end
```

It is sent again up to 12 times within 20 hours. Collecting a new report or changing the sending settings resets the count.

```mermaid
stateDiagram-v2
  state "Send" as Send
  state "Done" as Done
  state "Wait" as Wait
  state "Give up" as GiveUp
  [*] --> Send: collection finished
  Send --> Done: 200 or 201
  Send --> Wait: other answer, no connection
  Wait --> Send: after 30 minutes
  Wait --> GiveUp: reached 12 tries in 20 hours
  GiveUp --> Send: collection finished the next day
  Done --> [*]
```

To check:

```bash
# On the server
journalctl -u hell-audit-send
# On the receive endpoint
hell-mon receive list
```

Export the received reports on the receive endpoint, then read them. If a report was refused after the last accepted one, `export` prints the reason and exits with a non-zero status, but the export itself is complete.

```bash
hell-mon receive export reports; hell-audit report reports > report.md
```

`export` writes, for each host, the newest report and, for the 7 days before it, the last report of each day.

### Sending only the package list several times a day

When the audit server [checks CVEs several times a day](ai_en.md#check-cves-several-times-a-day), servers can collect and send only package and crate versions at a short interval, so that an installed update is noticed soon. Put the following in `group_vars/audited.yml` and run the role.

```yaml
hellaudit_packages_on_calendar: "*-*-* 01/2:40:00"   # every 2 hours, shifted by up to 5 minutes
```

| Unit | What it does |
| --- | --- |
| `hell-audit-packages.timer`, `.service` | Writes `/var/lib/hell-audit/packages.json` with `hell-audit-agent collect --packages-only` (root) |
| `hell-audit-send-packages.service` | Sends it to `/ingest/v1/packages` on the receive endpoint. On failure, up to 3 tries at 10-minute intervals |

- It is written to a different file from the daily report (`report.json`) and kept apart on the receive endpoint, so daily evaluation and trends are not affected
- **First update hell-mon on the receive endpoint to a version that accepts `/ingest/v1/packages`.** An older endpoint answers 404 and the sending unit stays failed (the daily report still arrives)
- Export with `hell-mon receive export --packages <directory>`. `tools/cve-watch.sh` and `tools/daily-audit.sh` do this themselves when `HELL_AUDIT_PACKAGES=yes`
- To stop, set it back to empty and run the role. The units and the file are removed

When fetching over SSH, overwrite `packages/web1/packages.json` in `HELL_AUDIT_HOME` with `packages.json`, in the same way as below.

### Fetching over SSH

The report is readable only by root, so read it with sudo. Limit how much the other side can send you (reports are read up to 2 MiB).

```bash
set -o pipefail
mkdir -p reports/web1
ssh -a web1 sudo cat /var/lib/hell-audit/report.json | head -c 2097153 > reports/web1/new.part &&
  mv reports/web1/new.part "reports/web1/$(date -u +%Y%m%dT%H%M%SZ).json"
```

It reads 1 byte more than the limit so that a report that is too large is refused when it is read. `-a` keeps a compromised server from using your local SSH agent.

## 4. Additional settings

### Rust programs you build yourself

Give the location of a `Cargo.lock` and `hell-audit cve` also checks the crates.io crates it uses. The file is only read; nothing is built.

```yaml
hellaudit_cargo_locks:
  app1: /srv/app1/Cargo.lock
```

Findings name them `app1:<crate>`. For a program reachable from outside, add `app1` to `internet` in `[modules.cve]` of the policy ([writing a policy](policy_en.md)). A crate listed in `Cargo.lock` is not always built into the program.

### Watching file changes with AIDE

Set `hellaudit_aide: true` to install AIDE (0.18 or later) and compare `/etc`, `/boot`, `/usr/local`, `/opt` and others with their state at install time. Change what is watched with `hellaudit_aide_paths`, and what is left out with `hellaudit_aide_excludes`.

- In `hellaudit_aide_paths`, list real paths, not symlinks (the role stops on a symlink)
- If large files keep it from finishing within 30 minutes, add them to `hellaudit_aide_excludes`
- On RHEL 9, the older AIDE (0.16) makes the role stop

What to do when differences appear is in [operations](operations_en.md#when-aide-reports-differences).

#### Watching an AIDE baseline owned by another tool

On a server where another tool already uses AIDE, you can read its baseline instead of keeping a second one. Leave `hellaudit_aide` unset.

```yaml
hellaudit_aide_existing:
  config: /etc/aide/site.conf
  database: /var/lib/site-aide/aide.db.gz
  accepted: /var/lib/site-aide/accepted.log
```

- `config` is the AIDE configuration with the watched paths and `database_in`. Choose one without report settings (`report_format`, `report_url` and so on); the role adds them
- `accepted` is the record of baseline rebuilds. Each line is tab-separated: time, user, SHA-256 of the baseline, reason. If it is missing or has another format, `aide_baseline_unexplained` appears
- Neither the role nor the agent writes to the baseline or the record. Differences are still accepted with that tool (`hell-audit-aide-accept` is not installed)
- Each collection runs `aide --check` once. Pick a time that does not overlap with the other tool's check (`hellaudit_on_calendar`)
- The role stops if a baseline made by hell-audit exists. Switching to `hellaudit_aide: true` leaves the original baseline alone and creates a new one for hell-audit

### Watching web probe blocking by another tool

The `webscan` module watches what the defence role `helldef_webscan` installed. On a server where another tool blocks probes and writes logs in the same format, give the unit file of its blocking service. The service itself is not touched.

```yaml
hellaudit_webscan_unit: /etc/systemd/system/web-ban.service
```

It reads these two formats. With any other format, `webscan_log_unreadable` appears or the counts stay at 0.

- nginx (`nginx.service`, identifier `webscan`): `<source> <mark> <status> <port> "…"`. Marks are `probe`, `trap`, `bad`, `waf` and `attack`
- The blocking service: `[webscan ban] SRC=<address> …`. Besides `ban`: `net`, `restore`, `skip`, `error` and `start`

Remove this line when you move to `helldef_webscan` (if it stays, the unit written here is the one that is read).

## 5. Removing

```bash
ansible-playbook -i inventories/mine audited.yml -e hellaudit_state=absent --limit web1
```

This deletes the binary, the units, the sending settings and the collected reports.

## What to read next

- Checking every day, and handling findings: [operations](operations_en.md)
- How it works inside: [architecture](../architecture_en.md#deployment-and-sending)
