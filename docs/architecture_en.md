# Architecture

[日本語](architecture_ja.md)

How hell-audit is divided inside, how data flows, and what it does not trust. The exact definitions of finding codes, conditions and policy keys are in the [specification](SPEC_en.md). The target design, including parts not built yet, is in [docs/ai/DESIGN.md](ai/DESIGN.md) (Japanese).

## Overall split

The most important rule: "the servers only collect facts; the audit server decides what is good or bad." Changing a threshold does not require redeploying anything to the servers.

```mermaid
flowchart LR
  subgraph S["Audited server (Linux)"]
    A["hell-audit-agent<br>root, read only"]
    R[("Report<br>report.json")]
    A --> R
  end
  subgraph M["Audit server (macOS, Linux)"]
    E["hell-audit evaluate<br>evaluation"]
    C["hell-audit cve<br>vulnerability check"]
    P["hell-audit report<br>Markdown report"]
  end
  R -- "via hell-mon<br>or SSH" --> E
  R --> C
  R --> P
  C -- "names and<br>versions only" --> X["OSV.dev<br>CISA KEV<br>FIRST EPSS<br>GitHub"]
```

| Runs on | Executable | Does | Does not |
| --- | --- | --- | --- |
| Audited server | `hell-audit-agent` | Reads commands and files and writes facts as JSON | Change settings, listen, talk to the outside, decide good or bad |
| Audit server | `hell-audit` | Evaluates reports, checks them against vulnerability lists, writes Markdown reports | Touch the servers |

## Crate layout

`hell-audit-agent` does not include the vulnerability check (`crates/cve`). This keeps parts that fetch data from the outside out of the executable that runs as root.

```mermaid
flowchart TD
  agent["crates/agent<br>hell-audit-agent"] --> modules["crates/modules<br>core and bundled<br>modules"]
  agent --> core["crates/core<br>shared types, traits<br>command execution,<br>evaluation flow"]
  cli["crates/hell-audit<br>hell-audit"] --> modules
  cli --> core
  cli --> cve["crates/cve<br>checks against OSV.dev,<br>KEV, EPSS, GitHub<br>advisories, CRS"]
  cve --> modules
  cve --> core
  modules --> core
  modules -. "registered only" .-> contrib["contrib/(id)<br>external modules"]
  contrib --> core
```

| crate | Main files | Role |
| --- | --- | --- |
| `crates/core` | `module.rs` (trait), `host.rs` (interface to the server), `runner.rs` (command execution), `collect.rs` (collection flow), `audit.rs` (evaluation flow), `report.rs`, `finding.rs`, `policy.rs`, `settings.rs` (on/off on the server side), `tools.rs` (counting logs and so on), `testing/contract.rs` (checks of the module rules) | Parts shared by all modules |
| `crates/modules` | One file per module. Core modules are in `src/`, bundled ones in `src/bundled/`; external modules are registered in `src/external.rs` | The 19 core and 9 bundled modules, and the correlation (`correlate.rs`) |
| `contrib/<id>` | `src/lib.rs` | External modules. `example-service` is a sample to copy and is not built in |
| `crates/agent` | `main.rs` | The `collect`, `modules` and `check-config` commands. Writes the report with permissions 0640 |
| `crates/hell-audit` | `main.rs`, `report.rs` | The `evaluate`, `cve`, `report` and `modules` commands |
| `crates/cve` | `osv.rs`, `feeds.rs` (KEV, EPSS), `crs.rs`, `judge.rs`, `web.rs` (the OS `curl`) | Vulnerability check |

## Modules

A module is something that implements the `Module` trait. Four of its five functions run on the server; only the last one runs on the audit server.

```mermaid
sequenceDiagram
  autonumber
  participant C as Collection flow
  participant M as Module
  participant H as HostCtx
  participant E as Evaluation flow
  Note over C,H: Audited server
  C->>M: manifest()
  Note right of C: Checks the OS<br>and privilege
  C->>M: detect(host)
  M->>H: Is the tool there?
  C->>M: collect(host)
  M->>H: Commands, files
  H-->>M: Raw output
  C->>M: parse(raw output)
  M-->>C: Facts (JSON)
  Note over C,E: Only the report goes to the audit server
  E->>M: evaluate(facts, earlier facts, policy)
  M-->>E: Findings
```

| Function | Runs on | Job |
| --- | --- | --- |
| `manifest` | both | id, version, list of commands used, supported OS, whether root is needed |
| `detect` | server | Whether the module can be used. If not, it returns a reason and the report shows `skipped` |
| `collect` | server | Gathers command output and file contents. Goes through `HostCtx` only |
| `parse` | server | Turns the collected text into facts. A pure transformation that touches nothing outside |
| `evaluate` | audit server | Produces findings from the facts, earlier facts of the same host, and the policy. A pure transformation |

Raw output does not go into the report. Only the facts that `parse` made go into it, so full logs and full configuration files do not leave the server.

If one module fails, the other modules continue. A bug inside a module (a panic) is also recorded in the report as `failed` for that module. A bug while judging on the audit server becomes `evaluation_failed` for that module, and the audit of the other modules and servers continues.

### Layers of modules

```mermaid
flowchart TD
  core["Core: 19<br>standard OS features<br>always run"] --> set["ModuleSet<br>the agent and the audit<br>server use the same list"]
  bundled["Bundled: 9<br>software and services<br>can be turned off"] --> set
  external["External<br>made by third parties<br>can be turned off"] --> set
```

- A module does not state its own layer; the function that registers it (`with`, `bundled`, `external`) decides. An external module cannot claim to be core and become impossible to turn off
- Core modules do not use bundled or external modules. The other direction is fine
- The form of the id differs by layer (only external ids contain `-`), which prevents collisions. A module that does not fit is not registered, and a test fails
- External modules are built in at compile time. Nothing is loaded at run time: the agent runs as root, so there is no way in that runs files placed later
- There are two places to turn a module off. `agent.toml` on the server decides whether to collect; `enabled` in the policy on the audit server decides whether to use the result. What was turned off stays in `disabled` of the report and appears in the findings ([specification](SPEC_en.md#turning-modules-on-and-off))

### Three states of a module result

```mermaid
stateDiagram-v2
  state "Supported OS?" as os
  state "Enough privilege?" as priv
  state "Collect and parse" as cp
  [*] --> os
  os --> skipped: no
  os --> priv: yes
  priv --> failed: needs root but not root
  priv --> detect: yes
  detect --> skipped: tool missing, etc.
  detect --> cp: usable
  cp --> ok: success (partial failures stay in errors)
  cp --> failed: failure
```

`skipped` means "not used on this server"; `failed` means "could not collect". Both become findings and never look like "no problems". When a module that was `ok` in the previous report becomes `skipped`, `module_disappeared` is raised (for example, when the AIDE configuration has disappeared).

### Correlation

Mismatches that one module alone cannot see are checked with the `Correlation` trait. It runs only on the audit server and reads the whole report and the previous report. The module name of its findings is `correlate`.

Examples: `configs` shows a configuration file changed, but `auditd` has no record of it. A sudo in `logins` is not in `auditd`. A login in `auditd` is not in the journal.

## Interface to the server, and command execution

Modules touch the server only through `HostCtx`. Commands are run in only one place, `crates/core/src/runner.rs`, and `tools/self-audit.sh` checks this.

```mermaid
flowchart LR
  M["Module"] --> H["HostCtx"]
  H -- "only those in<br>the manifest's commands" --> R["runner.rs"]
  H -- "only fixed paths<br>written in the code" --> F["Read files<br>with a size limit"]
  R --> P["Commands in<br>/usr/sbin /usr/bin<br>/sbin /bin"]
```

| Limit | Details | Reason |
| --- | --- | --- |
| Command list | Anything not in `Manifest::commands` cannot be run | Make it clear from the code what runs |
| Search locations | Only `/usr/sbin`, `/usr/bin`, `/sbin`, `/bin`. Names that contain `/` are refused | Do not run a fake placed in `PATH` |
| Shell | Not used | Symbols in arguments have no effect |
| Environment variables | Not inherited. Only `PATH`, `LC_ALL=C.UTF-8`, `LANG`, `HOME=/` | Keep output format and behavior consistent |
| Time and size | A timeout and an output limit per command. A cut-off list counts as a failure | Do not mistake a partial list for "everything" |
| Arguments | Data from the server (file names, package names, logs) is never put in | Crafted names cannot change how a command behaves |
| Files | Paths read are `&'static str` (written in the code), with a size limit. The one exception is reading where `/proc/<pid>/exe` points (the pid is a number) | An attacker cannot stall it with a huge file |
| Same command | A `CommandSpec` marked `shared()` shares its result within one collection (`runner::Shared`): the kernel log (kernel and blocks) and `nginx -T` (nginx and modsecurity) | Do not read a large log twice |

## Report

The JSON that the agent writes. Which host a report belongs to is decided not by the `hostname` inside but by how it was received (`--host`, the folder name, the hell-mon token).

```mermaid
classDiagram
  class Report {
    schema: 1
    agent_version
    hostname, not used
    os
    generated_at
    modules: id → ModuleReport
  }
  class OsInfo {
    id
    version_id
    pretty_name
    family: debian | rhel
  }
  class ModuleReport {
    version
    duration_ms
    status: ok | skipped | failed
    facts, when ok
    reason, when skipped or failed
    errors: list of what and error
  }
  class Facts {
    data: shape per module
    metrics: name → number
  }
  Report --> OsInfo
  Report --> ModuleReport
  ModuleReport --> Facts
```

- The shape of `facts.data` differs per module. When the shape changes, raise the module's `version`. Earlier facts with another version are not compared
- `metrics` are numbers for watching trends. `hell-audit report` puts them in tables
- The read limit is 2 MiB and about 100,000 values. A report with every module run is about 100 KB
- The agent writes to a temporary file and then replaces the report, with permissions 0640. Readers never see a half-written file

## Evaluation flow

`hell-audit evaluate` and `hell-audit report` both go through the same `audit::evaluate`.

```mermaid
flowchart TD
  IN["Current report,<br>earlier reports, policy"] --> FR["Check the report frame<br>age, unknown modules"]
  FR --> LOOP{"Result per module"}
  LOOP -- "missing, skipped, failed" --> F1["agent findings<br>module_absent etc."]
  LOOP -- "ok but another version" --> F2["evaluation_failed"]
  LOOP -- "ok" --> EV["evaluate<br>facts, earlier facts<br>of the same version,<br>policy"]
  EV --> OUT["Findings"]
  F1 --> OUT
  F2 --> OUT
  IN --> CO["Correlation (correlate)"] --> OUT
  OUT --> LIM["Sort by severity<br>at most 100 of the same<br>finding per host"]
```

- Only earlier reports older than the current report are used, newest first
- The policy is the global `[modules.<id>]` with the per-host `[hosts.<name>.modules.<id>]` layered on top, key by key ([Writing the policy](guide/policy_en.md))
- A finding's `id` is made from the host, module, code and subject, so the same problem gets the same id every time. `hell-audit report` uses it to tell "new" from "resolved"
- The exit code is 1 if there is at least one finding of warning or higher, otherwise 0. It is 2 when evaluation was not possible (an unreadable report, a broken policy)

## CVE check

`hell-audit cve` runs on the audit server. The servers only write out versions and do not talk to the outside.

```mermaid
sequenceDiagram
  participant H as hell-audit cve
  participant K as Cache
  participant O as OSV.dev
  participant V as KEV, EPSS
  participant G as GitHub
  H->>K: Read earlier results
  H->>O: Names and versions
  O-->>H: Vulnerabilities and fixed versions
  H->>V: KEV list, CVE numbers
  V-->>H: Listed or not, probability scores
  H->>G: CRS releases, author advisories for components in the policy
  H->>K: Write results
  Note over H: Things that could not be checked<br>also become findings
```

- Only package and crate names and versions, CVE numbers, and the GitHub repository names written in the policy's `ghsa` leave the audit server. Which server they belong to is not sent
- Connections use the OS `curl` (7.66 or later), so the OS takes care of TLS updates. `https_proxy` can be used
- Things that cannot be checked (snap, packages not built by the distribution, CentOS Stream, etc.) are not silently skipped; they are reported with `cve_not_checked` or `cve_unsupported_os`
- `hell-audit report --cve-cache` reads the results of the last check from this cache. If they are older than 36 hours (`check_max_age_hours` in the policy), `cve_check_stale` is raised
- To check several times a day, use `tools/cve-watch.sh`. When servers send packages-only reports (`"partial": true`), `--packages` lays them over the full report; the CRS version and other facts still come from the full report. Reports with `"partial": true` are treated as absent in the daily evaluation and trends
- The cache directory is used by one process at a time through a lock (`lock`, `crates/core/src/lock.rs`). If another check is running, the command waits up to `--wait` seconds (600 by default). The short-interval check (`--watch`) records its own time, so `cve_watch_stale` tells when it stopped

## Report across hosts

`hell-audit report <folder>` reads `<folder>/<host>/*.json`.

```mermaid
flowchart TD
  D["reports/#lt;host#gt;/*.json"] --> N["Sort per host<br>newest first"]
  N --> J1["Evaluate the newest report<br>against the 7 before it"]
  N --> J0["Evaluate the report before it<br>as of that time"]
  C["CVE cache"] --> J1
  J1 & J0 --> DIFF["Compare finding ids<br>new, resolved"]
  J1 --> TR["Trends<br>problems on 2 or more hosts"]
  DIFF & TR --> MD["Markdown<br>worst hosts first"]
```

- A host that has `[hosts.<name>]` in the policy appears as `report_missing` even if it has no report at all
- An unreadable report becomes `report_unreadable`, and evaluation of the other hosts continues
- Text in reports can be written by an attacker, so it is made inert as Markdown, HTML and links before it is included

## Trust boundaries

A report is treated as possibly written by a compromised server. In the diagram, an attacker may be able to write the contents of anything marked "attacker can write".

```mermaid
flowchart TD
  subgraph SV["Audited server"]
    L["Logs, configuration<br>package names, file names<br>(attacker can write)"]
    AG["hell-audit-agent (root)<br>does not talk<br>to the outside"]
    REP["Report JSON<br>(attacker can write)"]
    SN["hell-audit-send<br>dedicated user<br>only reads and sends"]
    L --> AG --> REP --> SN
  end
  subgraph AU["Audit server"]
    HA["hell-audit<br>checks size, shape, names,<br>control characters<br>does not use the<br>report's hostname"]
  end
  NET["OSV.dev etc."]
  SN --> HA
  NET -- "data fetched<br>from the outside" --> HA
```

| Rule | Details |
| --- | --- |
| The root part does not read outside data | Only the audit server fetches vulnerability lists and the like |
| A non-root user sends | The sending unit can read the report but cannot modify it. The token appears neither in arguments nor in syslog |
| Distrust the report | Limits on size and number of values. Names may contain only letters, digits, `.` `-` `_`. Text is printed without control characters |
| One host does not stop everything | A broken or crafted report becomes a finding for that host, and evaluation of the other hosts continues |
| Text in logs is not instructions | It is treated as data, also when passed to an AI |
| Do not hide failures | Anything that could not be collected, checked or evaluated becomes a finding |

How these were decided is in D9 to D13, D16, D18 and D21 to D23 of [docs/ai/DECISIONS.md](ai/DECISIONS.md) (Japanese).

## Deployment and sending

An Ansible role installs the agent and systemd units on the servers. Detailed steps are in the [deployment guide](guide/deploy_en.md).

```mermaid
flowchart TD
  T["hell-audit-collect.timer<br>once a day"] --> C["hell-audit-collect.service<br>root"]
  C -- "writes" --> R[("/var/lib/hell-audit/<br>report.json")]
  C -- "starts it on success<br>(only when sending<br>is configured)" --> S["hell-audit-send.service<br>user hell-audit"]
  R -- "reads" --> S
  S -- "HTTPS (the OS curl)" --> HM["hell-mon receive"]
```

## Defence

The defence roles (`ansible/defense.yml`, `ansible/roles/hell_defense_*`) install the defences chosen for each server, separately from the audit agent. Distribution differences live in the `vars/` of `hell_defense_base`, and every change arms a timer that undoes it. Usage is in the [defence guide](guide/defense_en.md) and the design in the "防御" (Defence) section of [docs/ai/DESIGN.md](ai/DESIGN.md) (Japanese). They are not installed on real servers yet (that comes with the P4 parallel run).

## AI integration

The daily run on the audit server (`tools/daily-audit.sh`) exports reports, checks CVEs, writes the report and sends notifications (`hell-audit notify`) without AI. Later, the AI (a Claude scheduled task) reads `hell-audit mcp` (read-only: findings, status, metrics) and the hell-mon MCP server (logs), and writes notes as JSON that name the finding ids they rest on. `hell-audit report --notes` checks the ids and puts the notes in a separate report. Usage is in the [guide](guide/ai_en.md) and the design in the "AI 連携 (P5)" section of [docs/ai/DESIGN.md](ai/DESIGN.md) (Japanese).

```mermaid
flowchart LR
  subgraph T["Trust boundary"]
    R["Reports<br>(written by servers)"] --> H["hell-audit<br>fixed rules"]
    H --> F["Findings"]
  end
  F --> MCP["hell-audit mcp<br>read-only"] --> AI["AI"]
  AI --> J["Notes JSON"] --> V["hell-audit report --notes<br>checks shape and ids"]
  F --> N["hell-audit notify<br>no AI"]
```

AI output is treated like reports, as coming from outside. There is no severity field, items naming ids that are not current findings are dropped, and the text is rendered so it cannot act as Markdown or HTML.

## Not built yet

- Display in the hell-mon web UI

Current progress is in [docs/ai/STATE.md](ai/STATE.md) (Japanese).
