# Daily audit, notifications and AI notes

[日本語](ai_ja.md)

How to run the audit automatically every day on the audit server, notify Slack or another destination of problems, and have AI (Claude) write notes across hosts.

The audit and notifications keep running when the AI is down. A fixed run (`tools/daily-audit.sh`) writes the report and sends notifications first; the AI only adds opinions afterwards.

## Overview

```mermaid
flowchart TD
  subgraph D["Fixed run (no AI). tools/daily-audit.sh once a day"]
    E["hell-mon receive export<br>export reports"] --> C["hell-audit cve<br>per host"]
    C --> R["hell-audit report<br>--json --svg"]
    R --> N["hell-audit notify<br>send to Slack etc."]
    R --> O[("out/date/<br>report.md<br>summary.json<br>dashboard.svg")]
  end
  subgraph A["AI notes (Claude scheduled task)"]
    M["hell-audit mcp<br>findings, status, metrics"] --> AI["Claude"]
    HM["hell-mon MCP<br>logs"] --> AI
    AI --> J[("notes/date.json")]
    J --> RA["hell-audit report --notes"]
    RA --> O2[("out/date/<br>report-ai.md")]
  end
  O -.-> AI
```

| Part | What it does | When the AI is down |
| --- | --- | --- |
| `tools/daily-audit.sh` | Export, CVE check, report, notification | Unaffected |
| `hell-audit notify` | One message on each day with problems, one more when they are gone | Unaffected |
| `hell-audit mcp` | Read-only access to the audit results for AI | Simply unused |
| AI scheduled task | Writes notes as JSON and builds `report-ai.md` | No `report-ai.md` |

## 1. Set up the daily run

Copy the sample [examples/daily.sh](../../examples/daily.sh) so that only you can read it, and change the paths.

```bash
mkdir -p ~/.config/hell-audit
install -m 600 examples/daily.sh ~/.config/hell-audit/daily.sh
```

It contains the following.

```bash
# ~/.config/hell-audit/daily.sh
HELL_AUDIT=/usr/local/bin/hell-audit
HELL_AUDIT_HOME=$HOME/hell-audit          # creates reports/, cve/, notify/, out/<date>/, last-run.json
HELL_AUDIT_POLICY=$HOME/hell-audit/policy.toml
HELL_MON=/usr/local/bin/hell-mon          # empty when pulling over SSH; then put reports in reports/ yourself
HELL_AUDIT_NOTIFY=$HOME/.config/hell-audit/notify.toml   # notification settings; empty: no notifications
```

Run it once by hand.

```bash
tools/daily-audit.sh ~/.config/hell-audit/daily.sh
```

| Exit code | Meaning |
| --- | --- |
| 0 | Every step ran. Whether there are problems is in the notification and the report |
| 1 | A step failed. The failed steps are sent to the notification destinations (`--failure`) and logs are kept in `out/<date>/` |

Run it once a day, after the servers' reports arrive (the send unit sends once a day at a fixed time). Use launchd on macOS and a systemd user unit on Linux. Copy the sample and change the paths of the repository and your home (`/path/to`, `/Users/you`) and the time before starting it.

```bash
# macOS
cp examples/launchd/com.example.hell-audit.daily.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.hell-audit.daily.plist
```

```bash
# Linux
mkdir -p ~/.config/systemd/user
cp examples/systemd/hell-audit-daily.* ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now hell-audit-daily.timer
loginctl enable-linger    # keep running while logged out
```

Reports, daily output and CVE cache records older than 120 days are removed on every run ([Cleaning up old files](operations_en.md#cleaning-up-old-files)).

### Notice when it stops

If the daily run does not run, no notification is sent either. When every step ran, it writes the time it finished to `last-run.json` in `HELL_AUDIT_HOME`, so let hell-mon watch that file. Add the following to hell-mon's `config.toml` and restart `serve`.

```toml
[audit]
last_run = "~/hell-audit/last-run.json"
max_age_hours = 36
```

When 36 hours have passed since the last finished run, a warning appears at the top of the hell-mon screen and in `list_sources` of its MCP server. Run the daily audit as the same user as hell-mon's `serve`, so that hell-mon can read the file.

## Check CVEs several times a day

Separately from the daily run, `tools/cve-watch.sh` runs only the CVE check and its notification at a short interval, such as every 2 hours. This is optional.

```mermaid
flowchart LR
  P["Server<br>packages-only report<br>(optional)"] --> X["Working directory<br>(removed at the end)"]
  D["Daily report"] --> X
  X --> C["hell-audit cve --watch"]
  C <--> K[("cve/<br>same cache as the daily run")]
  C --> N["hell-audit notify<br>critical CVEs only"]
  N <--> S[("notify-cve/")]
```

| Files | Daily run | Short-interval check |
| --- | --- | --- |
| `reports/`, `out/`, `notify/`, `last-run.json` | Written | Not written (with an empty `HELL_MON`, `reports/` is read) |
| `cve/` (CVE cache) | Written | Written. If both run at once, the later one waits up to 10 minutes |
| `notify-cve/`, `cve-last-run.json` | Not used | Written |

There is one cache, so both agree on when a CVE was first seen. Daily evaluation, trends, "new" and "resolved" do not change (CVE findings have never been compared with the previous report).

1. Copy the notification settings. Use a separate file from the daily notification

   ```bash
   install -m 600 examples/notify-cve.toml ~/.config/hell-audit/notify-cve.toml
   ```

2. Add the following to `daily.sh`. The daily run reads the same file, so `HELL_AUDIT_PACKAGES` applies to both

   ```bash
   HELL_AUDIT_NOTIFY_CVE=$HOME/.config/hell-audit/notify-cve.toml
   HELL_AUDIT_PACKAGES=yes    # also use packages-only reports; leave empty if you do not
   ```

3. Run it once by hand, then install the samples ([launchd](../../examples/launchd/com.example.hell-audit.cve.plist), [systemd](../../examples/systemd/)) in the same way as for the daily run

   ```bash
   tools/cve-watch.sh ~/.config/hell-audit/daily.sh
   ```

With an empty `HELL_AUDIT_PACKAGES`, only the package list in the daily report is checked. Newly published CVEs are found, but an update installed on a server is not noticed until the next daily report. To notice it soon, let the servers [send only the package list several times a day](deploy_en.md#sending-only-the-package-list-several-times-a-day).

To notice when it stops, write a limit in the policy. The findings `cve_watch_stale` and `cve_packages_stale` then appear in the report and notification of the daily run ([Writing the policy](policy_en.md#be-told-when-the-cve-check-stops)).

The same failure is told only once per 20 hours (`repeat_hours`). The output of the failed step goes to standard error (the launchd or systemd log).

## 2. Choose where notifications go

Destinations are chosen in the notification settings file (`notify.toml`). To change or add a destination, edit only this file.

1. Create a webhook at the destination (for Slack, an Incoming Webhook for the channel to notify, such as #alerts)
2. Write the URL as a single line to a file and `chmod 600` it. `hell-audit` refuses a file anyone else can read
3. List the destination in `notify.toml` and put that file's path in `HELL_AUDIT_NOTIFY`

```bash
install -m 600 examples/notify.toml ~/.config/hell-audit/notify.toml   # sample
```

```toml
# ~/.config/hell-audit/notify.toml
only_changes = false          # true: send only on days with new or resolved problems
# min_severity = "critical"   # notify from this severity; default warning
# modules = ["cve"]           # notify only findings of these modules; default all
# repeat_hours = 20           # hours before telling something unchanged again (see below)

[[destination]]
kind = "slack"                # slack, discord, webhook
url_file = "slack-webhook"    # relative paths start from this file's directory
```

| `kind` | Destination | Text from outside |
| --- | --- | --- |
| `slack` | Slack Incoming Webhook; the channel is fixed when the webhook is created | `&`, `<` and `>` are escaped so they cannot form links or mentions (such as `<!channel>`) |
| `discord` | Discord webhook | Put in a code block so markup and links do not work, mentions disabled, cut at 2000 characters |
| `webhook` | Any other webhook taking `{"text": "…"}` | Sent as is; the receiver must not treat it as markup |

The URL never appears in command arguments (it goes to curl in a config file) or in error messages. With two or more destinations, failing to send to any of them is a failure and the state is not rewritten (the next day, every destination gets the problems as new again).

| When | Contents |
| --- | --- |
| A day with findings of warning or higher | How many hosts have problems, new problems (one line each, up to 15), the number already notified, the number resolved |
| The day problems are gone | That, once |
| A day a step failed | The names of the failed steps |

"New problems" are findings not notified before, findings that became more severe, and findings that gained a critical CVE number (there is one CVE finding per package, so the numbers are compared too). On a day sending fails the state is not rewritten, so they are sent as new again the next day. With `only_changes = true` (or `--only-changes`), a message is sent only when there are new or resolved problems.

With `only_changes`, even at a short interval, the following are not repeated until `repeat_hours` (20 by default) have passed.

- A host with notified problems that no longer appears in the audit
- The same `--failure` text with `--state` (without `--state` it is sent every time). It also stays silent if the failure was fixed and then happened again within that time

When `min_severity` or `modules` narrows the notification, the message says so. A problem that only left the scope is not called resolved. Use a separate state directory (`--state`) for each scope. If two notifications use the same state at once, the later one waits up to 5 minutes.

## 3. Let AI read over MCP

Register the hell-audit MCP server with Claude Code, using the same reports directory as the daily run.

```bash
claude mcp add hell-audit --scope user -- /usr/local/bin/hell-audit mcp \
  ~/hell-audit/reports --cve-cache ~/hell-audit/cve --policy ~/hell-audit/policy.toml
```

| Tool | Returns |
| --- | --- |
| `list_hosts` | Per host: state, finding counts (including acknowledged ones), OS, last report and CVE check times |
| `get_findings` | Findings (warning or higher by default), filtered by host, severity, module, code or new only. Up to 300 |
| `get_host` | One host's per-module results (ok, skipped, failed with reasons), modules turned off, findings (up to 300), resolved problems, findings per report. Modules the audit server does not know are given only as a count and 10 names |
| `get_trends` | Metrics per report (such as `host/root_disk_pct`), oldest first. Only metrics of modules the audit server knows, up to 200 series |

All tools are read-only and read the reports directory again on each call. Answers are capped so that one compromised host cannot fill the AI's context, and `get_findings` takes turns between hosts within the same severity, so one host with many findings does not push other hosts' findings past the cap. The facts themselves (package lists, log excerpts and so on) are not returned, because there is nothing to remove secrets from them. Read logs through the hell-mon MCP server, which masks secrets at ingestion.

## 4. Create the AI scheduled task

A sample of the finished report, its layout, and the steps from pasting to checking are in the [template for the report with AI notes](../../examples/ai-report/README.md).

Create a scheduled task in the Claude desktop app and paste the [instruction template](../../tools/ai/daily-review.md) (Japanese) with the `<...>` placeholders replaced. Schedule it after the daily run (for example 7:30) and allow it the hell-audit and hell-mon MCP servers and running `hell-audit report`.

The AI writes only opinions that name the finding ids they rest on. `hell-audit report --notes` checks them before adding the "AI の見立て" (AI notes) section.

- The AI cannot change a finding's severity or remove a finding. The JSON has no field for it, and an item that adds one is dropped
- AI text is written after reading logs and reports that attackers can write. The report renders it, like all other text, so it cannot act as Markdown or HTML
- The format is in the [specification](../SPEC_en.md#ai-notes)

## Dashboard image

`hell-audit report --svg <file>` draws, for each host, small charts of findings of warning or higher per report and the trend metrics (`/` usage, security updates, lynis score, SSH failures, blocked traffic, probing requests, suspected tampering). The Markdown report refers to it by file name, so keep both in the same directory. Hovering a point shows its time and value. A dark colour scheme is used when the viewer prefers dark.

## Known limits

- That the daily run stopped is shown only on the hell-mon screen and in its MCP server, not sent to Slack and so on. hell-mon runs on the same machine, so nothing is shown while the whole machine is down
- Only webhooks (Slack, Discord, other JSON webhooks) are supported; no email
- From the previous run's notes the AI reads only the handover. It rewrites continuing problems from that day's findings
