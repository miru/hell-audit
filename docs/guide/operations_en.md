# Daily operations

[日本語](operations_ja.md)

How to read the daily Markdown report, what to do when findings appear, and how to find out why reports do not arrive. The conditions for each finding code are in the [specification](../SPEC_en.md).

## Every day

```bash
# when the servers send to hell-mon
hell-mon receive export reports
hell-audit cve --host web1 --cache ~/.local/state/hell-audit/cve reports/web1   # for each host. Given a folder, it checks the report with the newest time
hell-audit report reports --cve-cache ~/.local/state/hell-audit/cve --policy policy.toml > report.md
```

To run this automatically every day and notify Slack of problems, use `tools/daily-audit.sh` from [Daily audit, notifications and AI notes](ai_en.md).

For each host, `hell-audit report` compares the newest report with the previous one and shows the following.

| Section | Contents |
| --- | --- |
| Findings | Findings of the newest report, most severe first |
| New | Findings that were not in the previous report |
| Resolved | Findings of warning or higher that were in the previous report and are gone now |
| Acknowledged | Findings acknowledged in the policy with a reason and an end date. Not notified until that date |
| Trends | Usage of `/`, security updates, lynis score, SSH failures, blocked traffic, requests probing for weak spots, suspected tampering |
| Problems on two or more hosts | The same code on several hosts |

A finding's `id` is made from the host, module, code and target, so the same problem gets the same `id` every time. This is how "New" and "Resolved" are told apart.

## Severity and exit codes

| Severity | Meaning | Guideline |
| --- | --- | --- |
| `critical` | Dangerous now, or the audit cannot work | Look at it the same day |
| `warning` | Becomes a problem if left alone, or needs checking | Look at it within a few days |
| `info` | Good to know. Not a problem by itself | Read it in the Markdown report |

```mermaid
flowchart LR
  A{"Could it<br>evaluate?"} -- "no<br>(report or policy<br>unreadable)" --> X["exit code 2"]
  A -- yes --> B{"Any finding of<br>warning or higher?"}
  B -- yes --> Y["exit code 1"]
  B -- no --> Z["exit code 0"]
```

When you run it from cron or a script, do not mistake exit code 2 for "no problems".

## When findings appear

Agent findings (`report_stale`, `module_failed` and so on) mean the audit itself is not working. Sort the other findings by whether your own changes or updates explain them.

```mermaid
flowchart TD
  F["Finding"] --> Q1{"Agent<br>finding?"}
  Q1 -- yes --> T["The audit is not working<br>see below:<br>reports do not arrive"]
  Q1 -- no --> Q2{"Can you<br>explain it?"}
  Q2 -- yes --> Q3{"Will it<br>continue?"}
  Q3 -- yes --> P["Write it in the policy<br>allowed, required,<br>acknowledged, etc."]
  Q3 -- "only once" --> N["Leave it. It goes away<br>with the next report<br>(for AIDE, rebuild<br>the baseline)"]
  Q2 -- no --> I["Investigate<br>the server's logs,<br>the change records"]
  I --> Q4{"Suspected<br>intrusion?"}
  Q4 -- yes --> R["Do not trust the<br>server's report;<br>check from outside"]
  Q4 -- no --> FIX["Fix it<br>(updates, configuration)"]
```

The server writes its own report, so a server where root was taken can falsify its report. When you suspect an intrusion, do not decide "no problems" from that server's report alone.

### Common findings

| Finding | First step |
| --- | --- |
| `report_stale`, `report_missing` | See "When reports do not arrive" below |
| `module_failed`, `collection_error` | Read the reason. Not running as root, a command timed out, etc. |
| `module_skipped` | No problem if the tool is simply not installed. If you installed it, check |
| `module_disappeared` | A module used before can no longer be used, or was turned off in the server's settings. Check whether the configuration or the tool is gone, or whether you turned it off |
| `module_disabled` | No problem if you turned it off. As a warning, it means a module the policy requires is off on the server. Find out who changed `/etc/hell-audit/agent.toml` |
| `evaluation_failed` | A misspelled policy, or different versions of the agent and hell-audit. Bring both to the same version |
| `security_updates_pending` | The same security updates were still pending in 3 reports in a row. Apply them |
| `cve_update_pending`, `cve_exploited` | Install the fixed version. Use `internet` in the policy to say which parts are reachable from outside |
| `cve_check_stale`, `cve_watch_stale` | The daily run, or the short-interval check (`tools/cve-watch.sh`), has stopped. Look at the launchd or systemd log |
| `cve_packages_stale` | No package list is arriving from the server. Run `systemctl status hell-audit-packages.timer hell-audit-send-packages` on the server and `hell-mon receive list` on the receive endpoint |
| `firewall_inactive` | The firewall is stopped. Check whether that is intended |
| `config_change_without_audit` | A configuration changed with no audit record. Find out who changed it |
| AIDE findings such as `aide_changed` | See "When AIDE reports differences" below |

### Acknowledging a finding

For a finding you decided not to fix, write it in `[[hosts.<name>.acknowledged]]` in the policy, with a reason and an end date. It is not notified until that date and appears again after it ([Writing the policy](policy_en.md#acknowledge-a-finding-you-accept)).

### Acknowledging a CVE

For a CVE you have confirmed has no effect, write it in `acknowledged` in the policy, with a reason and an end date. It becomes the info finding `cve_acknowledged`, and it appears again after the end date ([Writing the policy](policy_en.md#acknowledge-a-cve-confirmed-to-have-no-effect)).

## Cleaning up old files

`tools/daily-audit.sh` removes what is older than 120 days with `hell-audit prune` on every run. To run it by hand, use the following. It looks only at the directories you give it.

```bash
hell-audit prune --reports reports --out out --cve-cache ~/.local/state/hell-audit/cve   # --days changes the number of days (30 or more)
```

| Removed | How age is decided | Kept even when old |
| --- | --- | --- |
| `reports/<host>/*.json` | File modification time | The newest 8 per host, so the last report of a host that stopped is never removed |
| `out/<year-month-day>/` (summary, report, report with AI notes) | The date in the directory name | The newest 8 days |
| Vulnerability records and each host's previous result in `cve/` | The last day a check used them | Whatever is in use |

Files with other names and the targets of links are not touched. Reports received by hell-mon are removed by hell-mon itself (`retention_days` in `[receive]`, 90 days by default).

## When AIDE reports differences

Your own changes and package updates also cause differences. Look at the differences on the server. If you can explain all of them, make a new baseline with a reason.

```bash
sudo /usr/local/sbin/hell-audit-aide-accept --check   # only show the differences
sudo /usr/local/sbin/hell-audit-aide-accept           # write a reason and rebuild the baseline
```

```mermaid
sequenceDiagram
  actor P as Person
  participant A as hell-audit-aide-accept
  participant D as Baseline and records<br>/var/lib/hell-audit/aide
  P->>A: run
  A->>D: compare with the current baseline
  A-->>P: differences, files it could not read,<br>files it could not compare
  alt can be explained
    P->>A: write a reason
    A->>D: new baseline and a record of the reason
  else cannot be explained
    P->>A: press Enter with nothing typed
    Note over A,D: The baseline is not changed. Investigate
  end
```

The tool prints its messages in Japanese; the quoted messages below are what it prints.

- If it says some files could not be read (`読めなかったものがある`), do not make the baseline as it is. You would no longer notice tampering with those files
- If it says the current baseline has no record of a reason (`今の基準には、理由の記録が無い`), someone may have replaced the baseline
- If it does not finish within 30 minutes, add large files to `hellaudit_aide_excludes`

The baseline and the records are on the server itself, so someone who has taken root can rewrite them.

## When reports do not arrive

```mermaid
flowchart TD
  S["report_stale<br>report_missing"] --> A{"Is the timer<br>running?"}
  A -- no --> A1["Reinstall<br>the role"]
  A -- yes --> B{"Did collection<br>finish?"}
  B -- no --> B1["Read the<br>collect logs"]
  B -- yes --> C{"Is sending<br>working?"}
  C -- "401" --> C1["Token"]
  C -- "422" --> C3["Clock drift,<br>version mismatch"]
  C -- "413, 507" --> C4["Size,<br>capacity"]
  C -- "cannot connect" --> C2["Address,<br>certificate"]
  C -- yes --> D{"Did it reach the<br>receive endpoint?"}
  D -- yes --> D1["Did you forget<br>export?"]
```

| What to check | Command or what to look at |
| --- | --- |
| Timer | `systemctl list-timers hell-audit-collect.timer` (server) |
| Collect and send logs | `journalctl -u hell-audit-collect -u hell-audit-send --since -2d` (server) |
| Report files | `sudo ls -l /var/lib/hell-audit/` (server) |
| Did it reach the receive endpoint | `hell-mon receive list` (receive endpoint) |
| 401 | Run `hell-mon receive add` again and set the token again |
| 422 | Is the server's clock more than 10 minutes ahead? Versions of the agent and the receive endpoint |
| 413, 507 | The report is too large, or the receive endpoint's capacity limit |
| Cannot connect | `hellaudit_receive_url`, the receive endpoint's certificate (`hellaudit_receive_ca_src`) |

The HTTP status appears in `journalctl -u hell-audit-send` as, for example, `受け取られなかった: HTTP 401` ("not accepted").

Sending is retried up to 12 times within 20 hours. After it gives up, nothing is sent until the next day's collection finishes. To send again right away, run the following on the server.

```bash
sudo systemctl reset-failed hell-audit-send
sudo systemctl start hell-audit-send
```

When the receive endpoint is busy (HTTP 429), the retry 30 minutes later gets through, so you need to do nothing.

## Known limits

- Modules that look at "the last 24 hours" (logins, blocks, nginx, modsecurity, auditd, kernel) miss events in between if collection runs less often than every 24 hours
- The server writes its own report. Someone who has taken root can falsify it
