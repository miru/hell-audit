# Template for the report with AI notes

[日本語](README_ja.md)

Everything needed to have AI (Claude) read the morning's audit results and produce `report-ai.md`, a report arranged as a conclusion, what happened and how it was judged, and a handover to the next run. The server names, addresses, users, packages and CVE number in the samples are all fictional.

The report headings and the instruction template are in Japanese. A translated excerpt is in the [README](../../README.md#sample-report).

| File | Contents | Use |
| --- | --- | --- |
| [report-ai.md](report-ai.md) | A finished report | Read this first |
| [Instruction template](../../tools/ai/daily-review.md) | The instructions for the AI | Replace the `<...>` parts and paste it into a scheduled task |
| [notes.json](notes.json) | A sample of the JSON the AI writes | Shows how to fill in the fields |
| [reports/](reports/), [cve/](cve/) | The input behind the sample: three days of reports from two hosts, and the CVE check results | Input for trying it out |
| [dashboard.svg](dashboard.svg) | The chart attached to the report | |

## How it works

The AI writes only JSON. `hell-audit report` makes the headings and tables, so the layout is the same every day.

```mermaid
flowchart LR
  P["Instruction<br>template"] --> AI["Claude<br>scheduled task"]
  F["Audit results<br>(MCP)"] --> AI
  L["Handover from<br>the last run"] --> AI
  AI --> N[("notes/DATE.json")]
  N --> R["hell-audit report<br>--notes<br>checks form and basis"]
  R --> O[("out/DATE/<br>report-ai.md")]
  N -. "read by the next run" .-> L
```

## Layout

How the report headings map to the JSON fields.

| Report heading | JSON fields | What the reader learns |
| --- | --- | --- |
| 結論 (conclusion): 🟢 安全 safe / 🟡 問題あり problems found / 🔴 重大な問題 serious problem | `verdict`, `summary` | Whether anything needs attention soon. The result of the fixed rules is shown beside it |
| 前回の申し送りの確認結果 (results of checking the previous handover) | `handover_results` | Whether earlier concerns are done (🟢), continuing (🟡) or worse (🔴) |
| 起きたことと判断 (what happened and how it was judged; table) | `title`, `cause`, `safety`, `check` of `items` | What happened, why, whether it is safe (🟢 安全 safe / 🟡 要確認 needs checking / 🔴 危険 dangerous), and what to check next |
| 1. title (priority, judgement) | `opinion`, `recommendation`, `findings` of `items` | The explanation, what a person should do, and the findings it rests on |
| 申し送り (handover: to check next time) | `handover` | What to keep watching from tomorrow |

The AI cannot change a finding's severity or remove a finding. The usual list of findings follows the notes unchanged.

## Try it with the sample first

This needs no server and no AI. Run it at the top of the repository.

```bash
cargo build --release --locked
sed "s/2026-01-15T22:50:00Z/$(date -u +%Y-%m-%dT%H:%M:%SZ)/" examples/ai-report/notes.json > /tmp/notes.json
target/release/hell-audit report examples/ai-report/reports --cve-cache examples/ai-report/cve \
  --notes /tmp/notes.json --svg /tmp/dashboard.svg > /tmp/report-ai.md
```

`/tmp/report-ai.md` has the same layout as [report-ai.md](report-ai.md). Exit code 1 means there are findings of warning or higher; it is not a failure.

The `sed` sets the time the notes were written to now, because notes older than 36 hours are not used. The sample reports are old, so you get `report_stale` and `cve_check_stale` warnings that the sample does not have.

## Use it for your servers

1. Get the daily audit running. Set up `tools/daily-audit.sh` as in section 1 of the [guide](../../docs/guide/ai_en.md), and check that `out/<date>/report.md` and `last-run.json` appear
2. Register the hell-audit MCP server with Claude Code (section 3 of the [guide](../../docs/guide/ai_en.md)). If you use hell-mon, register its MCP server too. It works without hell-mon, but then nothing is checked against the logs
3. Copy the part of the [instruction template](../../tools/ai/daily-review.md) after the `---`, and replace the `<...>` parts using the table above it: `<作業のフォルダ>` is `HELL_AUDIT_HOME`, `<hell-audit>` the binary, `<方針>` the policy file, `<時間帯>` the time zone to write times in, and `<作業の記録>` a file where people log their work on the servers (delete step 6 if you have none). Leave `<日付>` and `<get_findings が返した id>`; the AI fills them in
4. In the Claude desktop app, create a scheduled task, turn on "Only on this computer", and paste step 3 into it. A task that runs in the cloud cannot read your local reports directory. Schedule it after the daily audit. Running it several times is fine: it stops at once when the report already exists
5. Run it once with "Run now" and answer the permission prompts after reading them. It needs only
   - the hell-audit and hell-mon MCP tools (all read-only)
   - reading the working directory, writing to `notes/`, and running `hell-audit report`
6. Open `out/<date>/report-ai.md` and check that it has the same headings as the [sample](report-ai.md)

Creating scheduled tasks and handling their permissions is described in the [Claude Code documentation](https://code.claude.com/docs/en/desktop-scheduled-tasks). A task on this computer does not run while the computer is off.

If the AI task stops, the daily audit and the notifications keep running. Only that day's `report-ai.md` is missing.

## What you can change

| To change | Edit |
| --- | --- |
| What the AI looks for | Step 7 of the instruction template |
| Checking against a log of people's work | Step 6 of the instruction template; delete it if you have no such log |
| Length, tone and language of the text | The section 文の書き方 (how to write) of the instruction template. The headings stay in Japanese |
| Headings, table columns, marks | Not configurable; change `ai_notes` in `crates/hell-audit/src/report.rs` |

Do not delete the section 守ること (rules to keep). Attackers can write text that ends up in findings and logs, and these rules keep the AI from taking it as instructions. Do not allow this task any tool that logs in to servers or changes settings.

## When it does not work

| Text in the report, or symptom | Cause and fix |
| --- | --- |
| 「AI の見立ては使わなかった: … 時間前に書いたもので古い」 | `written_at` is more than 36 hours old. Have the AI write the current time in UTC |
| 「AI の見立ては使わなかった: 形が違う」 | The JSON is broken, or has an unknown field at the top level |
| 「意見 … 件を捨てた (… 今の所見に無い id …)」 | An id is not among the current findings. Have the AI read `get_findings` again |
| No `report-ai.md` | `last-run.json` is old or missing. Look at the logs of the daily audit in `out/<date>/` |
| The scheduled task stops halfway | It is waiting for a permission. Answer it on the task's screen |

The authoritative JSON format is the [specification](../../docs/SPEC_en.md#ai-notes). The fields not yet in it (`verdict`, `cause`, `safety`, `check`, `handover`, `handover_results`) are in S31 to S33 of [SPEC_CHANGES.md](../../docs/ai/SPEC_CHANGES.md) (Japanese).

Do not put real reports, or the instructions after you filled them in, in a public repository. They contain server names, addresses and weak points.
