# Glossary

[日本語](glossary_ja.md)

Words used in hell-audit's documents and messages. Program messages and some documents are in Japanese; the Japanese column shows the word used there.

| Term | Japanese | Meaning |
| --- | --- | --- |
| audited server | 監査されるサーバー | A server that runs `hell-audit-agent` and collects facts. Ubuntu or the RHEL family |
| audit server | 監査サーバー | The machine that runs `hell-audit` and evaluates reports. macOS or Linux |
| agent | agent | `hell-audit-agent`. Runs as root on the audited server and collects facts by reading only |
| module | モジュール | A part that collects and evaluates one aspect (ports, updates, sshd, etc.). Something that implements the `Module` trait |
| core module | コアモジュール | A module that looks only at standard OS features. There are 19, and they always run |
| bundled module | 標準添付モジュール | A module that looks at open source software or a service, such as nginx or Docker. There are 9, and they can be turned on and off |
| external module | 外部モジュール | A module made by a third party, placed in `contrib/` and built in ([how to make one](module-dev_en.md)) |
| facts | 事実 | What a module collected and interpreted on the server. Contains no judgment of good or bad |
| report | 報告 | The JSON the agent writes. Contains the facts per module and whether they could be collected |
| finding | 所見 | A result of evaluation that the audit server produces from a report. Has a severity, module, code, subject and description |
| code | code | A name for the kind of finding (`disk_high`, `cve_exploited`, etc.). Meanings are in the specification |
| severity | 重大度 | One of three: `info`, `warning`, `critical` |
| policy | 方針 | A TOML file with thresholds and per-host assumptions. Kept only on the audit server |
| history | 履歴 | Earlier reports of the same host. Used to see what increased or got worse |
| correlation | 突き合わせ | Checks that compare facts from several modules. The module name of its findings is `correlate` |
| cache | 控え | The folder where `hell-audit cve` keeps the vulnerability lists it fetched and the results of the previous check |
| short-interval check | 短い間隔の照合 | `tools/cve-watch.sh`. Runs only the CVE check and its notification several times a day |
| packages-only report | パッケージだけの報告 | A report from `hell-audit-agent collect --packages-only`. Marked `"partial": true` and used only for the CVE check |
| receive endpoint | 受け口 | `hell-mon receive` in hell-mon. Receives and stores the reports sent from servers |
| send unit | 送信の unit | `hell-audit-send.service`. Sends the report as a dedicated non-root user |
| baseline | 基準 | The record of file states that AIDE compares against. A person rebuilds it, with a reason |
| predecessor | 前身のツール | The audit tool used for a single server before hell-audit. Its features are being moved here |
| `skipped` | `skipped` | A module not used on that server (tool missing, unsupported OS) |
| `failed` | `failed` | A module that could not collect. Becomes a finding |
| internet-facing component | 外から届く部品 | A component listed in the policy's `internet`. Its CVEs are weighted more heavily |
| EPEL | EPEL | An extra repository for the RHEL family, made by the Fedora project. lynis and the nginx ModSecurity module are there |
| KEV | KEV | CISA's list of vulnerabilities actually used in attacks |
| EPSS | EPSS | FIRST's score for how likely a vulnerability is to be used in attacks within 30 days |
| OSV.dev | OSV.dev | A service that lists vulnerabilities per package version |
| GHSA | GHSA | A GitHub security advisory and its number. Some are in the list GitHub reviews (which OSV.dev includes), others are only published in the author's repository |
| phase | P1〜P6 | Development stages. The current stage is in [docs/ai/STATE.md](ai/STATE.md) (Japanese) |
