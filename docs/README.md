# Document map

[日本語](README_ja.md)

Where to start reading, depending on what you want to do.

```mermaid
flowchart LR
  R["README<br>what it does,<br>overview"] --> Q{"What do<br>you want?"}
  Q -- "try it" --> GS["Getting started"]
  Q -- "deploy it" --> DP["Deployment guide"]
  Q -- "handle findings" --> OP["Daily operations"]
  Q -- "change thresholds" --> PO["Writing the policy"]
  Q -- "learn how it works" --> AR["Architecture"]
  Q -- "fix or extend" --> DV["Developer guide"]
  GS & DP & OP & PO & AR & DV -. "look up codes<br>and conditions" .-> SP["Specification"]
```

## For users

| Document | Contents |
| --- | --- |
| [Getting started](guide/getting-started_en.md) | By hand: building, evaluating one host, the CVE check, the Markdown report |
| [Deployment guide](guide/deploy_en.md) | Deploying with Ansible, sending to hell-mon, fetching over SSH, removing |
| [Daily operations](guide/operations_en.md) | Reading the Markdown report, handling findings, the AIDE baseline, when reports do not arrive |
| [Sample configuration files](../examples/README.md) | Commented samples of every file you prepare, and where each one goes |
| [Writing the policy](guide/policy_en.md) | The shape of `policy.toml`, how settings combine, common settings |
| [Defence guide](guide/defense_en.md) | Choosing, installing and removing the firewall, automatic blocking, a WAF and backups |
| [Daily audit, notifications and AI notes](guide/ai_en.md) | The daily run, Slack notifications, MCP, the AI scheduled task, the dashboard image |
| [Template for the report with AI notes](../examples/ai-report/README.md) | A sample report (fictional data), its layout, the AI instruction template, and how to make one for your servers |
| [Module list](modules_en.md) | What the core and bundled modules check, and the tools they need |
| [Glossary](glossary_en.md) | Terms used in the documents and messages |

## Authoritative rules

| Document | Contents |
| --- | --- |
| [Specification](SPEC_en.md) ([日本語](SPEC_ja.md)) | Finding codes, severities, conditions, policy keys, the report format, the release procedure |
| [Changelog](../changelog.md) (Japanese) | Changes in each version |

## For developers

| Document | Contents |
| --- | --- |
| [Architecture](architecture_en.md) | How the crates are split, the module flow, reports, evaluation, CVE, trust boundaries |
| [Module development standard](module-dev_en.md) | The rules for having an AI write a third-party module, and for building it in |
| [Developer guide](development_en.md) | How to test, adding a module, editing the documents, branches, releases |
| [Self-audit records](audits/) | Code reviews before each release (Japanese) |

## Handover for AI agents

Records kept so that work can continue when the AI agent changes. People may read them too.

| Document | Contents |
| --- | --- |
| [docs/ai/STATE.md](ai/STATE.md) | Current stage, next steps, how to check (Japanese) |
| [docs/ai/DECISIONS.md](ai/DECISIONS.md) | Decisions and their reasons (Japanese) |
| [docs/ai/DESIGN.md](ai/DESIGN.md) | The intended design, including parts not built yet (Japanese) |
| [docs/ai/SPEC_CHANGES.md](ai/SPEC_CHANGES.md) | Text not yet added to the specification (Japanese) |

The specification and the guides also exist in Japanese. The Japanese document map is [README_ja.md](README_ja.md). When the Japanese version changes, change the English version in the same change.
