# Sample configuration files

[日本語](README_ja.md)

Commented samples of the configuration files you prepare yourself. Copy one and change it to the values of your environment. They also show the available settings and their defaults. The comments inside the files are in Japanese; the linked guides explain the same settings in English.

| Sample | Where to put it | Used by | Needed | What it sets |
| --- | --- | --- | --- | --- |
| [hosts.yml](../ansible/inventories/example-basic/hosts.yml) in [inventories/example-basic/](../ansible/inventories/example-basic) | `ansible/inventories/<name>/` on the distribution machine | Ansible | required | The servers to audit ([guide](../docs/guide/deploy_en.md)) |
| [group_vars/audited.yml](../ansible/inventories/example-basic/group_vars/audited.yml) in the same directory | the same | Ansible | optional | Settings for all servers, such as `hellaudit_modules` ([guide](../docs/guide/deploy_en.md#choosing-the-modules)) |
| [host_vars/web1.yml](../ansible/inventories/example-basic/host_vars/web1.yml) in the same directory | the same; the file name is the server name | Ansible | optional | Settings per server: `hellaudit_host_modules`, the token, defences ([guide](../docs/guide/defense_en.md)) |
| [policy.toml](policy.toml) | audit server, for example `~/hell-audit/policy.toml` | `--policy` of `hell-audit` | optional | Thresholds and assumptions for evaluation ([guide](../docs/guide/policy_en.md)) |
| [daily.sh](daily.sh) | `~/.config/hell-audit/daily.sh` on the audit server | `tools/daily-audit.sh`, `tools/cve-watch.sh` | for the daily run | Paths used by the daily run and the short-interval CVE check ([guide](../docs/guide/ai_en.md)) |
| [notify.toml](notify.toml) | `~/.config/hell-audit/notify.toml` on the audit server | `hell-audit notify` | for notifications | Where to send notifications ([guide](../docs/guide/ai_en.md)) |
| [notify-cve.toml](notify-cve.toml) | `~/.config/hell-audit/notify-cve.toml` on the audit server | `tools/cve-watch.sh` | optional | Destinations and scope of the short-interval CVE notification ([guide](../docs/guide/ai_en.md#check-cves-several-times-a-day)) |
| `daily` and `cve` in [launchd/](launchd/) | `~/Library/LaunchAgents/` | macOS audit server | `daily` for the daily run | When the daily run and the (optional) short-interval CVE check start |
| `daily` and `cve` `.service` and `.timer` in [systemd/](systemd/) | `~/.config/systemd/user/` | Linux audit server | `daily` for the daily run | the same |
| [agent.toml](agent.toml) | `/etc/hell-audit/agent.toml` on the audited server | `hell-audit-agent` | not with Ansible (the role writes it) | Modules to use |

A sample report, and the template for making the report with AI notes for your own servers, are in [ai-report/](ai-report/README.md).

## How to use them

```toml
# explanation (starts with "#" and one space)
#disk_warning_pct = 80
```

- A line with text right after `#`, or after two or more spaces, is a setting. Remove the `#` to make it effective
- Settings marked 既定 show the default, so removing the `#` changes nothing. Uncomment only what you want to change
- Settings marked 例 are examples. Change them to your own values first
- Copying `policy.toml`, `agent.toml` or the inventory as is changes nothing

Never write tokens, passwords or webhook URLs in plain text in these files. In the inventory, encrypt them with `ansible-vault`; put each webhook URL in a separate file only you can read. Keep files with your own values out of git (directories in `ansible/inventories/` that do not start with `example-`, and `policy.toml` at the top of the repository, are already ignored).
