# 仕様書に入れてほしい変更

> D15 の決まりで、AI は仕様書 (`docs/SPEC_ja.md`、`docs/SPEC_en.md`) を直接編集しない。
> 実装と仕様書に差が出たら、入れる場所と文をここに書く。仕様書に入ったら、その項目を消す。

S1〜S14 は 2026-12-16 に、S15 は 2026-12-17 に仕様書に入れた (D53)。モジュールの層と ON/OFF (D65〜D67) は、ユーザーの指示で 2026-12-19 に仕様書へ直接入れた (D68)。S16〜S30 は、版 0.2.0 にするときにユーザーが認めて 2026-12-21 に仕様書に入れた (D82)。 S31〜S43 は、0.3.0 のリリースに合わせてユーザーが認め、2026-12-29 に仕様書に入れた (D102)。

S44〜S50 は、CVE の照合を短い間隔でも動かせるようにした変更 (D104、D105) の分。

## S44 「CVE の照合 (`hell-audit cve`)」の説明の段落の後

ja:

> `--packages <報告かフォルダ>` を渡すと、パッケージだけの報告 ([報告](#報告)の `partial`) が全体の報告より新しいとき、`packages`、`cargo`、OS、時刻をそちらから読む。ほかの事実は全体の報告のもの。その報告に `packages` の結果が無ければ失敗 (終了コード 2)、フォルダに 1 つも無ければ全体の報告だけで照らす。同じ `--cache` を使う照合が動いていれば、`--wait` 秒 (既定 600) まで待ち、過ぎたら失敗。`--watch` を付けると、短い間隔の照合として時刻を控えに残す。

en:

> With `--packages <report or directory>`, when the packages-only report (`partial` in [Report](#report)) is newer than the full report, `packages`, `cargo`, the OS and the time are read from it. Other facts still come from the full report. If that report has no `packages` result the command fails (exit code 2); if the directory has no report, only the full report is used. If another check is using the same `--cache`, it waits up to `--wait` seconds (600 by default) and then fails. `--watch` records the time in the cache as a short-interval check.

## S45 「CVE の照合」の所見の表

ja:

> | `cve_packages_stale` | warning | 照らしたパッケージの一覧が、方針の時間より古い (書いたときだけ) | `packages_max_age_hours` |

en:

> | `cve_packages_stale` | warning | The checked package list is older than the time in the policy (only when written) | `packages_max_age_hours` |

## S46 「報告」の `disabled` の説明の後

ja:

> `partial` は、一部のモジュールだけを動かした報告 (`collect --module` と、`packages` と `cargo` だけの `collect --packages-only`) で `true`。無ければ省く。`report`、`mcp`、フォルダを渡した `cve` は、`partial` の報告を無いものとして扱う。`--packages-only` は `agent.toml` で切った `cargo` を動かさない。

en:

> `partial` is `true` for a report from only some modules (`collect --module`, and `collect --packages-only`, which runs only `packages` and `cargo`), and omitted otherwise. `report`, `mcp` and `cve` given a directory treat `partial` reports as absent. `--packages-only` does not run `cargo` when `agent.toml` turns it off.

## S47 「所見」の項目

ja:

> critical の CVE の所見には、critical にしている CVE の番号の全部を `cves` (文字列の配列) で付ける。無ければ省く。MCP の答えには入れない。

en:

> A critical CVE finding carries every CVE number that makes it critical in `cves` (an array of strings), omitted when empty. MCP answers leave it out.

## S48 「何台分かのレポート」の `--cve-cache` の行 (置き換え) と、要約

ja:

> - `--cve-cache` を書くと、`hell-audit cve` の最後の結果も入れる。まだ照らしていなければ `cve_check_missing`、方針の `check_max_age_hours` (36) より古ければ `cve_check_stale`、`watch_max_age_hours` を書いていて、`--watch` の最後の照合がそれより古いか 1 度も無ければ `cve_watch_stale`、控えが読めなければ `cve_state_unreadable` (どれも warning)

要約と MCP の `list_hosts`、`get_host` に `cve_watched_at` (`--watch` の最後の照合の時刻か `null`) を足す。

en:

> - With `--cve-cache`, the last results of `hell-audit cve` are included. `cve_check_missing` when never checked, `cve_check_stale` when older than `check_max_age_hours` in the policy (36), `cve_watch_stale` when `watch_max_age_hours` is written and the last `--watch` check is older than that or never ran, `cve_state_unreadable` when the cache cannot be read (all warning)

Add `cve_watched_at` (the time of the last `--watch` check, or `null`) to the summary and to `list_hosts` and `get_host` of MCP.

## S49 「通知 (`hell-audit notify`)」

書式の 2 行目、設定の例、場合の表の「要約に無いホスト」と `--failure` の行を置き換え、「新しい問題」の文に 1 つ足す。

ja:

> ```text
> hell-audit notify --config <設定> --failure <文> [--state <控えのフォルダ>]
> ```
>
> ```toml
> min_severity = "warning"   # 既定。warning か critical。これ以上の重さだけを知らせる
> modules = ["cve"]          # 省略すると全部。知らない名前と空は断る
> repeat_hours = 20          # 既定。1〜8760
> ```
>
> | 前に問題を知らせたホストが要約に無い | 送る。`--only-changes` なら、前に知らせてから `repeat_hours` が過ぎたときだけ |
> | `--failure` | その文を送る。`--state` があれば、同じ文は `repeat_hours` が過ぎるまで送らない (`failures.json`) |
>
> 「新しい問題」には、前から知らせている critical の CVE の所見に、控えに無い番号 (`cves`) が増えたものも入る。範囲を絞ったときは、範囲を文に書き、範囲から外れただけの問題をなくなったと数えない。同じ `--state` を使う通知が動いていれば 300 秒まで待ち、過ぎたら失敗。

en:

> ```text
> hell-audit notify --config <settings> --failure <text> [--state <state directory>]
> ```
>
> ```toml
> min_severity = "warning"   # default; warning or critical; notify only this severity or higher
> modules = ["cve"]          # all when omitted; unknown names and an empty list are refused
> repeat_hours = 20          # default; 1 to 8760
> ```
>
> | A host with notified problems is not in the summary | Sent. With `--only-changes`, only when `repeat_hours` have passed since it was last told |
> | `--failure` | Sends the text. With `--state`, the same text is not sent again until `repeat_hours` have passed (`failures.json`) |
>
> "New problems" also include a known critical CVE finding that gained numbers (`cves`) not in the state. When the scope is narrowed, the message says so, and problems that only left the scope are not counted as resolved. If another notification is using the same `--state`, it waits up to 300 seconds and then fails.

## S50 「毎日の流れが終わった時刻」の後に、新しい節

ja:

> ## 短い間隔の CVE の照合
>
> `tools/cve-watch.sh <設定>` は、書き出し、`cve --watch`、CVE の通知だけを行う。`HELL_AUDIT_HOME` の中で書くのは `cve/`、`cve-watch/` (終わったら消す)、`notify-cve/`、`cve-last-run.json` だけで、毎日の流れの `reports/`、`packages/`、`out/`、`notify/`、`last-run.json` には書かない。全部の段階が動いたときだけ、`cve-last-run.json` に `last-run.json` と同じ形で時刻を書く。1 台も照らせなければ失敗。`HELL_AUDIT_PACKAGES` を書くと、この流れも毎日の流れも、パッケージだけの報告 (`hell-mon receive export --packages`) を使う。

en:

> ## Short-interval CVE check
>
> `tools/cve-watch.sh <settings>` only exports, runs `cve --watch` and sends the CVE notification. Inside `HELL_AUDIT_HOME` it writes only `cve/`, `cve-watch/` (removed at the end), `notify-cve/` and `cve-last-run.json`, and never the daily run's `reports/`, `packages/`, `out/`, `notify/` or `last-run.json`. It writes the time to `cve-last-run.json`, in the form of `last-run.json`, only when every step ran. Checking no host at all is a failure. With `HELL_AUDIT_PACKAGES`, both this and the daily run use packages-only reports (`hell-mon receive export --packages`).
