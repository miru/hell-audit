# 用語集

[English](glossary_en.md)

hell-audit の文書とメッセージで使うことば。

| ことば | 英語 | 意味 |
| --- | --- | --- |
| 監査されるサーバー | audited server | `hell-audit-agent` を動かし、事実を集めるサーバー。Ubuntu か RHEL 系 |
| 監査サーバー | audit server | `hell-audit` を動かし、報告を判定するマシン。macOS か Linux |
| agent | agent | `hell-audit-agent`。監査されるサーバーで root で動き、読むだけで事実を集める |
| モジュール | module | 1 つの観点 (ポート、更新、sshd など) を集めて判定する部品。`Module` trait を実装したもの |
| コアモジュール | core module | OS の標準の機能だけを見るモジュール。19 あり、いつも動く |
| 標準添付モジュール | bundled module | nginx や Docker など、OSS やサービスを見るモジュール。9 あり、設定で ON/OFF できる |
| 外部モジュール | external module | 第三者が作り、`contrib/` に置いて組み込むモジュール。[作り方](module-dev_ja.md) |
| 事実 | facts | モジュールがサーバーで集め、解釈したもの。良し悪しは含まない |
| 報告 | report | agent が書く JSON。モジュールごとの事実と、集められたかどうかが入る |
| 所見 | finding | 監査サーバーが報告から出した判定の結果。重大度、モジュール、code、対象、説明を持つ |
| code | code | 所見の種類を表す名前 (`disk_high`、`cve_exploited` など)。意味は仕様書にある |
| 重大度 | severity | `info`、`warning`、`critical` の 3 つ |
| 方針 | policy | しきい値やホストごとの前提を書いた TOML のファイル。監査サーバーだけに置く |
| 履歴 | history | 同じホストの前の報告。増えたものや悪化を見るのに使う |
| 突き合わせ | correlation | 複数のモジュールの事実を比べる判定。所見のモジュール名は `correlate` |
| 控え | cache | `hell-audit cve` が取った脆弱性の一覧と、前の照合の結果を置くフォルダ |
| 短い間隔の照合 | short-interval check | `tools/cve-watch.sh`。CVE の照合と通知だけを 1 日に何度も動かす |
| パッケージだけの報告 | packages-only report | `hell-audit-agent collect --packages-only` の報告。`"partial": true` が付き、CVE の照合だけに使う |
| 受け口 | receiver | hell-mon の `hell-mon receive`。サーバーから送られた報告を受けて保存する |
| 送信の unit | send unit | `hell-audit-send.service`。root でない専用のユーザーで報告を送る |
| 基準 | baseline | AIDE が比べる、ファイルの状態の記録。人が理由を付けて作り直す |
| 前身のツール | predecessor | hell-audit の前に 1 台のサーバー向けに使っていた監査のツール。機能をここに移している |
| `skipped` | skipped | そのサーバーでは使っていないモジュール (道具が無い、対応していない OS) |
| `failed` | failed | 集められなかったモジュール。所見になる |
| 外から届く部品 | internet-facing component | 方針の `internet` に書いた部品。その CVE を重く見る |
| EPEL | EPEL | Fedora のプロジェクトが作る、RHEL 系の追加のリポジトリ。lynis や nginx の ModSecurity はここにある |
| KEV | KEV | CISA の、実際に攻撃に使われた脆弱性の一覧 |
| EPSS | EPSS | FIRST の、30 日以内に攻撃に使われる見込みの値 |
| OSV.dev | OSV.dev | パッケージの版ごとの脆弱性の一覧を引けるサービス |
| GHSA | GHSA | GitHub の脆弱性の勧告とその番号。GitHub が確かめた一覧 (OSV.dev に入る) と、作者がリポジトリで出しただけのものがある |
| P1〜P6 | phase | 開発の段階。今の段階は [docs/ai/STATE.md](ai/STATE.md) にある |
