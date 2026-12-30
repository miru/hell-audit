# 変更の記録

## まだリリースしていないもの

### 2026-12-29

- 開発も公開のリポジトリの `develop` で行うようにした (D103)。開発者向けの手引きと仕様書 (日英) の、ブランチとリリースの手順を直した。プログラムの変更は無い

### 2026-12-30

CVE の照合を、毎日の流れとは別に、1 日に何度も動かせるようにした (D104、D105)。使わなければ、動きは 0.3.0 とほぼ同じ (違いは下の「変わる動き」)。

- `tools/cve-watch.sh` を足した。書き出し、照合、CVE の通知だけを行い、毎日の流れの出力と通知の控えには書かない。launchd と systemd、通知の設定 (`examples/notify-cve.toml`) のサンプルも足した
- `hell-audit-agent collect --packages-only` と `hell-audit cve --packages` を足した。パッケージとクレートの版だけの報告には `"partial": true` が付き、毎日の判定と推移には使わない。role の `hellaudit_packages_on_calendar` で、集めて送る時刻を決める (既定は使わない)。送る先の hell-mon は、`/ingest/v1/packages` を受ける版が要る
- 方針の `[modules.cve]` に `check_max_age_hours` (既定 36)、`watch_max_age_hours`、`packages_max_age_hours` を足した。所見 `cve_watch_stale` と `cve_packages_stale` は、書いたときだけ出る
- `hell-audit cve` と `prune` は、同じ控えを使う照合が動いていれば、終わるのを待つ (`cve --wait`、既定 600 秒)。前はすぐに失敗していた
- CISA KEV の一覧を、1 時間 45 分たったら取り直す (前は 2 時間)
- 通知の設定に `min_severity`、`modules`、`repeat_hours` を足した。`--failure` に `--state` を付けると、同じ文を繰り返さない。同じ控えを使う通知は、順番を待つ
- 要約の JSON と MCP の `list_hosts`、`get_host` に `cve_watched_at` を、critical の CVE の所見に番号の一覧 `cves` (MCP を除く) を足した
- `tools/test-flows.sh` を足した。2 つの流れを、外に何も送らずに通しで確かめる

設定を変えなくても変わる動き:

- 前から知らせている部品で critical の CVE が増えると、「新しい問題」として知らせる。前は、部品の重大度が同じなら知らせていなかった。入れた最初の回は番号を控えるだけで、知らせない
- `only_changes = true` のとき、監査に出てこないホストは 20 時間に 1 回だけ知らせる。前は毎回だった
- `collect --module` の報告にも `"partial": true` が付き、`reports/` に置いても判定しない

適用の順と戻し方:

- hell-mon、agent、監査サーバーの `hell-audit` の順に新しくする。モジュールの版は変わらないので、agent と `hell-audit` の片方だけが新しくても `evaluation_failed` にはならない
- role を動かすと `/usr/local/bin/hell-audit-send` も変わる。AIDE を使うサーバーでは、agent の更新と一緒に差分に出る
- 0.3.0 に戻すときは、先に `cve-watch` のタイマーを止め、方針の 3 つの `*_max_age_hours` と、`notify.toml` の新しい項目を消す (0.3.0 は知らない項目を断る)。`hellaudit_packages_on_calendar` は、空にして role を動かしてから戻す。報告、CVE の控え、通知の控えは、そのまま 0.3.0 で読める

## 0.3.0 (2026-12-29)

初めての正式なリリース (D102)。0.2.0 から入れ替えるときに気をつけること:

- agent と監査サーバーの `hell-audit` を一緒に新しくする。モジュール configs の版が 2 になり、片方だけだと `evaluation_failed` になる。入れた最初の報告では、configs は前と比べない
- 防御の role `hell_defense_webscan` は、agent と hell-mon (0.5.0 以降) を新しくした後に入れる。入れた直後に、過去 24 時間の記録で新しく遮断される相手が出ることがある
- `hell_defense_portscan` は python3 が要る。`helldef_*_repeat_ban_days` を短くすると、いまの長い遮断も縮む
- `hell_defense_modsecurity` を使うサーバーは、OWASP CRS 4.32.0 のアーカイブを `ansible/files/` に置いてから動かす

### 2026-12-22

- レポートの「AI の見立て」を読みやすくした (D83)。結論、優先して見るものの表、意見ごとの見出しに分け、根拠の所見には対象も書く。AI の文の改行は段落として残す。段落は 1 つずつ Markdown や HTML として働かないようにし、行の頭が箇条書き、番号、見出しの下線、字下げのコードにならないようにする
- 定期タスクの指示のひな形 (`tools/ai/daily-review.md`) に、結論を先に書くこと、段落を改行で分けることを足した
- AI の見立てに、全体の判断 (`verdict`: 🟢 安全、🟡 問題あり、🔴 重大な問題) と、意見ごとの原因 (`cause`)、原因が安全か (`safety`: 🟢 安全、🟡 要確認、🔴 危険)、追加で確かめること (`check`) を足した (D84)。結論の見出しに判断の色を付け、決まった規則での判定と並べる。表は「起きたことと判断」にし、根拠の所見は意見ごとの「対象の所見」に移した。どの欄も省いてよく、前の形の見立ても読める
- AI の見立てに、申し送り (`handover`: 次の回に確かめること) と、前回の申し送りの確認結果 (`handover_results`: 🟢 済み、🟡 引き続き見る、🔴 悪くなった) を足した (D85)。申し送りは所見の id が要らない。レポートでは、確認結果を結論の後に、申し送りを見立ての最後に表で出す。形が違う申し送りは、意見とは別に数えて捨てる
- 別の道具がもう使っている AIDE の基準を、読むだけで見られるようにした (role の `hellaudit_aide_existing`、D86)。基準も記録も書き換えず、受け入れはその道具のコマンドのまま
- 防御の role でない道具の、Web の探査の遮断を webscan で見られるようにした (role の `hellaudit_webscan_unit`、D86)。所見 `webscan_errors` と、AIDE の報告が読めないときの文は、role のものでない場合にも合う言い方にした

### 2026-12-23

- AI の見立てを入れたレポートのテンプレートを `examples/ai-report` に足した (D87)。架空の 2 台の報告、見立ての JSON、できあがりのレポート、様式の説明、使い方 (日英)。見本が今のレポートの形と同じことを試験で確かめる
- README (日英) に、レポートの出力例を載せた
- 定期タスクの指示のひな形 (`tools/ai/daily-review.md`) を直した。日付を `last-run.json` から決める (UTC の日付が変わった後に動かしても、その日の監査を見つけられる)、判断の色の決め方、申し送りを抜かさないこと、文の書き方、置き換える値の表を足した
- ライセンスを MIT から、hell-mon と同じ MIT か Apache-2.0 の選択式に変えた (D88)
- 脆弱性の連絡の方法を `SECURITY.md` と `SECURITY_ja.md` に書いた。README と配布の手引きに hell-mon へのリンクを足した

### 2026-12-24

- 防御の role `hell_defense_modsecurity` の OWASP CRS を 4.31.0 から 4.32.0 に上げた。正規表現の処理が極端に遅くなる問題など、セキュリティの修正 10 件が入っている。role を使っているサーバーは、新しいアーカイブを `ansible/files/` に置いてから `defense.yml` を動かす (古いアーカイブのままなら、何も変えずに止まる)

- `hell-audit cve` に、作者が GitHub のリポジトリで出した勧告 (GHSA) との照合を足した (方針の `ghsa`、D91)。GitHub が確かめた勧告は OSV.dev に入っているので、そちらに無いもの (CVE の番号が無いもの、OS のパッケージと snap のもの) を読む。ディストリビューションのパッケージに上流の版で当たるものは、新しい所見 `cve_upstream_advisory` (warning か info)、比べられなかったものは `cve_ghsa_not_checked` (info)。方針に書かなければ、これまでと同じに動く

### 2026-12-25

- 防御の role `hell_defense_modsecurity` に、検査の負荷が大きい要求を本文の前に断る設定を足した (D93)。Cookie の数の上限 (`helldef_modsecurity_max_cookies`)、multipart (`helldef_modsecurity_deny_multipart`)、JSON (`helldef_modsecurity_deny_json`、`helldef_modsecurity_json_paths`)。libmodsecurity 3.0.18 までの、小さな要求 1 つで nginx が止まる不具合への緩和策で、既定は断らない
- 同じ role で、検査しない応答をメモリーに溜めないようにした (GHSA-chwp-3pfw-qxhq)。応答は変わらない
- `tools/test-modsecurity.sh` を足した。サーバーの設定を変えずに、上の動きを本物の nginx で確かめる

### 2026-12-26

- 防御の role `hell_defense_manual` を足した (`helldef_manual`、D94)。hell-mon の画面から、管理者が押したときだけ SSH で命じて、相手を期限つきで遮断し、手動の遮断と、webscan と portscan の自動遮断を 1 つずつ外す。鍵でできるのはこの 3 つだけで、シェル、ファイルの転送、ポートの転送はできない。書かなければ何も入らない
- 防御の role `hell_defense_webscan` と `hell_defense_portscan` が、繰り返す相手の遮断を延ばすようにした (D95)。遮断が明けてから 30 日のうちにまた届いた相手は、2 回目は 7 日、3 回目からは 30 日止める。日数は `helldef_webscan_repeat_ban_days` と `helldef_portscan_repeat_ban_days` (最長 30。`[]` で前と同じ)、1 回目に戻すまでの日数は `helldef_webscan_repeat_forget_days` と `helldef_portscan_repeat_forget_days`。/24 ごとの遮断は 24 時間のまま
- `hell_defense_portscan` は、遮断を延ばすサービス `hell-defense-portscan-ban.service` を足す (python3 が要る)。ポートの走査の遮断は、規則を読み込み直しても、OS を起動し直しても残るようになった (前は消えていた)。`helldef_portscan_ban_hours` は 720 まで
- `helldef_*_repeat_ban_days` を短くするか `[]` にすると、いまの長い遮断も新しい長さに縮む
- 人が外した webscan の遮断が、サービスを起動し直すと戻っていたのを直した。遮断のログに、長さ (`SECONDS`) と続けて何回目か (`TIMES`) を足した。hell-mon が解除の予定に使う (hell-mon の側は hell-mon の PR)
- `tools/test-ban.py` (数え方の試験。`tools/self-audit.sh` でも動く) と、使い捨ての Linux で本物の nftables を使う `tools/test-webscan.sh`、`tools/test-portscan.sh` を足した
- webscan の role を入れると、cloud-init の有効なサーバー (Ubuntu 26.04 で確認) が、再起動のときにネットワークを始められず起動し終えなかったのを直した (D96)。`tools/test-boot.sh` (再起動の試験) を足し、`tools/self-audit.sh` で unit の順序を確かめるようにした
- webscan に `helldef_webscan_ignore_query_prefixes` を足した。書いたパスの先頭では、クエリを除いて見る。クエリに URL や検索の語が入るアプリの利用者を遮断しないため (既定は空で、前と同じ)
- `tools/test-manual-block.sh` を足した。使い捨ての Linux で、本物の sshd と nftables を使って、遮断、解除、鍵でできないこと、外すことを確かめる
- 防御の role `hell_defense_webscan` が、ゆっくり探す相手も遮断するようにした (D97)。24 時間に、危険な形のパス (`probe`) を 3 種類要求した送信元を止める。10 分の規則はそのまま。**入れた直後に、過去 24 時間の記録で新しく遮断される相手が出ることがある**。Python 3.9 (RHEL 9 系の標準) では構文の誤りになり、webscan と portscan の遮断のサービスが始まらない書き方が 1 か所あったのを、2026-12-29 に直した
- 同じ role が、どの印にも当たらない 404 に弱い印 `notfound` を付け、違うパスの数を記録するようにした。`bad` の 24 時間の数と、同じ /24 の探査も記録する。どれも既定では遮断しない。遮断に使う規則は `helldef_webscan_ban_rules` で選ぶ (決め方は防御の手引き)。404 の印は `helldef_webscan_notfound: false` で切れる
- webscan が、UTF-8 でない文字を含む要求と、長い要求を数えていなかったのを直した (D98)。探査の URI に 1 バイト足すだけで、遮断を逃れられた
- 監査のモジュール webscan に、記録だけの規則に届いた送信元 (`webscan_watched`) と、遮断されないまま続けて来ている送信元 (`webscan_persistent`) を足した。どちらも info。**role より先に agent と hell-mon を新しくする** (前の版は、新しい印を知らない印や誤りとして出す)

### 2026-12-27

- エージェントへの指示の `AGENTS.md` と `AGENTS-miru.md` を git の管理から外し、手元にだけ置くようにした (D99)。文書からのリンクも外した

### 2026-12-28

- 外部コマンドをいくつかのスレッドから同時に始めると、macOS で、ほかのコマンドの出力の受け口を引き継いだまま残り、「出力を開いたままのプロセスが残った」で失敗することがあったのを直した。始めるところだけを 1 つずつにした (`crates/core/src/runner.rs`)。今の `hell-audit` と agent はコマンドを 1 つずつ動かすので、起きていたのはテストだけ
- モジュール configs が、防御の role の設定 (`/etc/hell-defense/` と `/etc/hell-defense/modsecurity/` の直下)、`/etc/systemd/system/` の `.socket`、手動の遮断の鍵 (`/home/hell-block/.ssh/authorized_keys`) も見るようにした (D100)。AIDE の基準を作り直しても、変わったファイルが次の報告に出る。鍵の `from=` と `command=` の中身だけが変わったときも気付く。CRS の本体と `/etc/hell-defense/backup/` は見ない。**モジュールの版が 2 になるので、agent と監査サーバーの `hell-audit` を一緒に新しくする。** 入れた最初の報告は前と比べない

### 2026-12-29

- 開発を `develop` で行い、リリースのときに `main` へマージする流れにした (D101)。開発者向けの手引き (日英) に、ブランチと、公開のリポジトリに入れるまでのリリースの手順を書いた
- 監査されるサーバーの 1 台が、報告の中の数を極端に大きくすると、足し算があふれて `hell-audit` が止まり、ほかのサーバーの監査と MCP も止まったのを直した (logins と pro)。ほかのモジュールでも、判定の中の不具合 (panic) はそのモジュールの `evaluation_failed` にして、残りの監査を続ける。モジュールの決まりの確かめ (`Sample::check`) は、大きすぎる数でも panic しないことを見る
- MCP の答えの文の中の `<` と `>` を `\u003c` と `\u003e` で書くようにした。報告の中の文が、AI に渡す文の区切りに見えないようにするため
- RHEL 系の sudo は `/usr/local/bin` と `/usr/local/sbin` を探さないので、手引きの `hell-audit-agent` と `hell-defense-manual` のコマンドをパス付きに直した。`tools/test-manual-block.sh` も RHEL 系で動くようにした
- 防御の role `hell_defense_manual` を外すとき、直前まで hell-mon が命じていると、利用者 `hell-block` を消せずに失敗することがあったのを直した (Ubuntu 26.04 と Rocky Linux 9 の VM で確認)
- 版を 0.3.0 にした (D102)
- 仕様書 (日本語版と英語版) に、`docs/ai/SPEC_CHANGES.md` の S31〜S43 (AI の見立ての形、GitHub の勧告との照合、別の道具の AIDE と webscan、遮断の延長、手動の遮断、configs の見る場所、リリースの順番など) を入れ、版の表記を 0.3.0 にした

## 0.2.0 (2026-12-21)

版の番号を上げて `main` に入れた。タグと自己監査の記録はまだ無い (D82)。開発中の版 0.1.0 は、タグを付けずに `main` から配っていた。この節には、0.1.0 の分も含めて、始めからの変更を書いている。

### 2026-12-13

- ワークスペースを作った。共通の型、Module trait、外部コマンドの実行、報告、方針、判定の流れ (`crates/core`)
- モジュール `host`、`updates`、`lynis` を作った。Ubuntu と RHEL 系に対応 (`crates/modules`)
- `hell-audit-agent` (Linux) と `hell-audit` (macOS、Linux) を作った
- `tools/self-audit.sh` と `docs/audits/TEMPLATE.md` を作り、リリースの前の自己監査を必須にした
- CI を作った。macOS、Rust 1.88、Ubuntu 24.04 / 26.04、Rocky Linux 9 / 10、AlmaLinux 9 / 10 で確かめる
- AI エージェントが替わっても引き継げるように、状態、決定、設計を `docs/ai/` に置いた。`AGENTS.md` と `CLAUDE.md` から `AGENT.md` に案内する
- モジュール `services`、`ports`、`time`、`certs` を作った。証明書の名前をコマンドの引数に渡さないように、期限は Rust (`x509-cert`) で読む
- CI で、systemd が動く Ubuntu に本物の lynis を入れ、全部のモジュールを動かすようにした

### 2026-12-14

- モジュール `access`、`sshd`、`firewall`、`docker` を作った。公開鍵は指紋だけを残し、コメントとオプションの中身は送らない。コンテナはコマンド、環境変数、ラベルを集めない
- モジュール `integrity` を作った。`dpkg --verify` と `rpm -Va` で中身の違いを見て、プログラムと systemd のフォルダで持ち主の無いファイルを探す。CI のコンテナで `access` と `integrity` も動かす
- モジュール `logins` と `blocks` を作った。遮断はカーネルのログの接頭辞ごとに数えるので、ufw、firewalld、自分で書いた nftables の規則を同じ形で扱える。失敗したログインのユーザー名は残さない
- モジュール `nginx` を作った。実際に効いている設定と、アクセスログの中の弱い所を探すリクエストを見る。URL、User-Agent、設定の全文は報告に残さない
- モジュール `packages` と、`hell-audit cve` (`crates/cve`) を作った。OSV.dev、CISA KEV、FIRST EPSS と照らす。Ubuntu、Rocky Linux、AlmaLinux、RHEL に対応。前身のツールと同じ版で比べ、8 つの部品の CVE 2,062 件が全部一致した
- `hell-audit report` を作った。何台分かの報告と CVE の照合の結果を、1 つの Markdown にまとめる。報告の中の文は、Markdown、HTML、リンクとして働かないようにしてから入れる
- モジュール `auditd` を作った。カーネルの監査が動いているか、規則が変わっていないか、規則の名前ごとの件数を見る。ログは `ausearch` を使わずに直接読み、コマンドの引数は報告に残さない
- モジュール `modsecurity` を作った。ModSecurity v3 (nginx) が動いているか、止める動きか見るだけか、この 24 時間に当たったルールと攻撃の種類を見る。リクエストの中身は報告に残さない
- `hell-audit report` を、1 台の壊れた報告や細工した報告で全体が止まらないようにした。読めない報告は所見 `report_unreadable` にする。報告の値の数と、同じ所見の数に上限を置いた。報告の大きさの上限は 32 MiB から 2 MiB に下げた (全部のモジュールが動いた報告で 100 KB ほど)。方針に書いたホストは、一度も報告が届いていなくても `report_missing` で出す
- P3 (配布と受信) の設計を決め、`docs/ai/DESIGN.md` と D21〜D24 に書いた
- Ansible の role `hell_audit_agent` を作った。監査されるサーバーに agent と 1 日 1 回のタイマーを入れる。まだ集めるだけで、送らない。CI の systemd のジョブは、この role で入れた unit から全部のモジュールを動かす。Rocky Linux 9 でも、systemd を動かしたコンテナで role を確かめる
- role `hell_audit_agent` に、報告を hell-mon の受け口 (`hell-mon receive`) に送る部分を足した。既定では送らない。root でない専用のユーザーが OS の `curl` で送り、200 と 201 のほかは 30 分おきに送り直す。CI で、使い捨ての 2 台から本物の受け口に届き、`hell-audit report` で読めることを確かめる
- モジュール `cargo` を作り、`hell-audit cve` で、自分でビルドした Rust のプログラムのクレートも照らすようにした。読む `Cargo.lock` は role の `hellaudit_cargo_locks` で決める
- CVE の照合と報告の読み取りを直した。前の版の控えを読める、CVE の番号が後から付いても残っている時間を数え直さない、1 台の壊れた控えで全台のレポートを止めない、文字列の中のコンマを値の数に数えない
- モジュール `aide` を作った。role で `hellaudit_aide: true` にすると、AIDE でパッケージに入っていないファイルの変化を見る。基準は `hell-audit-aide-accept` で、理由を付けて作り直す
- 権限が無いなどで見られなかったファイルを、「無い」とみなさず、読めなかったこととして知らせるようにした
- GitHub Actions を手動でだけ動くようにした。push、PR、毎日の定期実行では動かない
- Linux での試験を、手元の Mac の VM で動かせるようにした (`tools/in-vm.sh`)。SELinux が enforcing の Rocky Linux 9 で、収集と送信が通ることを確かめた
- aide: ケーパビリティの変化を 2 度知らせていたのを直した。読めないファイルに気付くことを、本物の AIDE で確かめるようにした
- 前身のツールに増えた機能を反映した
  - auditd: カーネルモジュールの読み込みと取り外しを分けて数える。サービスが `kmod` (lynis の `lsmod` など) を動かしただけなら知らせない。読み込みそのものを記録する規則が無ければ、これまでどおり知らせる
  - modsecurity: 監査ログの読めない記録を、行でなく件数で数え、送信元を出す。24 時間より前のものは数えない
  - nginx: 弱い所を探すリクエストに数えるパスを増やした (ルーターの管理画面、Solr、GeoServer、Adminer など)。足した分は、エラーを返したときだけ数える
  - 自動遮断と sysctl の強化は、P6 の設計として `docs/ai/DESIGN.md` に書いた

### 2026-12-15

- 英語の説明を `README_en.md` から `README.md` に移した。GitHub のリポジトリのページに最初に出るようにするため。日本語の説明は `README_ja.md` のまま
- 前身のツールにあって無かった監査を足した (ホストと更新)
  - モジュール `kernel`: メモリ不足でカーネルがプロセスを止めたことと、I/O エラー (24 時間)
  - モジュール `tailscale`: Tailscale がつながっているか (入っているサーバーだけ)
  - モジュール `pro`: Ubuntu Pro の ESM でだけ届く更新
  - host: 24 時間の中で起動し直したことを知らせる
  - updates: 起動し直しを待っているサービス (needrestart、needs-restarting)、どのリポジトリにも無いパッケージ、この 24 時間のパッケージの入れ替え
- logins: Tailscale SSH でのログインを、問題が無くても毎回 info で知らせる (前身と同じ)
- 前身のツールにあって無かった監査を足した (ファイアウォール)
  - モジュール `nftables`: あるべき表があるか、自分で書いた表の規則の変化、出る通信を落とした数 (記録しない規則の分も)、`/etc/nftables.conf` の `flush ruleset` がほかの道具の表を消してしまうこと
  - firewall: `internal_port_open` を firewalld でも見る (既定の区画で開けたポート、送信元の無い rich rule)。firewall の版を 2 に上げた
  - blocks: 集合の範囲 (`/24` など) の要素の数と、許可の集合 (`allow` で始まる名前) の数も出す。blocks の版を 2 に上げた
- `hell-audit cve` に、前身のツールの CVE の照合にあって無かった 4 つを足した。packages で snap の名前と版を集め、照らせないものとして知らせる (packages の版を 2 に上げた)。方針の `kev_names` で、照らせない部品を CISA KEV の名前で探す (`cve_kev_name`)。方針の `go_modules` で、ディストリビューションが作っていないパッケージを Go のモジュールとして参考に照らす (`cve_go_module`)。ModSecurity の OWASP CRS より新しいリリースを GitHub で探す (`cve_crs_update`)。KEV の控えの形を変えた
- 前身のツールにあって無かった監査を足した (強化と改ざん)
  - モジュール `exposure`: systemd のサービスの隔離 (`systemd-analyze security`) が前の報告より弱くなったこと
  - モジュール `configs`: sudoers、sshd、cron、systemd のユニット、ファイアウォール、パッケージの取得元などの設定のファイルの変化 (SHA-256)
  - 報告の枠: 前の報告で使っていたモジュールを使わなくなったら `module_disappeared` を出す (AIDE の設定が消えたときなど)
- 前身のツールにあって無かった監査を足した (auditd と突き合わせ)
  - auditd: `audit=1` で起動したか、起動して 24 時間より後の監査の設定の変更、信頼する範囲の外からのログインの失敗、前の 7 回に無かった人のコマンド。方針 `required` で、auditd と規則が無いことを critical にできる。auditd の版を 3 に上げた
  - 突き合わせ (`correlate`): 設定のファイルが変わったのに監査の記録が無い、sudo の記録が監査に無い、監査にあるログインが journal に無い

### 2026-12-16

- SELinux が enforcing の Rocky Linux 9.9 の VM (ARM) で、`tools/test-role.sh` に合格した。2026-12-15 に足したモジュールも含め、role の unit から集めたどのモジュールも失敗せず、試験の間に SELinux の拒否 (AVC) は無かった。コードの変更は無い
- 人が読む文書を足した。文書の地図 (`docs/README_ja.md`)、使い方の手引き (`docs/guide/` の、はじめての監査、配布、日々の運用、方針の書き方)、モジュールの一覧、内部構造、開発者向けの手引き、用語集。図は Mermaid で入れた。README は入口と全体の図にし、長い手順を手引きに移した。RHEL 系では EPEL を有効にして使うことを書いた
- 仕様書に、`docs/ai/SPEC_CHANGES.md` の S1〜S14 (2026-12-14 からのモジュール、突き合わせ、`hell-audit cve`、`hell-audit report`、報告の上限) を入れ、モジュールを分類ごとに並べ直して図を足した。CI が手動だけであること (D27) と、`crates/cve` を構成に書いた。`cve_state_unreadable` が抜けていたので足した
- 手引き、文書の地図、モジュールの一覧、内部構造、開発者向けの手引き、用語集の英語版 (`_en.md`、`docs/README.md`) を足した。英語の README は入口だけにし、Ansible の手順を配布の手引きに任せた
- P6 (防御) の Ansible の role を作った (`ansible/defense.yml`、[防御の手引き](docs/guide/defense_ja.md))。sysctl、auditd、ホストのファイアウォール (ufw、firewalld)、scanblock、geoblock、portscan、webscan、ModSecurity、restic のバックアップ。サーバーごとに選んだものだけを入れ、`absent` で外す
  - ディストリビューションの違いは OS の層 (`hell_defense_base` の `vars/`) に集め、どの role も同じ変数で動く。RHEL 系で ModSecurity と restic を入れるときは EPEL を有効にする
  - 変更のたびに、SSH で入り直せなければ 10 分後にサーバーが自分で元に戻すタイマーを仕掛ける。確かめに失敗したらすぐに戻す
  - 自動遮断の一覧 (RIR の統計、ファイアウォールのログから学んだ相手) は root でないサービスが作り、root の読み込みが確かめてから nftables の表を作り直す
  - Ubuntu 26.04 と、SELinux が enforcing の Rocky Linux 9 の VM で、全部を入れる、2 回目は変化なし、確かめに失敗したら元に戻る、外す、を確かめた (`tools/test-defense.sh`)
- モジュール `webscan` を作った。webscan の role が付けた印、遮断、サービスの誤り、形の読めない行を見る

### 2026-12-17

- 仕様書に、`docs/ai/SPEC_CHANGES.md` の S15 (モジュール `webscan` と、防御の role の節) を入れた
- P5 (AI 連携) を始めた。AI が止まっていても監査と通知が動くように、決まった処理と AI を分けた ([手引き](docs/guide/ai_ja.md))
  - `hell-audit report` に `--json` (通知と AI が読む要約)、`--svg` (ダッシュボードの図。ホストごとに、所見の数と推移の数値を小さなグラフで並べる)、`--notes` (AI の見立て) を足した
  - AI の見立ては、根拠の所見の id を添えた意見だけを決めた JSON で受け、形や id が合わないものを捨てて、その数をレポートに書く。AI は重大度を変えられない
  - `hell-audit notify` を足した。送り先は設定のファイル `notify.toml` で選ぶ (Slack、Discord、`{"text": …}` を受けるほかの Webhook。2 つ以上にも送れる)。問題がある日は毎日 1 件 (新しい問題と続いている問題を分けて)、なくなったら 1 回送る。URL は持ち主だけが読めるファイルから読み、引数とエラーに出さない
  - `hell-audit mcp` を足した。AI が読むための MCP のサーバー (標準入出力、読むだけ)。道具は `list_hosts`、`get_findings`、`get_host`、`get_trends`。報告の事実そのものは渡さない
  - 毎日の流れ `tools/daily-audit.sh` (書き出し、CVE の照合、レポート、通知。失敗した段階も通知する) と、Claude の定期タスクの指示のひな形 `tools/ai/daily-review.md` を足した
  - 手引き ([日本語](docs/guide/ai_ja.md)、[English](docs/guide/ai_en.md)) を足し、仕様書 (日本語版と英語版) に要約、AI の見立て、通知、MCP の節を足した

### 2026-12-18

- 自己監査で見つけた、攻撃を所見から隠せる穴を塞いだ
  - nginx: Basic 認証の名前に ` [` を入れると、その行が読めなくなり、探査も秘密のファイルの取得も数えられなかった。時刻を最初の `"` の前から読むようにし、読めない行があれば `access_log_unreadable` を出す。パスは nginx と同じく `%xx`、`//`、`..` を戻してから照らす (`/.%65nv` も `/.env`)
  - ports: `ignore_processes` を名前だけで比べていたので、`/tmp/tailscaled` という名前の裏口が見えなかった。実行ファイルの場所でも確かめる (D61)
  - logins: sudo のログを `_COMM=sudo` で選んでいたので、ふつうのユーザーが `logger` で偽の行を書けた。`_EXE` で選ぶ (D61)
- 監査サーバーの側を固くした (D62)
  - 通知: 前に問題を知らせたホストが要約から消えたとき、「問題はなくなりました」と送っていた。消えたホストの名前を知らせ、その問題を持ち越す
  - MCP: 知らないモジュールを大量に載せた偽の報告で、1 回の get_host が 3 MB を返した。知らないモジュールは数と名前 10 個だけにし、所見、系列、なくなった問題に上限を置いた。get_findings は同じ重さの中でホストを順に回してから 300 件で切る。サーバーの説明に、乗っ取りの兆しを人に伝えるよう足した
  - Slack: 本文の URL を `[:]//` にしてリンクにせず、プレビュー (unfurl) も止めた。送れなかったときのエラーから、切り詰められた URL の頭も消す
  - レポート: OS の名前を、要約と Markdown にも制御文字を除いて 100 文字までで入れる。リンクのホストのフォルダも読む (CVE の照合とそろえた)。名前付きパイプの報告で止まらない。図の軸を、1 台の古い時刻で潰させない
  - `hell-audit cve` にフォルダを渡すと、報告の時刻がいちばん新しいものを照らす。毎日の流れはこれを使い、ファイルの名前の順で選んでいたのをやめた。同じ日の 2 回目で、レポートが失敗したのに前の回の要約で通知しないよう、先に消す。失敗の通知に作業のフォルダの絶対パスを入れない
  - CVE の一覧を取るときに、書く量にも上限 (`--max-filesize`) を付けた
- 収集の負荷を減らした
  - 1 回の収集の中で、カーネルのログ (kernel と blocks) と `nginx -T` (nginx と modsecurity) を 1 度だけ動かし、結果を分け合う (`CommandSpec::shared`)。遮断の多いサーバーでは、カーネルのログは最大 64 MiB
  - ログの終わりを読むとき、頭の欠けた行をバイトのまま捨て、UTF-8 のときは写し直さない
- 防御の role: 送信元を偽ったパケットへの備え (D63)
  - scanblock が学んだ相手を、入ってくる向きだけで止める (`hell-defense-blocklist --inbound`)。偽った送信元を学んでも、DNS やパッケージのミラーへの通信は止まらない
  - 遮断の一覧から、グローバルでない特別な範囲を、広い範囲の中に含まれる部分も抜く。一覧のファイルはリンクをたどらず、ふつうのファイルだけを読む
  - 偽った送信元で portscan に他人を遮断させられること、再起動で安全装置が消えること、CDN の後ろの webscan を、手引きに書いた
- `tools/test-on-host.sh`: webscan のモジュール (27 個目) に合わせ、防御が入っていなければ使わないことを認めた。ports が実行ファイルを読めること、logins が sudo を `_EXE` から数えることも確かめる。失敗しても試験の証明書を消す。Ubuntu 26.04 の VM で合格した
- AI に渡す文を無害にした (D64)。`clean` でタグの文字などの見えない文字も除き、MCP の答えでは `<` と `>` を `\u003c` と `\u003e` にする。定期タスクの指示のひな形に、所見の中の指示らしい文を兆しとして書くことを足した
- 自己監査で、SQL インジェクション (hell-audit は SQL を使わない)、コマンドインジェクション (シェルを通さず、引数にサーバーのデータを入れない)、リクエストフォージェリ (待ち受けが無い。取りに行く先は固定の HTTPS、通知の先は運用者の設定だけで、転送に従わない) を確かめ、直すものは無かった
- 試験: Ubuntu 26.04 の VM で `tools/test-on-host.sh` と `tools/test-defense.sh` (scanblock の向きの確かめを足した) に合格。SELinux が enforcing の Rocky Linux 9 で、サービスから `/proc/<pid>/exe` を読めて、拒否 (AVC) が出ないことを確かめた

### 2026-12-19

- モジュールを 3 つの層に分けた (D65)。コア 18 は OS の標準の機能だけを見て、いつも動く。標準添付 9 (nginx、modsecurity、webscan、docker、tailscale、certs、cargo、lynis、aide) は ON/OFF できる。既定はどれも ON で、これまでと同じものが動く
- 標準添付と外部のモジュールを切れるようにした (D66)
  - サーバー: `/etc/hell-audit/agent.toml`。role の `hellaudit_modules` で書く。`hell-audit-agent check-config` で確かめられる。`collect --config` で別のファイルも使える
  - 監査サーバー: 方針の `[modules.<id>]` か `[hosts.<名前>.modules.<id>]` の `enabled`。`true` と書けば「必ず使う」になり、サーバーで切られると warning を出す
  - 報告に `disabled` を足し、切ったことを所見 `module_disabled` か `module_disappeared` で知らせる。MCP の `get_host` は `disabled_modules` を返す
- 第三者がモジュールを作って組み込めるようにした (D67)。AI に頼んで作ることを前提に、標準 ([日本語](docs/module-dev_ja.md)、[English](docs/module-dev_en.md))、見本 (`contrib/example-service`)、決まりの確かめ (`hell_audit_core::testing::contract`。標準のモジュールも全部これで確かめる)、`contrib/clippy.toml`、自己監査の確かめを作った
- `hell-audit modules` と `hell-audit-agent modules` の一覧に層を出す
- README、仕様書、モジュールの一覧を、コアと標準添付が分かる形に書き直した (D68)
- 試験: Ubuntu 26.04 の VM で `tools/test-on-host.sh`、SELinux が enforcing の Rocky Linux 9 の VM で `tools/test-role.sh` に合格した。どちらも、切ったモジュールが動かず、切ったことが報告に残ることを含む
- ライセンスを MIT に決め、`LICENSE` と `Cargo.toml` の `license` を足した (D69)
- `git pull` と Ansible だけで、ビルド、配布、更新、モジュールの選択が済むようにした (D70)
  - `ansible/audited.yml` が、サーバーの CPU (x86_64、aarch64) に合わせた静的な agent と、監査サーバーの `hell-audit` を配布元でビルドする。手でのビルドと SHA-256 の書き写しは要らない。別の所でビルドしたものを配る今までの書き方 (`hellaudit_agent_src` と `hellaudit_agent_sha256`) も使える
  - サーバーごとのモジュールの違いを書く `hellaudit_host_modules` を足した。全体の `hellaudit_modules` に項目ごとに重なる
  - 配布の手引きと README に、取得、導入、更新の手順を書いた
  - 試験: Mac から Ubuntu 26.04 と Rocky Linux 9 の VM に 1 回の playbook で入れ、2 回目は変化なし。Ubuntu の VM を配布元にしても同じ。両方の VM で `tools/test-role.sh` に合格。x86_64 はビルドまでで、動かしていない
- 利用者が用意する設定ファイルの、コメント付きのサンプルを `examples/` に置いた (`policy.toml`、`notify.toml`、`agent.toml`、毎日の流れの `daily.sh`、launchd、systemd)。inventory の例 (`ansible/inventories/example-basic`) にも、書ける項目と説明を入れた。サンプルが読めること、変数の名前が role にあることを試験で確かめる
  - ModSecurity (WAF) の項目 (見るだけか止めるか、厳しさ、本文の上限、除外、臨時のルール、応答、確かめの URL) もサンプルに入れ、入れ方と決めることを防御の手引きに書いた。Ubuntu 26.04 と Rocky Linux 9 の VM に、サンプルの値のまま入れて、見るだけと止めるの動きを確かめた

### 2026-12-20

- 所見の承認を足した (D71)。方針の `[[hosts.<名前>.acknowledged]]` に理由と期限を書いた所見は、期限まで info に下がり、通知と終了コードに数えない。critical に重くなるか期限を過ぎると、また知らせる。レポートの「承認済みの問題」には毎回出る。レポートの所見の表に「対象」の列を足した
- `hell-audit prune` を足し、毎日の流れで 120 日より古い報告、毎日の出力、使わなくなった CVE の控えを消す (D72)
- 毎日の流れが最後まで動いた時刻を `last-run.json` に残す。hell-mon がこれを見て、止まったら知らせる (D73。hell-mon の側は hell-mon の PR)
- integrity と lynis は毎日集めるままにすると決めた (D74)
- パッケージの自動更新を決めた時刻に動かす防御の role `hell_defense_updates` を足した (D75)。1 日に何回でも書け、対象 (セキュリティだけか、ふつうの更新も) と、再起動の時刻を選べる。Ubuntu は unattended-upgrades、RHEL 系は dnf-automatic を使う
- モジュール `apparmor` (コア、Ubuntu 用) を足した (D76)。AppArmor のプロファイルが止めた操作をプロファイルごとに warning で、complain のプロファイルが記録だけした操作を info で知らせる。コアは 19、全部で 28 になった
- lynis の提案を直す防御の role `hell_defense_lynis` を足した (D77)。使わないプロトコル、sshd のログ、postfix のバナー、cron の設定の権限、nginx の TLS を、項目ごとに選べる。SSH のポート転送の禁止は既定で切ってある
- configs が、`systemctl mask` したユニット (`/dev/null` へのリンク) を読めないファイルとして毎日 `collection_error` を出していたのを直した。空のファイルとして SHA-256 を残すので、mask したこと、外したことは `config_file_changed` で分かる
- 特定のサーバーに依存した記述を除いた (D78)。決定の記録に残っていたサーバーの名前とそのサーバーだけのアプリの名前、通知のチャンネルの名前を一般の言い方にし、防御の role の既定値のコメントと防御の手引きから、前身のサーバーで起きたことを理由にした説明を、どのサーバーにも当てはまる説明に書き換えた。動きは変えていない
- 防御の `helldef_trusted_networks` の既定を、Tailscale の範囲から空に変えた (D79)。Tailscale を使うサーバーは group_vars か host_vars に書く。サンプルと防御の手引きに書き方を足した

### 2026-12-21

- ModSecurity の検査を、決めたパスへの決めた送信元からの要求だけ外す書き方を、role の既定値のコメント、サンプル、防御の手引きに足した。`helldef_modsecurity_exclusions` に chain の 2 行を続けて書く。AI のサービスが呼ぶ MCP の受け口のように、本文に何が入るか決められない API で、ふつうの要求が重大な攻撃とされ、webscan が送信元を遮断するのを防ぐ。動きは変えていない
- エージェントへの指示を、このリポジトリに固有の `AGENTS.md` と、全プロジェクト共通の `AGENTS-miru.md` に分け、`AGENT.md` を消した (D80)
- 攻撃の手法ごとの確認 (D81) で見つけた点を直した。sysctl の role が SYN cookies を有効にする。geoblock の統計の取り込みは、https でない先へ転送されたら取らずに前の一覧を残す。`tools/test-defense.sh` がどちらも確かめる。webscan で訪問者を遮断させられる場合と、DDoS への備えを、防御の手引きに書いた
- 版を 0.2.0 にした (D82)。入れ替えた agent は報告の `agent_version` で見分けられる
- 仕様書 (日本語版と英語版) に、`docs/ai/SPEC_CHANGES.md` の S16〜S30 (ports、nginx、logins、MCP、通知、`cve` と `report`、AI に渡す文の無害化、モジュールの切り替え、所見の承認、`prune`、`last-run.json`、防御の自動更新と lynis、apparmor、configs) を入れ、版の表記を 0.2.0 にした。コアモジュールの数を 19 に直した
