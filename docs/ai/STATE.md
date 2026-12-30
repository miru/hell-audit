# 今の状態

> 書き方: この文書は「今」だけを書き、古くなった行は消す。経過は `changelog.md` に書く。
> 直していない弱点と、実際のサーバーへの反映の進み具合は書かない (D103)。
> `状態` は `済` `作業中` `未着手` `止まっている` のどれか。id は変えず、使い回さない。

- 更新日: 2026-12-30
- ブランチ: 開発は `develop`、`main` はリリースだけ (D101)。どちらもこの公開のリポジトリにある (D103)
- 版: 0.3.0 (初めての正式なリリース、D102。自己監査の記録は `docs/audits/v0.3.0.md`)
- 仕様書: `SPEC_CHANGES.md` の S43 まで入れた (2026-12-29)。S44〜S50 (D104、D105) が、ユーザーの確認を待っている
- 前身のツールから反映した版: 収集スクリプト 1.22.0 まで (2026-12-20)。1.22.0 の AppArmor の件数は、モジュール apparmor にした (D76)。前身の lynis の対処 (2026-12-18〜20) は、防御の role `hell_defense_lynis` にした (D77)。2026-12-21 の ModSecurity の除外 (決めた送信元からの MCP の要求だけ検査しない) は、`helldef_modsecurity_exclusions` の書き方としてサンプルと防御の手引きに入れた。2026-12-15 に、この版の監査の項目のうち hell に無かったもの (ホストと更新、ファイアウォール、auditd と突き合わせ、強化と改ざん、CVE) を足した。次に見るときは、前身の変更の記録をこの版の後から読む
- 今の段階: P3、P5、P6

## 段階

| id | 内容 | 状態 | 終わったと言える条件 |
| --- | --- | --- | --- |
| P1 | 土台: 共通の型、trait、コマンドの実行、最初の 3 モジュール、CI、自己監査 | 済 | CI が Ubuntu と RHEL 系のコンテナで通り、PR がマージされている |
| P2 | 監査の移植: 残りのモジュール、CVE の照合、レポート | 作業中 | 保存した出力で、前身のツールと所見が一致する |
| P3 | 配布と受信: Ansible の role、hell-mon の受け口 (画面は受け口ができた後) | 作業中 | 2 台以上の報告が監査サーバーに届く |
| P4 | 並行稼働: 実際のサーバーで前身のツールと 1〜2 週間並べる (2026-12-20 に 1 台で始めた) | 作業中 | 所見の差を説明でき、ユーザーが切り替えを承認している |
| P5 | AI 連携: MCP、日次監査の指示、複数台の横断の分析、通知、ダッシュボード | 作業中 | AI が止まっていても監査と通知が動く |
| P6 | 防御の移植: ファイアウォール、自動遮断、WAF、改ざん検知などの role | 作業中 | ホストごとに明示したときだけ動き、自動で元に戻せる |

## 次にすること

1. P3。設計は `DESIGN.md` の「agent を配る role」と「hell-mon の受け口」、D21〜D24。role は集めるところと送るところまである。hell-mon の受け口は hell-mon の PR にある。CI の `delivery` が、使い捨ての 2 台 (Rocky Linux 9、Ubuntu 24.04) から本物の受け口に送って通す。SELinux が enforcing の VM からも届いた。残りは、受け口のマージ
2. P6。防御の role (`ansible/defense.yml`、DESIGN の「防御」、D46〜D52) と webscan のモジュールは、Lima の VM (ARM の Ubuntu 26.04 と、SELinux が enforcing の Rocky Linux 9) で、全部を一緒に入れる、2 回目は変化なし、外す、確かめに失敗したら元に戻る、を通した (2026-12-16)。残りは、実際のサーバーでの並行稼働 (P4 と一緒に。前身の同じ部品を止めてから入れる)。パッケージの自動更新の時刻を決める role `hell_defense_updates` を足した (2026-12-20、D75)。lynis の提案を直す role `hell_defense_lynis` を足した (2026-12-20、D77)。OWASP CRS を 4.32.0 に上げ、実際のサーバーの前身の ModSecurity (CRS 4.31.0) と同じ設定から role に移す、2 回目は変化なし、前身に戻す、を Ubuntu 26.04 の VM で通した (2026-12-24、D90)。実際のサーバーは 2026-12-24 に運用する人が移した。libmodsecurity の直っていない不具合への緩和策を role に足し、実際のサーバーと同じ値で、前の role からの適用、2 回目は変化なし、元に戻す、を同じ VM で通した (2026-12-25、D93)。実際のサーバーへの適用は運用する人が行う

3. P5。設計は DESIGN の「AI 連携 (P5)」と D54〜D60。通知 (`hell-audit notify`)、MCP (`hell-audit mcp`)、AI の見立ての取り込み (`report --notes`)、要約 (`report --json`)、ダッシュボードの図 (`report --svg`)、毎日の流れ (`tools/daily-audit.sh`)、定期タスクの指示のひな形 (`tools/ai/daily-review.md`) を作り、手元の試験に合格した (2026-12-17)。残りは、試験の送り先 (Slack の監視用のチャンネルの Incoming Webhook) を用意して本物に送ること、実際の監査サーバーで毎日の流れと定期タスクを動かすこと (P4 と一緒に) 2026-12-22 に、監査サーバーの Claude Code に MCP を登録し、定期タスクで見立てを書かせた (1 台)。読みにくかったので、見立ての組み立てを直した (D83)

4. 品質の向上 (2026-12-18、移行の前の待ち時間)。自己監査で見つけた穴を塞いだ: 所見から攻撃を隠せる穴 (nginx のログの読み方、ports の名前だけの除外、sudo の偽の記録。D61)、監査サーバーの側 (MCP の答えの量と公平さ、消えたホストを直ったと言わない通知、Slack の URL、FIFO と symlink、D62)、収集の負荷 (同じコマンドを 1 回だけ)、防御の role (偽った送信元で外への通信を止めさせない、遮断の一覧を固くする、D63)、AI に渡す文の無害化 (D64)。Ubuntu 26.04 の VM で `tools/test-on-host.sh` に合格。ユーザーが決めた 4 点を入れた (2026-12-20): 所見の承認 (D71)、120 日より古いファイルの片付け (D72)、毎日の流れが止まったことを hell-mon が知らせる (D73。hell-mon の側は hell-mon の PR)、integrity と lynis は毎日のまま (D74)

5. モジュールの層 (2026-12-19、D65〜D68)。コア 18 (2026-12-20 に apparmor を足して 19)、標準添付 9、外部 (第三者) に分け、標準添付と外部を ON/OFF できるようにした。第三者向けの標準 (`docs/module-dev_ja.md`)、見本 (`contrib/example-service`)、決まりの確かめを作った。Mac の全試験、Ubuntu 26.04 の VM の `tools/test-on-host.sh`、SELinux が enforcing の Rocky Linux 9 の VM の `tools/test-role.sh` に合格した (どちらも ARM)。残りは、実際に AI に外部モジュールを 1 つ作らせて、標準だけで足りるかを見ること。ライセンスは MIT か Apache-2.0 の選択式 (D88)

6. 配布の流れ (2026-12-19、D70)。`git pull` と `ansible/audited.yml` だけで、CPU ごとのビルド、配布、更新、サーバーごとのモジュールの選択が済む。ARM の VM 2 台 (Ubuntu 26.04、Rocky Linux 9) に、Mac と Linux の配布元から入れて確かめた。残りは、x86_64 のサーバーに入れて動かすこと (ビルドまでは確かめた)
   設定ファイルのサンプルは `examples/` と `ansible/inventories/example-basic`。設定の項目を足したら、サンプルにも足す (`cargo test` と `tools/test-on-host.sh` が、読めることを確かめる)

7. 攻撃の手法ごとの確認 (2026-12-21、D81)。`AGENTS-miru.md` の脆弱性の一覧に沿って確かめ、SYN cookies と geoblock の転送を直した。残りは、防御の role を入れ直して実際のサーバーに反映すること

8. 版 0.2.0 (2026-12-21、D82)。実際のサーバーの agent を 0.2.0 に入れ替えるのは、運用する人が `audited.yml` で行う。正式なリリースは 0.3.0 で行った (D102)

9. 前身などの別の道具が動かしている AIDE の基準と webscan の遮断を、読むだけで見られるようにした (2026-12-22、D86)。残りは、並行稼働のサーバーに入れて、レポートに両方の結果が出ることを確かめること

10. AI の見立てを入れたレポートの見本と使い方を `examples/ai-report` に置き、README に出力例を載せた (2026-12-23、D87)。残りは、この経緯を知らない人か AI が、手順だけを読んで自分の環境で作れるかを見ること

11. 作者が GitHub で出した勧告 (GHSA) と照らせるようにした (2026-12-24、D91)。本物の GitHub の一覧で、実際の書き方の範囲を読めることを確かめた。監査サーバーの `hell-audit` を作り直し、方針に `ghsa` を書いた (2026-12-24、ユーザーが承認)。残りは、毎日の流れの次の回で、レポートに所見が出ることを確かめること

12. 持ち主の無いファイルを、方針にパスを書いて 1 つずつ外せるようにした (2026-12-24、D92)。方針には `expected_unowned` を書いた。監査サーバーの `hell-audit` を作り直し、監査データの写しで、この所見だけが消えることを確かめた (2026-12-25、ユーザーが承認)。残りは、毎日の流れの次の回のレポートで確かめること

13. hell-mon の画面から手動で遮断し、解除するための role `hell_defense_manual` を足した (2026-12-26、D94)。Ubuntu 24.04 と 26.04 のコンテナ (本物の systemd、sshd、nftables) で `tools/test-manual-block.sh` に合格し、hell-mon の画面から SSH を通して遮断と解除が効くことも確かめた。hell-mon の側は hell-mon の PR。残りは、運用する人が鍵を作り、実際のサーバーに入れること

14. webscan と portscan の role が、繰り返す相手の遮断を、設定した日数 (既定 7 日、30 日) に延ばすようにした (2026-12-26、D95)。Ubuntu 24.04 のコンテナ (本物の systemd、nginx、nftables、カーネルのログ) で `tools/test-webscan.sh` と `tools/test-portscan.sh` に合格。hell-mon の側 (解除の予定) は hell-mon の PR。前身の webscan と portscan を使っているサーバーでは、この role に移すまで効かない
15. webscan の role を入れると、cloud-init のある Ubuntu 26.04 が再起動でネットワークを始められなかったのを直し、クエリを見ないパスを選べるようにした (2026-12-26、D96)。Ubuntu 26.04 と 24.04 のコンテナの再起動 (`tools/test-boot.sh`) に合格。Ubuntu 26.04 と Rocky Linux 9.9 の VM の再起動でも、起動し終えて遮断が戻ることを確かめた (2026-12-29)。geoblock は unit の形だけを確かめた
16. webscan が、ゆっくり探す相手 (24 時間に危険な形のパスを 3 つ) を遮断し、404 とほかの長い時間の規則を記録するようにした (2026-12-26、D97)。探査の URI に UTF-8 でない文字や長いクエリを足すと数えられなかったのも直した (D98)。Ubuntu 26.04 のコンテナで `tools/test-webscan.sh`、26.04 と 24.04 で `tools/test-boot.sh` に合格。hell-mon の側は hell-mon の PR。残りは、実際のサーバーに入れて 14 日の記録を見て、`notfound` などを遮断に使うか、しきい値をいくつにするかを決めること (手引きの「記録だけの規則を、遮断に使うかの決め方」)

17. configs で、防御の role の設定 (`/etc/hell-defense/`) と手動の遮断の鍵を見るようにした (2026-12-28、D100)。決めた出力の試験だけで、実際のサーバーでは動かしていない。残りは、agent と監査サーバーの `hell-audit` を一緒に新しくして、報告に出ることを確かめること

前身との差を埋めた分 (2026-12-15、kernel、tailscale、pro、nftables、exposure、configs、突き合わせ、auditd の版 3 など) は、Ubuntu 26.04 の VM で `tools/test-on-host.sh` に、SELinux が enforcing の Rocky Linux 9 の VM で `tools/test-role.sh` に合格した (2026-12-16)。Rocky では、role の unit から集めたどのモジュールも失敗せず、試験の間に SELinux の拒否 (AVC) は 1 件も無かった

GitHub Actions は手動でだけ動かす (D27)。代わりに、手元の Mac の Lima の VM (ARM の Ubuntu 26.04 と、SELinux が enforcing の Rocky Linux 9) で、`role-rhel`、`systemd`、`delivery` と同じ試験に合格した。

## 確かめ方

| すること | コマンド |
| --- | --- |
| 全部の確かめ | `tools/self-audit.sh` (cargo-deny が要る) |
| systemd と lynis を含む確かめ (使い捨ての Linux で、root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-on-host.sh <実行ファイルのフォルダ>` (jq、openssl、lynis、sshd、ufw、nftables、nginx、libnginx-mod-http-modsecurity、auditd、ansible-core、curl、動いている Docker が要る) |
| role の確かめ (使い捨ての Linux で、root。上の確かめの中でも動く) | `HELL_AUDIT_DISPOSABLE=1 tools/test-role.sh <実行ファイルのフォルダ> <報告を置く先>` (ansible-core が要る) |
| 防御の role の確かめ (使い捨ての Linux で、sudo。ファイアウォールを有効にし、RIR の統計を取りに行く) | `HELL_AUDIT_DISPOSABLE=1 tools/test-defense.sh [CRS のアーカイブ]` (ansible-core、nftables が要る。nginx があれば webscan、CRS のアーカイブも渡せば ModSecurity も試す) |
| 手動の遮断と解除の role の確かめ (使い捨ての Linux で、root。遮断の表を入れ、利用者と鍵を作り、sshd に入る) | `HELL_AUDIT_DISPOSABLE=1 tools/test-manual-block.sh [block\|release\|key\|remove]...` (ansible-core、nftables、動いている sshd、python3、iproute2 が要る。部分を書かなければ全部。Docker の中なら、systemd が動く特権つきのコンテナで) |
| webscan と portscan の遮断の数え方の確かめ (どこでも。自己監査でも動く) | `tools/test-ban.py` |
| webscan の role の確かめ (使い捨ての Linux で、root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-webscan.sh` (ansible-core、nginx、nftables、python3、iproute2、curl が要る) |
| portscan の role の確かめ (使い捨ての Linux で、root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-portscan.sh` (ansible-core、nftables、python3、iproute2 が要る) |
| role を入れたサーバーの再起動の確かめ | `tools/test-boot.sh [イメージ]` (docker が要る) |
| ModSecurity の設定のひな形の確かめ (Debian 系。sudo は要らず、サーバーの設定も変えない) | `tools/test-modsecurity.sh <CRS のアーカイブ>` (nginx、libnginx-mod-http-modsecurity、ansible-core、python3 が要る) |
| RHEL 系の systemd での確かめ | `tools/test-role-in-container.sh <イメージ> <実行ファイルのフォルダ>` (Docker と jq が要る) |
| 毎日の流れと短い間隔の流れの通し (Linux) | `tools/test-flows.sh <hell-audit の実行ファイル>` (python3 と `unshare` が要る。外には何も送らない) |
| 2 台から hell-mon に届くかの確かめ (使い捨ての Linux で、sudo) | `HELL_AUDIT_DISPOSABLE=1 tools/test-delivery.sh <静的な実行ファイルのフォルダ> <hell-mon のリポジトリ>` (Docker、ansible-core、jq、hell-mon をビルドする道具が要る)。CI が使う hell-mon の版は `ci.yml` の `ref` に固定してある |
| ディストリビューションでの確かめ | `tools/test-in-container.sh <イメージ> <実行ファイルのフォルダ>` (Docker と jq が要る) |
| 上の Linux での確かめを、手元の Mac で | `tools/in-vm.sh hell-audit '<上のコマンド>'`。VM は `limactl start --tty=false --name=hell-audit --plain --cpus=6 --memory=6 --disk=40 template:ubuntu-26.04` で作り、上の各行に要るものと、rustup、nodejs、npm、acl を入れる。SELinux の確かめは `template:rocky-9` の VM で `tools/test-role.sh`。ビルドの target は `aarch64-unknown-linux-musl` |
| リリースしてよいか | `tools/self-audit.sh --release vX.Y.Z` |
