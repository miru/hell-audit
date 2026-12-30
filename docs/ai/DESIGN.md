# 設計

> 書き方: まだ作っていない部分も含む、目指す形を書く。作り終えた部分の細かい仕様は `docs/SPEC_ja.md` が正しい。
> 設計を変えたら、ここを書き換え、理由を `DECISIONS.md` に足す。

## データの流れ

```text
監査されるサーバー (Ubuntu、RHEL 系)          監査サーバー (macOS、Linux)
  OSS と OS の情報
    -> hell-audit-agent (root、読むだけ)
    -> 送信の unit (root でない)   --HTTPS-->  hell-mon receive -> 保存
  rsyslog                          --syslog->  rsyslog の受け口 -> hell-mon
                                               hell-mon <-> hell-audit (判定、CVE の照合、レポート、通知、MCP)
  <--------------- Ansible (配布と設定) -----  ansible/
                                               AI (Claude) --MCP、読み取りだけ--> hell-mon、hell-audit
```

| 部品 | 状態 | 役割 |
| --- | --- | --- |
| `hell-audit-agent` | ある | 事実を JSON に書く。待ち受けも通信もしない。Ansible の role が入れる systemd のタイマーで、1 日 1 回動かす |
| 送信の unit | ある (既定では入れない) | root でない別のユーザーで、書かれた JSON を送るだけ。SSH で取りに行く方式も予備に残す |
| `hell-audit` | 判定、CVE の照合、レポート、通知 (Slack、Discord、Webhook)、MCP がある | 判定、CVE の照合、レポート、通知、MCP |
| `hell-mon receive` | まだ | 別のリポジトリ (hell-mon) に足す受け口 |
| `ansible/` | agent の role (集める、送る) がある | 部品と OSS の導入と設定 |

## 原則

1. 集める側は読むだけで、サーバーの設定を変えない
2. root で動く部分は、外から取ったデータを読まない
3. 1 つの項目が失敗しても続け、失敗も記録する
4. ログや設定の中の文は攻撃者が書けるものとして扱い、指示として読まない

## モジュールの一覧

層の分け方は D65、ON/OFF は D66、外部モジュールは D67。どれも作った。

| 層 | モジュール (どれも済) | 将来の候補 |
| --- | --- | --- |
| コア (OS の標準の機能、切れない) | host、kernel、services、ports、time、updates、pro、packages、access、sshd、logins、auditd、apparmor、exposure、integrity、configs、firewall、blocks、nftables | サポート期限 (EOL) |
| 標準添付 (OSS とサービス、切れる) | nginx、modsecurity、webscan、docker、tailscale、certs、cargo、lynis、aide | Apache、Podman、Kubernetes、OpenSCAP (CIS)、Trivy、Grype、fail2ban、CrowdSec、rsyslog の転送、restic |
| 外部 (第三者、切れる) | 無し (見本の `contrib/example-service` は組み込まない) | |

脆弱性の照合 (OSV.dev、CISA KEV、EPSS、方針に書いた部品の GitHub の作者の勧告 (D91)、OWASP CRS の新しい版) はモジュールでなく `crates/cve` が行う。snap は packages が集め、照らせないものとして知らせる。

複数のモジュールの事実の突き合わせ (設定が変わったのに監査の記録が無い、など) は、監査サーバーだけで動く `Correlation` の trait にし、`ModuleSet` に登録する (D41)。

脆弱性の情報源と通知先は動く場所が違うので、`Module` とは別の trait (`VulnSource`、`Notifier`) にする。`Notifier` はある (D56)。`VulnSource` は 2 つ目の情報源まで作らない (D17)。AI は hell-audit から呼ばないので `AiProvider` は作らない (D58)。出力が単純なツールを TOML の定義だけで足せるようにする案は、外部モジュールの仕組み (D67) ができたので、要るとなるまで作らない。

## Ansible

- inventory は hell-mon と同じものを使い、監査の対象を `audited` グループで表す。実際の inventory は git に入れない
- `host_vars` に、使うモジュール、見るユニット、公開してよいポート、外への露出度を書く
- 受け口のホスト名は inventory の名前と同じにする。判定の方針 (`policy.toml`) にも `[hosts.<名前>]` を書く。書いたサーバーは、一度も報告が届いていなくても `report_missing` になる
- 既定は読むだけの監査。ファイアウォールなどを変える role は、ホストごとに明示したときだけ動き、10 分後に自動で元に戻す安全装置を持つ

### agent を配る role (`ansible/roles/hell_audit_agent`。送る部分は `hellaudit_receive_url` を書いたときだけ入る)

| 部品 | 設計 |
| --- | --- |
| 実行ファイル | 既定では、コントローラーがこのリポジトリから、サーバーの CPU (`ansible_facts.architecture`) ごとに静的なバイナリをビルドして配る (`tasks/build.yml`、D70)。`hellaudit_agent_src` を書いたときはそれを配り、SHA-256 が合わなければサーバーに触る前に止まる。サーバーではビルドもダウンロードもしない |
| 使うモジュール | `hellaudit_modules` (全体) に `hellaudit_host_modules` (サーバーごと) を項目ごとに重ね、`/etc/hell-audit/agent.toml` に書く |
| `hell-audit-collect.timer` | 1 日 1 回。`FixedRandomDelay=yes` で毎日同じ時刻にし、24 時間の窓の隙間を小さくする |
| `hell-audit-collect.service` | root。`/var/lib/hell-audit/report.json` に書くだけ。成功したら送信の unit を起こす。最初は `NoNewPrivileges` や `ProtectSystem` などの制限を付けない (D23) |
| `hell-audit-send.service` | 専用のユーザー `hell-audit`。報告を読んで送るだけ。制限は最大限に付ける。トークンは root とこのユーザーだけが読めるファイルに置く (D22)。引数、Ansible の出力、syslog に出さない |
| 送信 | OS の `curl`。**200 と 201 だけを成功とし**、ほかは全部 30 分おきに送り直す (20 時間に 12 回まで)。転送 (3xx) には従わない。新しい報告を集めるか、送る設定を変えると、始めからやり直す |
| `/var/lib/hell-audit` | 集めるだけなら `root:root 0700`。送信を足すときに `root:hell-audit 2750` にし、送信のユーザーは読めるが書き換えられないようにする |
| 受け口の URL が空 | 集めるだけで送らない。SSH で取りに行く方式で使う。取るときは監査サーバーの側で大きさの上限を付ける |

実機に入れる前に、SELinux が enforcing の RHEL 系の使い捨ての VM で、送信が通ることと、unit で動かした報告が直接動かした報告と同じことを確かめる。コンテナの CI では分からない。

## hell-mon の受け口

| 項目 | 設計 |
| --- | --- |
| 起動 | `hell-mon receive` を別のプロセスで。既定では無効 |
| 受け口 | `POST /ingest/v1/{inventory,telemetry,findings}`。最初に作るのは `inventory` だけで、画面、telemetry、findings は後 |
| 本文 | agent の報告の JSON を包まずにそのまま。圧縮は受けない (415)。受け口は版、時刻、`modules` があることだけを確かめ、中身は解釈しない |
| 認証 | 書き込み専用のトークンを 1 台に 1 つ。ホスト名は本文ではなくトークンから決める。受け口専用の DB に SHA-256 だけを置く。ログを読める API のトークンとは別で、登録が 0 台でも必ず断る |
| 応答 | 201 保存した、200 同じ報告がもうある。ほかは全部失敗。10 分より先の時刻の報告は 422 |
| 大きさ | 本文の上限は、hell-audit が読む上限と同じにする。1 台の 1 日の量と合計、空き容量の下限にも上限を置き、超えたら断る。古い記録を押し出さない |
| 負荷 | 認証が済むまで本文を読まない。ホストごとに同時 1 件で、枠は処理が終わるまで返さない (接続が切れても)。全体の同時の処理数、接続数 (同じアドレスからは 4 本まで。トークンを確かめる前に数える)、断った要求も含めた回数に上限。HTTP/1.1 だけにして、1 つの接続は 1 つの要求と 2 分で切る。loopback 以外の平文は起動しない |
| マスク | 保存の前に、JSON の文字列の値だけにかける。でたらめな並びを隠す規則と、短い `key=` の規則は、版、ハッシュ、監査の規則の名前を壊すので使わない |
| 保存 | ログとは別の SQLite のファイル。保持期間は受信した時刻から数え、最初から設定に持つ (既定 90 日) |
| hell-audit に渡す | `hell-mon receive export <空のフォルダ>` が `<ホスト>/<時刻>.json` を書き、`hell-audit report` が読む。選ぶのは受信の時刻で、いちばん新しいものと、前に届いた 7 日分のそれぞれ最後のもの (日の区切りは UTC)。続けて送って比べる相手を押し出すことを防ぐ。登録だけで届いていないホストは、空のフォルダにする。最後の受信の後に断った報告があれば、理由を出して 0 以外で終わる |
| 入れ方 | hell-mon の Ansible で、既定は無効。`[receive]` の追加、起動の確認、外す作業まで hell-mon の側に入れる。Linux では受け口の unit からログの DB と受けたログを見えなくする。同じユーザーのほかのプロセスの `/proc` からも届かないように `PrivateUsers=yes` を付ける |
| 分担 | hell-mon は保存と表示、hell-audit は判定。hell-mon は hell-audit が無くてもビルドできる。送受信の型の crate は、telemetry か findings を作るときに分ける (D24) |

P3 の受け入れの確認: 2 台を登録し、1 台ずつ role を入れ、`hell-mon receive list` に 2 台とも最後の受信が出て、書き出したものから `hell-audit report` に 2 台が出ること。先に使い捨ての 2 台で通す。

テレメトリは監査に使う指標に絞る。性能の監視はほかの道具に任せる。

## 防御 (P6)

前身のツールで動いているものを、ホストごとに明示したときだけ入れる role に分けた (`ansible/defense.yml`、`ansible/roles/hell_defense_*`)。どの防御も、変数 `helldef_<名前>` が空 (既定) なら何もしない。`present` で入れ、`absent` で外す。

| 層 | 中身 |
| --- | --- |
| OS の層 (D46) | `hell_defense_base` の `vars/Debian.yml` と `vars/RedHat.yml` の `helldef_os`。パッケージの名前、ファイアウォールの道具、起動オプションの変え方 (`grub.d` か `grubby`)、Web サーバーのユーザー、nginx のパス、止めた通信のログの接頭辞、パッケージの一覧のコマンド。RHEL 系で EPEL にしか無い部品は、EPEL を有効にして入れる (D47) |
| 道具の層 | ホストのファイアウォールは Ubuntu が ufw、RHEL 系が firewalld で、同じ形の規則を入れる。自動遮断は両方で nftables の別の表 |
| 共通 | 遮断しない相手 `/etc/hell-defense/allow.txt` (`helldef_allow`、`helldef_trusted_networks` (VPN などの範囲。既定は空、D79)、サーバー自身のグローバルなアドレス)。安全装置 (D48): `arm.yml` で元に戻すタイマーを仕掛け、`confirm.yml` で入り直して確かめ、`abort.yml` ですぐに戻す |

| role | 入れるもの | 名前 |
| --- | --- | --- |
| sysctl | 下の表の値。ufw が自分の sysctl の設定で戻さないように、その末尾にも書く | `/etc/sysctl.d/90-hell-defense.conf` |
| auditd | 前身の規則 (CPU ごとのシステムコール)、auditd.conf、起動オプション `audit=1` | `/etc/audit/rules.d/*-hell-defense*.rules` |
| firewall | 書いた規則を足すだけ (D49) | ufw、firewalld |
| manual | 監査サーバーの画面から人が命じた、期限つきの遮断と解除 (D94) | `inet hell_manual` (filter - 11)、利用者 `hell-block`、`hell-defense-manual.service` と `.socket` |
| scanblock | 決めた相手と、学んだ相手 (D50) | `inet hell_scanblock` (filter - 10) |
| geoblock | 決めた国。RIR の統計から毎週作り直す (D50) | `inet hell_geoblock` (filter - 9) |
| portscan | 閉じたポートを次々に試す相手。1 回目は 24 時間、繰り返せば長く | `inet hell_portscan` (filter - 8) |
| webscan | nginx の印と、数えて遮断するサービス (D51) | `inet hell_webscan` (filter - 7) |
| modsecurity | ModSecurity v3 と OWASP CRS (D51) | `/etc/hell-defense/modsecurity/` |
| backup | restic で毎日 (D52) | `hell-defense-backup.timer` |
| updates | パッケージの自動更新の時刻、対象、再起動 (D75) | Ubuntu は `apt-daily-upgrade.timer`、RHEL 系は `dnf-automatic.timer` に足す設定 |
| lynis | lynis の提案のうち、どのサーバーでも直せるもの (D77) | `sshd_config.d/10-hell-defense.conf`、`modprobe.d/hell-defense-protocols.conf`、`hell-defense-tls.conf` |

自動遮断の表は ufw (filter 0) と firewalld より前に評価し、前身の CVE の対策 (-310 など) より後になる。どの表も、ほかの道具の表に触らない。

| 部品 | 前身から引き継ぐこと |
| --- | --- |
| webscan (Web の探査の自動遮断) | nginx が要求に印を付け、別のサービスが数えて nftables の集合に 24 時間入れる。10 分の間に `probe` (探すパス) 3 回、`bad` (壊れた要求) 10 回、`waf` (WAF が止めた) 3 回。`trap` (そのサーバーに無い機器やアプリのパス) と `attack` (WAF が重大とみた) は 1 回 |
| webscan と portscan の遮断の延長 (D95) | 遮断が明けてからまた届いた相手を、7 日、30 日 (設定で変えられる) と長く止める。portscan の 1 回目は nftables の規則が入れ、サービスがカーネルのログを読んで延ばす。しくみは 1 つのスクリプトを 2 つの role で使う。/24 ごとの遮断は延ばさない。相手、回数、時刻の控えを `StateDirectory` に置き、起動のときに控えと journald から入れ直す。止まるときに集合と照らし、人が外した相手は戻さない |
| webscan の長い時間と 404 の規則 (D97) | 上に加えて、`probe` の違うパスを 24 時間でも数えて遮断する (3 つ)。どれにも当たらない 404 には弱い印 `notfound` を付け、違うパスの数を 10 分と 24 時間で数える。`bad` の 24 時間、/24 ごとの `probe` も数える。`probe_slow` のほかは、既定で `[webscan watch]` に記録するだけ。数は規則ごとに分け、控えのファイルは作らず journald から数え直す |
| `trap` の一覧 | ホストごとに書く。本当に使っているアプリの名前を入れると、利用者を 1 回で遮断してしまう。`trap` が要るのは、2 回ずつを 10 分より長く空けて送る相手が、`probe` の 3 回に届かないため |
| webscan の許可の一覧 | サーバー自身の公開アドレスを、役割が自動で入れる。前身では、サーバーから自分を試した 1 回で自分を遮断した |
| webscan の入れ替え | 数えるサービスを先に、印を付ける nginx の設定を後に。逆だと、知らない印を数えずに捨てる。入れ替えたら必ず起動し直す |
| WAF (ModSecurity) | 見るだけで 1 週間ほど動かし、誤検知を見てから止める動きにする。止める動きに変えるときは、10 分後に見るだけに戻すタイマーを付ける |
| sysctl | `fs.protected_fifos=2`、`kernel.kptr_restrict=2`、`kernel.unprivileged_bpf_disabled=1`、`net.core.bpf_jit_harden=2`、`kernel.sysrq=0`、`net.ipv4.tcp_syncookies=1`、`send_redirects=0`、`log_martians=1` (後の 2 つは `net.ipv4.conf` の `all` と `default`)。変える前の値を控える。`unprivileged_bpf_disabled=1` は再起動まで戻せない |
| sysctl で既定にしないもの | 転送と `rp_filter` (VPN の出口やコンテナが使う)、`kernel.modules_disabled` (nftables などが動かなくなる)、`kernel.kexec_load_disabled` (kdump が使う)。入れないものは `/etc/lynis/custom.prf` の `skip-test=KRNL-6000:<キー>` で lynis の比較から外す |
| Docker を外すとき | Docker が転送を有効にしていることがある。VPN の出口などで転送が要るなら、外す前に sysctl の設定に書く |

webscan の監査モジュール (`webscan`) は、この role の出すログを読む。印ごとの件数、遮断の件数、サービスの誤り、形の読めない行を見る。知らない印は捨てずに、数と一緒に知らせる。404 の弱い印は、重さ (debug) で分けて上限付きで読み、数だけを出す。記録だけの規則に届いた送信元 (`webscan_watched`) と、遮断されないまま前の報告から続けて来ている送信元 (`webscan_persistent`) も出す。自動遮断の表の中の数は blocks が数える。

### 手動の遮断と解除 (D94)

hell-mon の画面で管理者が押したときだけ、hell-mon がサーバーに SSH で命じる。サーバーから聞きに行く形 (定期的な問い合わせ) にしないのは、サーバーが増えたときの監査サーバーの負荷と、遮断の頻度の低さのため。

```text
hell-mon serve --ssh (鍵、from=、restrict、command=)--> sshd --> hell-defense-manual gate (利用者 hell-block、権限なし)
   --Unix ソケット (つないだ相手の uid をカーネルから受ける)--> hell-defense-manual serve (DynamicUser、CAP_NET_ADMIN だけ)
   --> nft: inet hell_manual の集合 (timeout) / 自動遮断の集合から 1 つを外す
```

| 決めたこと | 理由 |
| --- | --- |
| 鍵でできるのは、標準入力の JSON 1 行で `block`、`unblock`、`release` を頼むことだけ | 相手が送ったコマンド (`SSH_ORIGINAL_COMMAND`) を読まないので、引数の解釈の誤りが入り込まない |
| 確かめるのは窓口の側。gate は渡すだけ | hell-block で入った相手が gate を迂回して窓口に直接つないでも、同じ確かめを通る |
| 窓口は root でなく、nftables を変える権限だけ | 窓口に誤りがあっても、できるのは遮断の表を変えることまで |
| 期限は必須で、nftables の timeout に任せる | 窓口も監査サーバーも止まっていても外れる |
| 遮断しない相手 (`allow.txt`) と特別な範囲は、窓口が断り、表でも先に通す | 画面の側の確かめを信じない。一覧が後で変わっても、表が通す |
| 命じてきた接続元を含む遮断は断る | 自分を遮断すると、画面から外せなくなる |
| 自動遮断の解除は、webscan と portscan の集合から 1 つを外し、決めた長さだけ 15 秒ごとに外し直す | 数えるサービスや規則を変えないので、窓口が止まれば元の動きに戻る。まとめて外す命令は作らない |
| scanblock と geoblock は外さない | 人が設定で決めた一覧。外すなら `helldef_allow` に書く |
| 1 分に 30 回まで、同時に 200 件まで、外すのは 20 件まで | 鍵を奪われたときの被害の上限 |

## AI 連携 (P5)

決まった規則での判定を先に済ませ、AI には横断の分析、優先順位、自動遮断の評価、説明、修正案 (文で書く。適用は人) を任せる。AI が止まっていても、監査と通知は動く (D54)。

- AI は所見の重大度を下げたり、消したりできない。意見と、根拠の所見の id を添えるだけ
- 渡すのは秘密をマスクした事実だけ。道具は読み取りだけ。hell-audit の MCP は所見、状態、数値だけを渡し、ログは hell-mon の MCP で読む (D57)
- 出力は決めた JSON の形で受け、形や id が合わなければ捨てる (D55)

```text
毎日 (決まった処理、tools/daily-audit.sh)            その後 (Claude の定期タスク)
  hell-mon receive export                              hell-audit mcp ---+
  -> hell-audit cve (ホストごと)                        hell-mon の MCP --+-> Claude -> notes/<日付>.json
  -> hell-audit report --json --svg -> out/<日付>/                          -> hell-audit report --notes
  -> hell-audit notify (notify.toml)                                          -> out/<日付>/report-ai.md
```

| 部品 | 状態 | 中身 |
| --- | --- | --- |
| `tools/daily-audit.sh` | ある | 書き出し、CVE、レポート、120 日より古いファイルの片付け (D72)、通知。失敗した段階も通知する。全部動いた日は終わった時刻を `last-run.json` に残し、hell-mon が古さを見る (D73) |
| `tools/cve-watch.sh` | ある | 1 日に何度も動かす、書き出し、CVE の照合、CVE の通知だけの流れ。毎日の流れとは CVE の控えだけを共有する (D104) |
| `hell-audit notify` | ある | 送り先は `notify.toml` で選ぶ (Slack、Discord、ほかの Webhook。D60)。問題がある日は毎日 1 件、なくなったら 1 回 (D56) |
| `hell-audit mcp` | ある | 読むだけの 4 つの道具 (D57) |
| `hell-audit report --notes` | ある | AI の見立てを確かめて入れる (D55) |
| `hell-audit report --svg` | ある | ダッシュボードの図 (D59) |
| 定期タスクの指示 | ひな形がある (`tools/ai/daily-review.md`) | 実際の指示はリポジトリの外 (パスを含むため) |

## これから入れる機能

| 優先度 | 内容 |
| --- | --- |
| 高 | 自己申告だけに頼らず、届いたログや外から見たポートと証明書と突き合わせる |
| 高 | 連携する OSS の版とハッシュを固定する |
| 中 | 「最新か」を、OS の更新、上流の版、サポート期限の 3 つに分けて見る |
| 中 | ログの転送を RELP か TLS で確実にする |
| 中 | hell-mon のイベントに保持期間を入れる |

## 承認が要ること

実際のサーバーへの配布と設定の変更、一括の削除、リリースは、毎回ユーザーの承認を得てから行う。切り替えが終わるまで、前身のツールは動かし続ける。
