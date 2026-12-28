# モジュールの一覧

[English](modules_en.md)

hell-audit は、コア 19 と標準添付 9 の 28 のモジュールで事実を集め、監査サーバーで突き合わせを 1 つ行う。どのモジュールも読むだけで、サーバーの設定を変えない。道具が入っていなければ `skipped` になるだけで、ほかのモジュールは動く。

| 層 | 見るもの | ON/OFF |
| --- | --- | --- |
| [コアモジュール](#コアモジュール) | OS の標準の機能 | いつも動く |
| [標準添付モジュール](#標準添付モジュール) | nginx や Docker などの OSS とサービス | [設定で切れる](guide/policy_ja.md#モジュールを切る)。既定は ON |
| 外部モジュール | 第三者が作ったもの | 設定で切れる。[作り方](module-dev_ja.md) |

所見の code、重大度、条件、方針の項目は[仕様書](SPEC_ja.md)にある。手元のビルドでの一覧は `hell-audit modules` で出る。

「root」は root で動かさないと正しい結果にならないもの。対応する OS はどれも Ubuntu と RHEL 系で、`pro` と `apparmor` だけが Ubuntu 用。

## コアモジュール

OS に初めからあるものだけを見る。設定では切れない。

### サーバーの状態

| モジュール | 見るもの | 使う道具 | root |
| --- | --- | --- | --- |
| `host` | カーネル、稼働時間、メモリ、ディスク、24 時間の中の再起動 | `df`、`/proc` | |
| `kernel` | メモリ不足で止めたプロセス、I/O エラー (24 時間) | `journalctl` | 要る |
| `services` | 失敗したサービス、動いていてほしいサービス | `systemctl` | |
| `ports` | 待ち受けているポート | `ss` | 要る |
| `time` | 時刻の同期 | `chronyc`、`timedatectl` | |

### 更新と版

| モジュール | 見るもの | 使う道具 | root |
| --- | --- | --- | --- |
| `updates` | 残っている更新、再起動待ち、どのリポジトリにも無いパッケージ、24 時間のパッケージの入れ替え | `apt`、`dnf`、needrestart、needs-restarting | 要る |
| `pro` | Ubuntu Pro の ESM でだけ届く更新 | `pro` | |
| `packages` | 入っているパッケージの版 (`hell-audit cve` が使う) | `dpkg-query`、`rpm`、`snap` | |

脆弱性の照合そのものは、監査サーバーの `hell-audit cve` が行う。サーバーは版を書き出すだけ。

### だれが入れるか、だれが入ったか

| モジュール | 見るもの | 使う道具 | root |
| --- | --- | --- | --- |
| `access` | ログインできるユーザー、特権のグループ、SSH の公開鍵 (指紋だけ) | `/etc/passwd` など | 要る |
| `sshd` | 実際に効いている sshd の設定 | `sshd -T` | 要る |
| `logins` | ログイン、ログインの失敗、sudo、Tailscale SSH (24 時間) | `journalctl` | 要る |
| `auditd` | カーネルの監査の状態、規則ごとの件数、ログイン、人が動かしたコマンド (24 時間) | `auditctl`、`audit.log` | 要る |
| `apparmor` | AppArmor が動いているか、プロファイルが止めた操作と、complain で記録だけした操作 (24 時間) | `audit.log`、`journalctl` | 要る |

### サービスの隔離

| モジュール | 見るもの | 使う道具 | root |
| --- | --- | --- | --- |
| `exposure` | systemd のサービスの隔離の度合いと、その悪化 | `systemd-analyze security` | |

### ファイルが変わっていないか

| モジュール | 見るもの | 使う道具 | root |
| --- | --- | --- | --- |
| `integrity` | パッケージのファイルの改ざん、持ち主の無いファイル | `dpkg --verify`、`rpm -Va` | 要る |
| `configs` | sudoers、sshd、cron、systemd の unit、ファイアウォールなど、大事な設定のファイルの変化 (SHA-256) | ファイルを読む | 要る |

### 外から来た通信と、それを止めた記録

| モジュール | 見るもの | 使う道具 | root |
| --- | --- | --- | --- |
| `firewall` | ufw、firewalld が動いているか、内側だけに開けたいポート | `ufw`、`firewall-cmd` | 要る |
| `blocks` | 自動で遮断した通信 (24 時間) と、遮断中の数 | `journalctl`、`nft` | 要る |
| `nftables` | nftables の表と規則の変化、出る通信を落とした数 | `nft`、`systemctl` | 要る |

## 標準添付モジュール

設定で ON/OFF できる。ON のままでも、対象のソフトが入っていないサーバーでは何もしない。

| モジュール | 見るもの | 使う道具 | root |
| --- | --- | --- | --- |
| `nginx` | 設定 (版を見せる、HTTP のまま など) と、弱い所を探すリクエスト (24 時間) | `nginx -T`、アクセスログ | 要る |
| `modsecurity` | ModSecurity (WAF) が止める動きか、当たったリクエストと攻撃の種類 (24 時間) | `nginx`、監査ログ | 要る |
| `webscan` | 防御の role (webscan) が付けた Web の探査の印と、自動の遮断、記録だけの規則に届いた送信元、続けて来ている送信元、サービスの誤り (24 時間) | `journalctl` | 要る |
| `docker` | コンテナの状態 | `docker` | 要る |
| `tailscale` | Tailscale の接続 | `tailscale` | |
| `certs` | certbot の証明書の期限 | `/etc/letsencrypt` | 要る |
| `cargo` | 自分でビルドした Rust のプログラムのクレート (`hell-audit cve` が使う) | `Cargo.lock` | 要る |
| `lynis` | 設定の強化の点検 (警告、提案、強化指数) | `lynis` | 要る |
| `aide` | そのほかのファイルの、基準からの変化 | AIDE (role で入れる) | 要る |

## 突き合わせ

| 名前 | 見るもの | 動く所 |
| --- | --- | --- |
| `correlate` | 設定が変わったのに監査の記録が無い、sudo の記録が監査に無い、監査にあるログインが journal に無い | 監査サーバーだけ |

## 入れておくとよい道具

agent は道具を入れない。入っていれば使う。

| 道具 | 使うモジュール | Ubuntu | RHEL 系 |
| --- | --- | --- | --- |
| lynis | `lynis` | 標準のリポジトリ | EPEL |
| auditd | `auditd`、`correlate` | `auditd` | `audit` |
| needrestart / needs-restarting | `updates` | `needrestart` | `yum-utils` |
| ModSecurity (nginx) | `modsecurity` | `libnginx-mod-http-modsecurity` | EPEL の `nginx-mod-modsecurity` |
| AIDE | `aide` | role が入れる (`hellaudit_aide: true`)。今ある基準を読むだけなら `hellaudit_aide_existing` | 同じ |

RHEL 系で EPEL を有効にする手順は[はじめての監査](guide/getting-started_ja.md#2-サーバーを準備する)にある。

## 報告に入れないもの

外に出すと困るものは、サーバーの中で捨ててから報告にする。

- コマンドの生の出力、ログや設定の全文
- 失敗したログインのユーザー名
- 公開鍵の本体、コメント、オプションの中身 (指紋だけを残す)
- コンテナのコマンド、環境変数、ラベル
- nginx の URL と User-Agent、ModSecurity のリクエストの中身
- auditd のコマンドの引数

## モジュールを足すには

第三者のモジュールは[モジュール開発の標準](module-dev_ja.md)、コアと標準添付のモジュールは[開発者向けの手引き](development_ja.md#モジュールを足す)にある。
