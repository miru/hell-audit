# hell-audit 仕様書

版 0.3.0 の実装の仕様。[English](SPEC_en.md)

使い方と内部のしくみは [文書の案内](README_ja.md) から読む。この仕様書は、所見の code、重大度、方針の項目の正本とする。

## 構成

| crate | 中身 | 動く所 |
| --- | --- | --- |
| `crates/core` | 共通の型、Module trait、コマンドの実行、判定の流れ | 両方 |
| `crates/modules` | コアモジュール、標準添付モジュール (`src/bundled/`)、突き合わせ、外部モジュールの登録 (`src/external.rs`) | 両方 |
| `contrib/<id>` | 外部モジュール (第三者が作るもの)。今は見本の `example-service` だけで、見本は組み込まない | 両方 |
| `crates/agent` | `hell-audit-agent`。事実を集めて報告を書く | 監査されるサーバー (Linux) |
| `crates/hell-audit` | `hell-audit`。報告を判定し、レポート、通知、AI のための MCP のサーバーを持つ | 監査サーバー (macOS、Linux) |
| `crates/cve` | パッケージとクレートの版を、OSV.dev、CISA KEV、FIRST EPSS、方針に書いた部品の GitHub の勧告、OWASP CRS と照らす | 監査サーバー |

```mermaid
flowchart LR
  agent["crates/agent<br>hell-audit-agent"] --> modules["crates/modules"]
  agent --> core["crates/core"]
  cli["crates/hell-audit<br>hell-audit"] --> modules
  cli --> core
  cli --> cve["crates/cve"]
  cve --> modules
  cve --> core
  modules --> core
```

agent は事実だけを書き、良し悪しは監査サーバーで決める。しきい値を変えても、サーバーへの配布はやり直さない。`hell-audit-agent` は `crates/cve` を含まず、外と通信する部品を持たない。

## 守ること

1. 集める側は読むだけ。設定を変えず、待ち受けも外への通信もしない
2. 外部コマンドはシェルを通さず、宣言したものだけを、決まった場所 (`/usr/sbin` `/usr/bin` `/sbin` `/bin`) から動かす。環境変数は引き継がず、時間と出力に上限を置く
3. 1 つの失敗で全体を止めない。ただし失敗は必ず記録し、「問題なし」に見せない
4. 報告は、乗っ取られたサーバーが書いたものかもしれないとして扱う。報告が名乗ったホスト名は使わず、文字列は制御文字を除いて出し、指示としては読まない

## モジュール

モジュールは 3 つの層に分かれる。どれも同じ `Module` trait を実装し、層は登録のしかたで決まる。

| 層 | 見るもの | 数 | ON/OFF | 置き場所 |
| --- | --- | --- | --- | --- |
| [コア](#コアモジュール) | OS の標準の機能 | 19 | いつも動く | `crates/modules/src/` |
| [標準添付](#標準添付モジュール) | OSS やサービス | 9 | 設定で切れる (既定は ON) | `crates/modules/src/bundled/` |
| 外部 | 第三者が決めたもの | 0 | 設定で切れる (組み込めば ON) | `contrib/<id>/` |

外部モジュールの作り方と守る決まりは[モジュール開発の標準](module-dev_ja.md)にある。コアと標準添付の id は英小文字と数字だけ、外部モジュールの id は `<作った人>-<名前>` の形にするので、重ならない。

| 関数 | 動く所 | 仕事 |
| --- | --- | --- |
| `manifest` | 両方 | id、版、使うコマンド、対応する OS、要る権限、間隔の宣言 |
| `detect` | サーバー | 使えるかを見る。使えなければ理由を返す |
| `collect` | サーバー | コマンドとファイルの中身を集める。`HostCtx` だけを通す |
| `parse` | サーバー | 集めたテキストを事実 (JSON) にする。純粋な変換 |
| `evaluate` | 監査サーバー | 事実、前の事実、方針から所見を出す。純粋な変換 |

`Manifest::commands` に無いコマンドは動かせない。事実の形を変えたら `version` を上げる。前の報告と版が違えば、比べる相手にしない。`interval` は宣言だけで、まだ使っていない。

```mermaid
flowchart LR
  subgraph S["監査されるサーバー (hell-audit-agent)"]
    direction LR
    D[detect] --> C[collect] --> P[parse]
  end
  subgraph A["監査サーバー (hell-audit)"]
    direction LR
    E[evaluate] --> F[所見]
  end
  S -- "報告 (事実の JSON)" --> A
```

### モジュールの ON/OFF

標準添付と外部のモジュールは、2 か所で切れる。コアモジュールに書くと、どちらでも間違いとして断る。

| 場所 | 書き方 | 効き目 |
| --- | --- | --- |
| サーバー: `/etc/hell-audit/agent.toml` (role の `hellaudit_modules` と、サーバーごとの `hellaudit_host_modules` を重ねて書く) | `[modules]` の下に `docker = false` | 集めない。コマンドも動かさない |
| 監査サーバー: 方針のファイル | `[modules.docker]` か `[hosts.<名前>.modules.docker]` に `enabled = false` | 届いた結果を、判定、推移、CVE の照合に使わない |

`agent.toml` に書けるのは `[modules]` だけで、書いていないモジュールは使う。ファイルが無ければ全部を使う。読めない、形が違う、知らないモジュールやコアモジュールを書いている、root か agent を動かす人の持ち物でない、ほかの人が書ける、のどれかなら、集めずに失敗する。`hell-audit-agent check-config <ファイル>` で先に確かめられる。`collect --module <id>` で名前を挙げたモジュールは、切っていても動く。

切ったことは、必ず所見に出る。サーバーを乗っ取った相手もモジュールを切れるので、監査サーバーは次のように扱う。

| サーバーの設定 | 方針の `enabled` | 所見 |
| --- | --- | --- |
| 切った | 書いていない | 前の報告で動いていれば `module_disappeared` (warning、1 回)、そうでなければ `module_disabled` (info) |
| 切った | `true` | `module_disabled` (warning、毎回) |
| どちらでも | `false` | `module_disabled` (info) |

### コアモジュール

OS の標準の機能だけを見る 19 のモジュール。いつも動き、設定で切れない。

| 見るもの | モジュール |
| --- | --- |
| サーバーの状態 | `host`、`kernel`、`services`、`ports`、`time` |
| 更新と版 | `updates`、`pro`、`packages` |
| だれが入れるか、だれが入ったか | `access`、`sshd`、`logins`、`auditd`、`apparmor` |
| サービスの隔離 | `exposure` |
| ファイルが変わっていないか | `integrity`、`configs` |
| 外から来た通信と、それを止めた記録 | `firewall`、`blocks`、`nftables` |

#### host

`df` と `/proc` を読む。root は要らない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `disk_high` `inode_high` | warning | 使用率 80% 以上 | `disk_warning_pct` |
| `disk_full` `inode_full` | critical | 使用率 90% 以上 | `disk_critical_pct` |
| `memory_low` | warning | 空きメモリ 10% 未満 | `memory_available_warning_pct` |
| `swap_high` | warning | swap の使用率 50% 以上 | `swap_warning_pct` |
| `rebooted_in_window` | info | 起動してから 24 時間たっていない | |

#### kernel

この 24 時間のカーネルのログを journald から読む。root が要る。数と装置の名前だけを残す。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `oom_kill` | warning | メモリが足りず、カーネルがプロセスを止めた (cgroup の上限によるものを含む) | |
| `io_error` | warning | `I/O error` の行がある | |

#### services

`systemctl list-units --all` を読む。root は要らない。systemd で動いていなければ使わない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `unit_failed` | critical | 失敗しているユニットがある | |
| `required_unit_inactive` | critical | 書いたユニットが動いていない (既定は空) | `required` |

#### ports

`ss` を読む。root が要る。ループバックだけで待ち受けるものは知らせない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `port_not_allowed` | warning | `allowed` を書いたとき、その一覧に無いポートがある | `allowed` (`["tcp/22", "tcp/443"]`) |
| `new_listening_port` | warning | `allowed` が無いとき、前の報告に無かったポートとアドレスがある | |

起動のたびにポートが変わるプロセスは `ignore_processes` (既定は `["tailscaled"]`) で除く。プロセスの名前は誰でも付けられるので、名前で書いたものは、実行ファイル (`/proc/<pid>/exe`) が `/usr/bin/`、`/usr/sbin/`、`/usr/lib/`、`/usr/libexec/` にあり、ファイルの名前も同じときだけ除く。`/` で始めて書けば、実行ファイルの場所と比べる。実行ファイルが分からないものは除かない。ファイアウォールで塞いでいるかどうかは見ない。

#### time

chrony があれば `chronyc -c tracking`、無ければ `timedatectl show`。root は要らない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `time_not_synchronized` | warning | 同期していない | |
| `time_offset` | warning | ずれが 1 秒を超える (chrony のときだけ) | `max_offset_seconds` |

#### updates

Ubuntu は `apt list --upgradable` と `apt-mark showhold`、RHEL 系は `dnf -C repoquery --upgrades` と `rpm -qa` と `needs-restarting -r`。root が要る。手元の一覧だけを見て、外へは取りに行かない。

Ubuntu は `needrestart -b -r l` (入っていれば)、`apt list --installed`、`/var/log/dpkg.log` と `.1`、`date +%z` も読む。RHEL 系は `needs-restarting -s`、`dnf -q -C list --extras`、`/var/log/dnf.rpm.log` と `.1` も読む。RHEL 10 の dnf 5 はこの記録を書かないので、入れ替えの記録は出ない。どのリポジトリにも無いパッケージは、一覧をいつ新しくしたか分かるときだけ見る (一覧が無いと、全部がリポジトリに無いように見えるため)。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `security_updates_pending` | warning | 同じセキュリティ更新が 3 回続けて残っている | `security_pending_reports` |
| `security_updates_available` | info | それより新しいセキュリティ更新がある | |
| `security_updates_unknown` | warning | どれがセキュリティ更新か見分けられない (CentOS Stream) | |
| `reboot_required` | warning | 再起動待ち | |
| `reboot_unknown` | info | 調べられない (RHEL 系で `needs-restarting` が無い) | |
| `updates_metadata_stale` | warning | 一覧が 72 時間より古い | `metadata_max_age_hours` |
| `updates_metadata_unknown` | info | 一覧の古さが分からない | |
| `restart_pending` | warning | 同じサービス (カーネル、マイクロコードを含む) が 3 回続けて起動し直しを待っている | `restart_pending_reports` |
| `restart_needed` | info | それより新しく、起動し直しを待っているものがある | |
| `restart_unknown` | info | 調べられない (needrestart か needs-restarting が無い) | |
| `package_without_source` | info | 設定したどのリポジトリにも無いパッケージがある (更新が届かない) | |
| `package_activity` | info | この 24 時間にパッケージを入れた、更新した、外した | |

dnf の一覧の古さは、リポジトリのうちいちばん新しいもので見る。1 つだけ止まっているリポジトリは分からない。

#### pro

Ubuntu だけ。`pro api u.pro.packages.updates.v1` と `pro api u.pro.status.is_attached.v1` を読む。外へは問い合わせない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `esm_updates` | warning | Ubuntu Pro に登録していて、ESM の更新が 3 回続けて残っている | `pending_reports` |
| `esm_updates` | info | それ以外で、ESM でだけ届く更新がある (登録していなければ、登録すれば届くと書く) | |

#### packages

`dpkg-query` か `rpm -qa` で入っているパッケージの版を読み、`snap` があれば `snap list` で snap の名前と版も読む。root は要らない。所見は出さず、`hell-audit cve` の材料になる。動いていないカーネルは含めない。パッケージの連絡先は残さない。Ubuntu では、連絡先が Ubuntu か Debian の開発者のものと、入っている版が Ubuntu の配布元にある (`apt list` で分かる) ものを、Ubuntu のパッケージとみなす。snap の名前か版の形が違う行は、数だけを残す。`snap list` が失敗したら、snap が無いのとは区別して残す。

#### access

`/etc/passwd`、`/etc/group`、各ユーザーの `~/.ssh/authorized_keys` と `authorized_keys2` を読む。root が要る。LDAP などのユーザーは見ない。公開鍵は指紋、種類、オプションの名前だけを残す。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `extra_root_user` | critical | root のほかに uid 0 のユーザーがいる | |
| `login_user_added`、`privileged_member_added`、`authorized_key_added` | warning | 前の報告から増えた | |
| `login_user_removed`、`privileged_member_removed`、`authorized_key_removed` | info | 前の報告から減った | |
| `authorized_keys_unreadable` | info | 鍵として読めない行がある | |

見るグループは `root`、`sudo`、`wheel`、`adm`、`docker`、`lxd`、`libvirt`。

#### sshd

`sshd -T` を読む。root が要る。`Match` の中の設定は見ない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `ssh_weak_setting` | warning | パスワードで入れる、空のパスワードを許すなど | |
| `ssh_weak_algorithms` | warning | 弱い暗号、MAC、鍵交換、鍵の種類を許している | |
| `sshd_changed` | warning | 前の報告から設定が変わった | |
| `ssh_keys_elsewhere` | info | `access` が見ない場所の公開鍵も使われる | |

#### logins

この 24 時間の sshd、tailscaled、sudo のログを journald から読む。root が要る。失敗したログインのユーザー名と、sudo のコマンドの中身は残さない。sudo のログは、journald の `_EXE` が `/usr/bin/sudo`、`/usr/lib/cargo/bin/sudo` (Ubuntu 25.10 からの sudo-rs)、`/usr/bin/sudo.ws` のものだけを読む。プロセスの名前 (`_COMM`) は誰でも sudo にできるため。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `login_outside_trusted` | warning | 書いた範囲の外からログインした | `trusted_networks` (`["100.64.0.0/10"]`) |
| `new_login_source` | warning | 前の報告に無い送信元からログインした | |
| `ssh_login_failures` | info | 認証の失敗か、居ないユーザーでのログインがあった | |
| `tailscale_ssh_login` | info | Tailscale SSH でログインした (sshd の鍵と設定を通らないので、毎回知らせる) | |

#### auditd

`auditctl -s`、`auditctl -l` と、`/var/log/audit/audit.log` (`.1`〜`.4` を含む) のこの 24 時間、`/proc/cmdline`、`/proc/uptime`、`/etc/passwd` を読む。root が要る。規則の名前 (`-k`) ごとに件数を数え、規則の読み込みの記録は除く。コマンドの引数は報告に残さない。ログイン (`USER_LOGIN`) は、成功を利用者と送信元ごとに、失敗を送信元ごとに数える (失敗の利用者の名前は残さない)。規則が記録した execve のうち、ログインした人 (auid がある) のものを、利用者、プログラム、root の権限か、ごとに数える (1000 組まで)。auditctl が無くても、判定に回す。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `audit_disabled` | critical | カーネルの監査が止まっている | |
| `audit_not_immutable` | critical | 再起動なしで規則を変えられる (既定では見ない) | `immutable` (`true`) |
| `audit_key_event` | warning | 書いた名前の規則に当たる出来事がある (既定は空) | `alert_keys` (`["identity", "sudoers"]`) |
| `audit_rules_changed` | warning | 前の報告から規則が変わった | |
| `audit_events_lost` | warning | 前の報告から、書ききれずに捨てた記録が増えた | |
| `audit_unavailable` | critical | auditd が入っていない (`required` のとき) | `required` (既定 `false`) |
| `audit_no_rules` | critical | 規則が 1 つも無い (`required` のとき) | `required` |
| `audit_cmdline` | warning | カーネルを `audit=1` で起動していない | `boot_param` (既定 `true`) |
| `audit_config_changed` | warning | 起動して 24 時間より後に、監査の設定の変更 (規則の読み込み、止める、動かす) があった | |
| `audit_failed_login_outside_trusted` | warning | 書いた範囲の外の送信元から、ログインの失敗がある (送信元ごとに 1 件) | `trusted_networks` (`["100.64.0.0/10"]`。書かなければ見ない) |
| `audit_unavailable` | warning | 前の報告にあった auditd が無くなった | |
| `audit_unavailable` | info | auditd が入っていない | |
| `audit_no_rules` | info | 規則が 1 つも無い | |
| `new_human_command` | info | 前の 7 回の報告に無かった (利用者、プログラム) の組がある。前の一覧が上限で切れていれば判定しない | |
| `audit_log_short` | info | ログが 24 時間分残っていない | |

カーネルモジュールの読み込みと取り外しは、分けて数えて `audit_key_event` の文に出す。ログインと関係なく `kmod` (`lsmod`、`modprobe` など) を動かしただけのものは、`init_module` と `finit_module` を条件なしで記録する規則があり、その名前が `alert_keys` にあれば知らせない。lynis が毎回 `lsmod` を動かすため。規則の例:

```text
-w /usr/bin/kmod -p x -k modules
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
```

#### apparmor

Ubuntu の AppArmor を見る。root が要る。カーネルに AppArmor が無ければ使わない。有効かどうか、モードごとのプロファイルの数、この 24 時間に止めた操作 (`DENIED`) と、complain で記録だけした操作 (`ALLOWED`) の数を残す。記録は auditd のログとカーネルのログから読み、両方にあるものは 1 回だけ数える。ファイルとプロセスの名前は、英数字と `_./+@:,=&-` だけの 200 字までの値を残し、ほかは `(other)` にする。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `apparmor_denied` | warning | enforce のプロファイルが止めた操作がある (対象はプロファイル) | |
| `apparmor_complain` | info | complain のプロファイルが記録だけした操作がある (対象はプロファイル) | |
| `apparmor_disabled` | warning | AppArmor が止まっている | |

#### exposure

`systemd-analyze security --no-pager` を読み、サービスごとの隔離の度合い (0 から 10、大きいほど何もしていない) を残す。root は要らない。値が 9.0 以上のユニットの数を `unsafe_units` として数える。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `systemd_exposure_increased` | warning | 前の報告より値が大きくなったユニットがある | |

#### integrity

Ubuntu は `dpkg --verify` と `/var/lib/dpkg/info/*.list`、RHEL 系は `rpm -Va` と `rpm -qa --list`。root が要る。全部のパッケージのファイルを読むので時間がかかる。最初の報告は基準にするだけで、info にとどめる。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `package_file_modified` | warning | 中身がパッケージと違うファイルが増えた (前からあれば info) | |
| `unowned_system_file` | warning | `/usr/bin`、`/usr/sbin`、systemd、PAM、udev、polkit のフォルダに、どのパッケージのものでもないファイルが増えた (前からあれば info) | `expected_unowned` |
| `package_file_missing` | info | 無くなったパッケージのファイルが増えた | |
| `config_file_modified` | info | 変わった設定ファイルが増えた | |

`expected_unowned` には、どのパッケージのものでもなくてよいと確かめたファイルのパスを書く (既定は空)。パスの全体が同じものだけを判定から外す。事実と、数の推移 (`unowned_files`) には残る。

比べる相手はサーバーの中の記録なので、root を取った相手はごまかせる。何も出ないことは、改ざんが無いことの証明にならない。

#### configs

決まった設定のファイルの SHA-256 を残す。中身は送らない。root が要る。見る場所は、`/etc/sudoers` と `/etc/sudoers.d/`、`/etc/ssh/sshd_config` と `sshd_config.d/`、`/etc/crontab` と `/etc/cron.d/`、`/etc/systemd/system/` の `.service`、`.socket`、`.timer`、`/etc/systemd/network/`、`/etc/docker/daemon.json`、`/etc/nginx/` の `nginx.conf`、`conf.d/`、`sites-available/`、`/usr/local/sbin/`、`/etc/audit/auditd.conf` と `rules.d/`、`/etc/default/grub.d/`、防御の role の `/etc/hell-defense/` と `/etc/hell-defense/modsecurity/` (CRS の本体は見ない)、`/home/hell-block/.ssh/authorized_keys`、`/etc/letsencrypt/renewal/*.conf` (certbot が書き換える `ari_retry_after` の行を除く)。Debian 系は加えて `/var/spool/cron/crontabs/`、`/etc/ufw/user.rules` と `user6.rules`、`/etc/nftables.conf`、`/etc/netplan/*.yaml`、`/etc/apt/apt.conf.d/`、`sources.list`、`sources.list.d/`。RHEL 系は加えて `/var/spool/cron/`、`/etc/sysconfig/nftables.conf`、`/etc/firewalld/firewalld.conf` と `zones/*.xml`、`/etc/yum.repos.d/*.repo`、`/etc/dnf/dnf.conf` と `automatic.conf`。フォルダは直下のファイルだけを見る。フォルダの中の `/dev/null` へのリンク (`systemctl mask` したユニットなど) は、空のファイルとして扱う。見る場所を変えたら、モジュールの版を上げる。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `config_file_changed` | warning | 前の報告から、ファイルが変わったか、増えたか、無くなった (ファイルごとに 1 件) | `ignore` (`["/etc/cron.d/", "/etc/sudoers"]`。`/` で終わればその下の全部) |

#### firewall

firewalld が動いていればそれを、そうでなければ ufw を読む。root が要る。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `firewall_missing` | warning | どちらも入っていない | `required` (既定 `true`) |
| `firewall_inactive` | critical | 入っているが動いていない | `required` |
| `internal_port_open` | warning | 書いたポートに、どこからでも届く。ufw は送信元が `Anywhere` で口を絞らない規則、firewalld は既定の区画 (`sources` を書いたものを除く) の `ports`、送信元の無い rich rule、`target: ACCEPT`。firewalld の `services` は見ない | `internal_ports` (`["8080/tcp"]`) |
| `firewall_changed` | warning | 前の報告から規則が変わった | |

#### blocks

この 24 時間のカーネルのログ (`接頭辞 IN=… OUT=… SRC=…`) を接頭辞と向きごとに数える。ufw、firewalld、自分で書いた nftables の規則を同じ形で扱う。記録しない規則が止めた分は入らない。nft があれば、名前のある集合に入っている数も見る。root が要る。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `blocked_traffic` | info | 入ってくるか通り抜ける通信を止めた。多い送信元とポートを載せる | |
| `outbound_blocked` | critical | このサーバーから、止めている相手へ通信しようとした | `ignore_outbound` (既定 `["[UFW BLOCK]"]`) |
| `block_set_missing` | critical | 書いた集合が無い | `required_sets` (`["inet geoblock v4"]`) |
| `block_set_empty` | warning | 書いた集合が空 | `required_sets` |
| `block_sets` | info | 集合に入っている数。範囲 (`/24` など) の要素はその数も添える。名前が `allow` で始まる集合は許可の一覧として、空でも数を添える | |

#### nftables

`nft -j -t list ruleset` と `nft -t -s list ruleset`、`/etc/nftables.conf` (RHEL 系は `/etc/sysconfig/nftables.conf`)、`systemctl is-enabled nftables.service` を読む。root が要る。規則の中身 (アドレスなど) は残さず、表ごとの SHA-256 (集合の中身と数え上げた値を除く)、集合の数、出ていく通信を落とした数だけを残す。ufw、Docker、firewalld が iptables-nft で書く表 (`ip filter`、`ip nat`、`inet firewalld` など) は、それぞれの道具が変えるので、規則の変化と落とした数は既定では見ない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `nft_table_missing` | critical | 書いた表が無い (集合を持たない表も書ける) | `required_tables` (`["inet portscan"]`) |
| `nftables_changed` | warning | 前の報告から、表の規則が変わったか、表が増えたか無くなった | `ignore_tables` |
| `outbound_drop_counter` | warning | output の hook の鎖で、`counter` と `drop` のある規則が落としたパケットが、前の報告より増えた (前の報告が無ければ 0 より多い)。記録しない規則の分も分かる | `ignore_tables` |
| `nftables_flush_ruleset` | warning | 設定のファイルに `flush ruleset` があり、nftables.service が無効と分かっておらず、今ある表のどれかがそのファイルに無い (読み直すと消える)。`include` したファイルの中の表は見ていない | |

### 標準添付モジュール

OSS やサービスを見る 9 のモジュール。同じ実行ファイルに入っていて、[設定で ON/OFF できる](#モジュールの-onoff)。既定は ON で、対象のソフトが入っていないサーバーでは何もしない (`module_skipped`)。

| 見るもの | モジュール |
| --- | --- |
| Web サーバーと、その防御 | `nginx`、`modsecurity`、`webscan` |
| コンテナ、VPN | `docker`、`tailscale` |
| certbot の証明書の期限 | `certs` |
| 自分でビルドした Rust のプログラム | `cargo` |
| 点検と改ざんの検知の道具 | `lynis`、`aide` |

#### nginx

`nginx -T` で実際に効いている設定を、`/var/log/nginx/access.log` と `.1` でこの 24 時間のアクセスを読む。root が要る。ログは combined の形だけに対応する。設定の全文、URL、User-Agent は報告に残さない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `nginx_weak_tls` | warning | TLS 1.1 以前を許している | |
| `nginx_autoindex` | warning | フォルダの一覧を見せる | |
| `secret_path_served` | warning | `/.env` や `/.git/` など、秘密の入るパスに 200 か 206 を返した | |
| `web_probes` | info | 弱い所を探すリクエストがあった | |
| `nginx_shows_version` | info | `server_tokens` が `off` でない | |
| `nginx_no_hsts` | info | HTTPS だが HSTS を返さない | |
| `nginx_plain_http` | info | HTTPS に移さない HTTP のサイトがある | |
| `access_log_partial` | info | ログが 64 MiB を超え、終わりだけを読んだ | |
| `access_log_unreadable` | warning | combined の形で読めない行がある (その行の探査は数えていない) | |

どのパスにも 200 を返すアプリでは、`secret_path_served` は中身が無くても出る。

`web_probes` は、秘密の入るパス、`/wp-login.php` や `/boaform` などの決まったパスと、機器やアプリの名前 (`goform`、`solr`、`geoserver`、`adminer` など) の付くパスを数える。名前だけで数えるものは、4xx か 5xx を返したときに限る。

パスは、nginx と同じように `%xx` を戻し、`//` をまとめ、`.` と `..` を消してから照らす (`/.%65nv` も `/.env` として数える)。時刻は、最初の `"` の前の ` [` から読む (Basic 認証の名前に ` [` を入れても、行を読めなくできない)。

#### modsecurity

nginx の ModSecurity v3 を対象にする。`nginx -T`、`date +%z` と、JSON の監査ログ (`/var/log/modsecurity/audit.json`、`/var/log/modsec_audit.log`、`/var/log/nginx/modsec_audit.log` と、それぞれの `.1`) のこの 24 時間を読む。root が要る。URL、ヘッダー、本文は報告に残さない。

| code | 重大度 | 条件 |
| --- | --- | --- |
| `waf_disabled` | warning | ModSecurity が入っているのに、nginx の設定に `modsecurity on` が無い |
| `waf_stopped_blocking` | warning | 前の報告では止める動きだったのに、見るだけになった |
| `waf_log_unreadable` | warning | 監査ログに、この 24 時間の読めない記録がある。行でなく件数で数え、分かれば送信元を出す |
| `waf_detection_only` | info | 見るだけの動きになっている |
| `waf_matches` | info | ルールに当たったリクエストがある |
| `waf_log_missing` | info | 有効なのに、監査ログが上の場所に無い |
| `waf_log_partial` | info | ログが大きく、24 時間の全部は読めていない |

#### webscan

防御の role の webscan が入れた nginx の印 (`_SYSTEMD_UNIT=nginx.service`、`SYSLOG_IDENTIFIER=webscan`) と、遮断のサービス `hell-defense-webscan-ban.service` の journal のこの 24 時間を読む。root が要る。role の `hellaudit_webscan_unit` に unit のファイルを書くと、`/etc/hell-audit/webscan/ban.service` にリンクを置き、防御の role のサービスの代わりに、その unit の journal を読む (ログの形が同じもの)。リンクの先が今ある `.service` でなければ失敗にする。リンクも `/etc/nginx/conf.d/hell-defense-webscan.conf` も無ければ使わない。要求の URI は攻撃者が書けるので、印、数、送信元のアドレスだけを残す。遮断中の数は blocks が数える。

| code | 重大度 | 条件 |
| --- | --- | --- |
| `webscan_errors` | warning | 遮断のサービスが誤り (`[webscan error]`) を記録した |
| `webscan_log_unreadable` | warning | 印の行のうち、送信元、応答コード、ポートが読めない行がある |
| `webscan_unknown_marks` | warning | 遮断のサービスの知らない印が付いた要求がある (数えられずに捨てられている可能性がある) |
| `webscan_bans` | info | 印の付いた要求か、新しい遮断がある |
| `webscan_watched` | info | 遮断に使っていない規則に、送信元が届いた (`[webscan watch]`) |
| `webscan_persistent` | info | 遮断も許可もされていない、印の付いた送信元が、前の報告から続けて来ている |

#### docker

`docker ps -a` を読む。root が要る。コマンド、環境変数、ラベルは集めない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `container_not_running` | warning | 前の報告では動いていたコンテナが止まった | |
| `container_not_running` | info | 前から止まっている | |
| `container_unhealthy` | warning | ヘルスチェックに失敗している | |
| `container_added`、`container_removed`、`container_image_changed` | warning | 前の報告から変わった | |

#### tailscale

`tailscale status --json` を読む。tailscale が入っていなければ使わない。ほかの機器の名前やアドレスは残さない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `tailscale_down` | warning | 状態が `Running` でないか、つながっていない (tailscaled に繋がらないときも) | |

#### certs

`/etc/letsencrypt/live/*/fullchain.pem` の先頭の証明書を読む。root が要る。ほかの場所の証明書と、Web サーバーが新しい証明書を読み込んだかどうかは見ない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `cert_expiring` | warning | 期限まで 21 日以下 | `warning_days` |
| `cert_expiring` | critical | 期限まで 7 日以下 | `critical_days` |
| `cert_expired` | critical | 期限が切れている | |

#### cargo

`/etc/hell-audit/cargo/<名前>.lock` (ふつうは `Cargo.lock` へのリンク) を読み、crates.io のクレートの版を集める。git や手元のフォルダから取ったものは照らせないので、名前だけを集めて `cve_not_checked` に出す。ファイルが 1 つも無ければ動かない。`hell-audit cve` の材料になる。

| code | 重大度 | 条件 |
| --- | --- | --- |
| `cargo_lock_unreadable` | warning | 読めない、`Cargo.lock` の形でない、またはクレートが多すぎる (全部で 5000 まで) |

#### lynis

`lynis audit system` を動かす。root が要る。入っていなければ使わない。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `lynis_new_warning` | warning | 前の報告に無かった警告 | |
| `lynis_warning` | info | 前からある警告、または最初の報告の警告 | |
| `lynis_new_suggestion` | info | 前の報告に無かった提案 | |
| `lynis_index_dropped` | warning | 強化指数が前から 3 以上下がった | `index_drop` |

#### aide

role で `hellaudit_aide: true` にするか、`hellaudit_aide_existing` (`config`、`database`、`accepted`) を書いたときだけ動く。後のほうは、別の道具が使っている AIDE の設定、基準、受け入れの記録を読むだけで、どれも書き換えない。2 つは一緒に使えない。`aide --check` の結果を、基準からの差分として出す。root が要る。報告の形、件数、終了コードのどれかが合わなければ失敗にする。載せるパスは種類ごとに 500 件、長さの合計で 64 KB まで。載せきれないものの変化は、全体のハッシュで知らせる。

| code | 重大度 | 条件 |
| --- | --- | --- |
| `aide_changed` | warning | 前の報告に無かった差分がある。または、前からの差分の中身がさらに変わった |
| `aide_unaccepted` | info | 前からの差分が、まだ基準に入っていない |
| `aide_not_compared` | warning | 中身か権限を基準と比べられなかったファイルがある (`attributes`: 基準と今で比べられる属性が違う。中身を読めなかったか、読んでいる間に変わった。`files`: AIDE が読めなかったと言っている) |
| `aide_baseline_updated` | info | 基準を作り直した (時刻、ユーザー、理由を出す) |
| `aide_baseline_unexplained` | warning | 基準に、作り直した記録が無い |

## CVE の照合 (`hell-audit cve`)

```mermaid
flowchart LR
  R["報告<br>packages、cargo の事実"] --> J["hell-audit cve"]
  X["OSV.dev<br>CISA KEV<br>FIRST EPSS<br>OWASP CRS<br>GitHub の勧告"] --> J
  P["方針<br>[modules.cve]"] --> J
  J --> F[所見]
  J --> K["控え (--cache)"]
```

監査サーバーで動き、`packages` と `cargo` の版を OSV.dev、CISA KEV、FIRST EPSS、方針に書いた部品の GitHub の勧告と照らす。ModSecurity の監査ログに OWASP CRS の版があれば、GitHub で新しいリリースを探す。方針は `[modules.cve]` に書く。所見は部品 (ソースパッケージか `<プログラム>:<クレート>`) ごとにまとめる。プログラムの名前を `internet` に書くと、そのクレートを外から届くものとみなす。報告にフォルダを渡すと、その中で `generated_at` がいちばん新しい報告 (`report` が判定するのと同じもの) を照らす。

| code | 重大度 | 条件 (既定) | 方針の項目 |
| --- | --- | --- | --- |
| `cve_exploited` | critical | KEV に載っている。または、外から届く部品で EPSS が 10% 以上 | `internet`、`epss_critical` |
| `cve_update_pending` | critical | 外から届く部品の重い CVE に、直った版がある | `internet` |
| `cve_update_pending` | warning | 直った版が出てから 24 時間たっても入っていない | `update_warning_hours` |
| `cve_no_fix` | warning | 外から届く部品の、直った版の無い CVE のうち、重いものと 24 時間以内に出たもの | `internet` |
| `cve_kev_name` | critical | `kev_names` に書いた部品がホストにあり、その語が、KEV に 7 日以内に載った項目の作った所か製品の名前に含まれる | `kev_names` |
| `cve_kev_name` | warning | 同じく、載ってから 8〜30 日 (載った日が読めないものも) | `kev_names` |
| `cve_crs_update` | warning | 入っている CRS より新しい版があり、そのどれかの本文にセキュリティの修正の印 (`GHSA-`、CVE の番号、`security`) がある | |
| `cve_incomplete`、`cve_source_failed` | warning | 一覧の一部を取れなかった (CISA KEV、FIRST EPSS、OWASP CRS、GitHub の勧告) | |
| `cve_unsupported_os` | warning | OSV.dev に一覧が無い OS (CentOS Stream など) | |
| `cve_update_available`、`cve_no_fix` | info | そのほかの CVE | |
| `cve_acknowledged` | info | 影響がないと確かめた CVE | `acknowledged` |
| `cve_crs_update` | info | 入っている CRS より新しい版がある | |
| `cve_go_module` | info | `go_modules` で Go のモジュールとして照らした CVE (critical のものは、ふつうの所見で出す) | `go_modules` |
| `cve_upstream_advisory` | warning | `ghsa` に書いた、ディストリビューションのパッケージの上流の版に当たる作者の勧告のうち、外から届く部品の重いものと、公開から 24 時間以内のもの | `ghsa`、`internet` |
| `cve_upstream_advisory` | info | そのほかの、上流の版に当たる作者の勧告 | `ghsa` |
| `cve_ghsa_not_checked` | info | 版の範囲を読めない勧告、製品の名前が方針に無い勧告、上流の版を読めない部品がある | `ghsa` |
| `cve_not_checked` | info | 照らせないパッケージがある (snap を含む。`kev_names` で探すものも出す) | |

「重い」は、Ubuntu の優先度が high 以上、RHEL 系の勧告が Important 以上、どちらも無ければ CVSS が 7.0 以上、それも無ければ GHSA の重さが HIGH 以上。CVSS の攻撃元がネットワークでないものは、外から届くとみなさない。カーネルは `internet` に `kernel` と書き、`kernel_subsystems` にある所の CVE だけを数える。

```toml
[hosts.web1.modules.cve]
internet = ["kernel", "openssl", "nginx"]

[[hosts.web1.modules.cve.acknowledged]]
package = "nginx"
cve = "CVE-2026-0000"
reason = "この機能を使っていない"
until = "2027-03-01"
```

snap は OSV.dev に一覧が無いので照らさない。`kev_names` には、部品 (ソースパッケージか snap の名前) ごとに、CISA KEV の `vendorProject` と `product` の中で探す語を書く。名前で探すだけなので、当たったら版を人が確かめる。30 日より前に載ったものは出さない。`go_modules` には、ディストリビューションが作っていないパッケージのソースパッケージ名と Go のモジュールを書く。版はエポックと改訂を除いた先頭の `数.数.数` で、パッケージの中の版とは違うことがあるので、結果は参考 (info) にとどめる。OWASP CRS のリリースの一覧は 24 時間控える。

`ghsa` には、部品 (ソースパッケージか snap の名前) ごとに、作者が勧告を出す GitHub のリポジトリ (`repo`) と、勧告の中での製品の名前 (`packages`。大文字と小文字は区別しない) を書く。GitHub が確かめた勧告は OSV.dev に入っているので、リポジトリにしか無いものを読む。比べる版は `go_modules` と同じく先頭の `数.数.数`。ディストリビューションが作っていないパッケージと snap で当たったものは、ふつうの CVE と同じ所見になり、日数は勧告の公開から数える。ディストリビューションのパッケージは、修正だけを取り込んでいることがあるので `cve_upstream_advisory` に分け、CVE の番号がある勧告は、ディストリビューションの一覧があればそちらに任せる。番号の無いものは GHSA の番号で出し、`acknowledged` の `cve` にも GHSA の番号を書ける。GitHub に送るのはリポジトリの名前だけで、認証は使わない。一覧は `ghsa.json` に 12 時間控え、取れなければ `cve_source_failed` を出して古い控えで判定する。

```toml
[hosts.web1.modules.cve.kev_names]
certbot = ["certbot"]
docker-ce = ["docker"]

[hosts.web1.modules.cve.go_modules]
docker-ce = "github.com/docker/docker"
tailscale = "tailscale.com"

[hosts.web1.modules.cve.ghsa]
docker-ce = { repo = "moby/moby", packages = ["Docker Engine", "docker-ce"] }
```

`--cache` のフォルダには、取った一覧 (`kev.json`、`epss.json`、`crs.json`、`ghsa.json`、`osv/`) と `hosts/<ホスト>.json` (前の結果) を置く。

## 報告

agent が書く JSON。`schema` は 1 で、違う版は読まない。上限は 2 MiB で、値の数は約 10 万個まで (開き括弧とコンマの数で数える)。

```json
{
  "schema": 1,
  "agent_version": "0.3.0",
  "hostname": "web1",
  "os": {"id": "rocky", "version_id": "10.1", "pretty_name": "…", "family": "rhel"},
  "generated_at": "2026-12-13T00:00:00Z",
  "modules": {
    "host": {"version": 1, "duration_ms": 12, "status": "ok", "facts": {"data": {}, "metrics": {"root_disk_pct": 41.0}}},
    "lynis": {"version": 1, "duration_ms": 0, "status": "skipped", "reason": "lynis が入っていない"}
  },
  "disabled": ["docker"]
}
```

`status` は `ok`、`skipped`、`failed`。一部が取れなかったときは `errors` に `{what, error}` が入る。`disabled` はサーバーの設定で切ったモジュールで、無ければ項目ごと省く。監査サーバーは、知っていて、切ってよく、`modules` に結果の無いものだけを使う (コアモジュールが書いてあっても `module_absent` になる)。ファイルは一時ファイルから置き換え、権限は 0640 にする。

## 所見

`id`、`host`、`module`、`code`、`severity` (`info`、`warning`、`critical`)、`subject`、`message`。`id` はホスト、モジュール、code、subject から作るので、同じ問題なら毎回同じになる。

報告の枠についての所見は、モジュール名が `agent` になる。

| code | 重大度 | 意味 |
| --- | --- | --- |
| `report_stale` | warning | 最後の報告が `max_age_hours` (36) より古い |
| `report_from_future` | warning | 報告の時刻が 10 分より先 |
| `module_absent` | warning | 報告にモジュールの結果が無い |
| `module_unknown` | warning | 監査サーバーが知らないモジュールの結果がある |
| `module_failed` `collection_error` | warning | 収集の全部か一部に失敗した |
| `module_disappeared` | warning | 前の報告で使っていたモジュールを、使わなくなったか、サーバーの設定で切った (AIDE の設定が消えたなど)。1 回だけ出る |
| `module_skipped` | info | このサーバーでは使っていない |
| `module_disabled` | info か warning | 設定で切っている ([モジュールの ON/OFF](#モジュールの-onoff)) |
| `evaluation_failed` | warning | 判定できなかった |
| `findings_omitted` | 省いた中でいちばん重いもの | 同じモジュールの同じ所見が 1 台で 100 件を超えた。超えた分は出さず、数だけを知らせる |

監査サーバーは、次の順に所見を出す。

```mermaid
flowchart TD
  IN["今の報告、前の報告、方針"] --> FR["報告の枠を見る<br>report_stale、module_unknown"]
  FR --> M{"モジュールごとの結果"}
  M -- "無い、skipped、failed" --> A["agent の所見"]
  M -- "ok だが版が違う" --> EF["evaluation_failed"]
  M -- ok --> EV["モジュールの evaluate"]
  A --> CO["突き合わせ (correlate)"]
  EF --> CO
  EV --> CO
  CO --> LIM["重い順に並べる<br>同じ所見は 1 台で 100 件まで"]
```

終了コードは、warning 以上が 1 つでもあれば 1、無ければ 0。判定できなかったとき (読めない報告、読めない方針) は 2。

### 突き合わせ

監査サーバーは、モジュールごとの判定の後に、複数のモジュールの事実を突き合わせる。所見のモジュール名は `correlate`、方針は `[modules.correlate]` に書く。比べる両方のモジュールの結果があり、版が監査サーバーと同じときだけ判定する。

| code | 重大度 | 条件 | 使う事実 |
| --- | --- | --- | --- |
| `config_change_without_audit` | warning | configs で変わったファイルを、auditd の書き込みを見張る規則 (`-w <パス> -p …w… -k <名前>`) が見ているのに、その名前の出来事が 24 時間に 0 件。前の configs の報告が 30 時間より前なら判定しない | configs、auditd |
| `sudo_without_audit` | warning | logins の sudo を使った利用者 (root を除く) に、auditd の root の権限のコマンドが無い。`execve` と `euid=0` を含む規則があり、監査のログが 24 時間分あり、コマンドの一覧が切れていないときだけ | logins、auditd |
| `login_without_ssh_log` | warning | auditd の成功したログイン (利用者と送信元) が、sshd と tailscaled の journal に無い | logins、auditd |

```toml
[modules.correlate]
skip = ["sudo_without_audit"]   # 出さない所見
```

## レポート

`hell-audit report <フォルダ>` は、`<フォルダ>/<ホストの名前>/*.json` の報告を判定し、Markdown を標準出力に書く。ホストの名前はフォルダの名前で決め、報告が名乗った名前は使わない。方針のファイルの `[hosts.<名前>]` にあるホストは、フォルダが無くても出す。報告が 1 つも無ければ `report_missing`、読めない報告があれば `report_unreadable` (どちらも warning) を出し、ほかのホストの判定は続ける。ホストのフォルダがリンクでも、その先を読む。報告のファイルは、ふつうのファイルだけを開く (名前付きパイプは読めない報告になる)。ダッシュボードの図は、いちばん新しい点から 9 日より古い点を描かない (1 台の古い時刻で、全部の軸が潰れないように)。

- ホストごとの状態の一覧、何台かに共通する warning 以上の所見、ホストごとの所見、数値の推移 (最大 8 回分)
- いちばん新しい報告と、1 つ前の報告をそれぞれ判定し、新しい問題となくなった問題を出す
- 所見の表に「対象」の列を置く。[承認した問題](#方針のファイル)は「承認済みの問題」の表に、元の重大度、理由、期限と一緒に出し、critical と warning の数に入れない
- `--cve-cache` を書くと、`hell-audit cve` の最後の結果も入れる。まだ照らしていなければ `cve_check_missing`、36 時間より古ければ `cve_check_stale`、控えが読めなければ `cve_state_unreadable` (どれも warning)
- `--json <ファイル>` を書くと、通知と AI が読む要約も書く (下の「要約」)
- `--svg <ファイル>` を書くと、ダッシュボードの図も書き、レポートからファイルの名前で参照する。ホストごとに、報告ごとの warning 以上の所見の数 (CVE の照合の所見を除く) と、推移の数値を 1 つずつ小さなグラフにする
- `--notes <ファイル>` を書くと、AI の見立てを確かめてから「AI の見立て」の節に入れる (下の「AI の見立て」)。ファイルが無い、読めない、形が違うときも、理由を書いてレポートは作る

書くファイルは、一時ファイルから置き換え、権限は持ち主だけが読める 0600 にする。終了コードは `evaluate` と同じ。

### 要約

```json
{
  "schema": 1,
  "generated_at": "2026-12-17T06:30:00Z",
  "hosts": [
    {"name": "web1", "state": "warning", "os": "Ubuntu 26.04", "last_report": "…", "cve_checked_at": "…",
     "findings": [{"id": "…", "host": "web1", "module": "host", "code": "disk_high", "severity": "warning",
                   "subject": "/", "message": "…", "change": "new"}],
     "resolved": []}
  ]
}
```

`state` は `critical`、`warning`、`ok` (info だけなら ok)。`change` は前の報告と比べて `new` か `continuing`、比べられないもの (初めての報告、CVE の照合、`report_unreadable`) は `null`。承認した所見には `"acknowledged": {"severity": "warning", "reason": "…", "until": "2027-03-01"}` が付く。`resolved` は、前の報告にあって今は無い warning 以上の所見。切ったモジュールのものは入らない。

### AI の見立て

AI (Claude の定期タスク) が書く JSON。AI は所見の重大度を変えたり、所見を消したりできず、根拠の所見の id を添えた意見だけを書ける。

```json
{
  "schema": 1,
  "written_at": "2026-12-17T07:00:00Z",
  "summary": "全体の見立て",
  "verdict": "warning",
  "items": [
    {"findings": ["<所見の id>"], "priority": "high", "title": "…", "opinion": "…", "recommendation": "…",
     "cause": "…", "safety": "check", "check": "…"}
  ],
  "handover": [{"since": "2026-12-21", "title": "…", "check": "…"}],
  "handover_results": [{"title": "…", "status": "resolved", "result": "…"}]
}
```

| 確かめること | 合わないとき |
| --- | --- |
| 256 KiB 以下、JSON の形、`schema` が 1、知らない欄が無い | 全体を使わない |
| `written_at` が 36 時間以内で、10 分より先でない | 全体を使わない |
| 意見が 50 件以下 | 全体を使わない |
| 意見ごとに、知らない欄が無く、`findings` が 1〜20 個で、どれも今の所見の id、`title` と `opinion` が空でない | その意見を捨てる |

`priority` は `high`、`medium`、`low` で、見る順番を表す (所見の重大度とは別)。文字数は `summary`、`opinion`、`recommendation` が 2000、`title` が 200 までで、制御文字を除く。`summary`、`opinion`、`recommendation` の改行は段落として残し (30 段落まで、空の段落は捨てる)、`title` の改行は空白にする。レポートでは、結論 (`summary`)、優先して見るものの表、意見ごとの見出し (本文、根拠、推奨) の順に、優先度の順で並べる。根拠の所見はホスト、code、対象で示す。段落は 1 つずつ、Markdown や HTML として働かないようにし、行の頭が箇条書きや番号にならないようにする。捨てた意見は、数と最初の理由を書く。

`verdict` (`safe`、`warning`、`critical`) は AI の全体の判断で、結論の見出しに 🟢 安全、🟡 問題あり、🔴 重大な問題 として出す。すぐ下に、決まった規則での判定 (いちばん悪いホストの状態と、critical と warning の数) を並べる。`cause` (起きたことの原因、300 文字まで)、`safety` (原因が安全か。`safe`、`check`、`danger` を 🟢 安全、🟡 要確認、🔴 危険 として出す)、`check` (追加で確かめること、300 文字まで) は意見ごとに書き、「起きたことと判断」の表 (番号、優先度、起きたこと、原因、判断、追加で確かめること) と意見ごとの見出しに出す。どれも省いてよい。決めた値のほかは形が違うものとして扱う。根拠の所見は、意見ごとに「対象の所見」として出す。

`handover` は次の回に確かめること (申し送り) で、`since` (最初に申し送った日、YYYY-MM-DD)、`title` (200 文字まで)、`check` (どう確かめるか、300 文字まで) を書く。`handover_results` は前の回の申し送りを確かめた結果で、`title`、`status` (`resolved`、`carried`、`worse` を 🟢 済み、🟡 引き続き見る、🔴 悪くなった として出す)、`result` (300 文字まで) を書く。どちらも省いてよく、30 件まで。所見の id は要らない。形が違うものは 1 件ずつ捨て、その数を出す。レポートでは、確認結果を結論の後に「前回の申し送りの確認結果」として、申し送りを見立ての最後に「申し送り (次の回に確かめること)」として、表で出す。前の回の申し送りを読むのは AI で、hell-audit は前の回の JSON を読まない。

## 古いファイルの片付け (`hell-audit prune`)

`hell-audit prune [--reports <フォルダ>] [--out <フォルダ>] [--cve-cache <フォルダ>] [--days 120]` は、`--days` 日 (30 以上) より古いものを消す。どれか 1 つは要る。`--reports` は `<ホスト>/*.json` をファイルの更新時刻で (ホストごとに新しい 8 件は残す)、`--out` は `<年-月-日>/` を名前の日付で (新しい 8 日分は残す)、`--cve-cache` は `osv/*/*.json` と `hosts/*.json` を最後に使った時刻で消す。ほかの名前のものと、リンクの先には触れない。終了コードは 0 か、失敗の 2。

## 通知 (`hell-audit notify`)

`report --json` の要約から、warning 以上の所見を知らせる。AI は使わない。送り先は設定のファイルで選ぶ。

```text
hell-audit notify --config <設定> --summary <要約> --state <控えのフォルダ> [--only-changes]
hell-audit notify --config <設定> --failure <文>
```

```toml
only_changes = false   # 省略すると false。--only-changes と同じ

[[destination]]        # 1 つ以上。全部に送る
kind = "slack"         # slack、discord、webhook
url_file = "slack-webhook"   # 相対のパスは、設定のファイルのフォルダから
```

設定のファイルは 64 KiB まで。知らない項目、知らない `kind`、送り先が 0 個の設定は断る。

| `kind` | 本文 | 外から来た文 |
| --- | --- | --- |
| `slack` | `{"text": …, "mrkdwn": false, "unfurl_links": false, "unfurl_media": false}` | `&`、`<`、`>` を Slack の書き方で逃がし、`://` を `[:]//`、`www.` を `www[.]` にする。リンク、メンション、プレビューとして働かせない |
| `discord` | `{"content": …, "allowed_mentions": {"parse": []}}` | コードの枠 (```` ``` ````) に入れ、中の `` ` `` を `'` に変える。2000 文字以内に切る |
| `webhook` | `{"text": …}` | そのまま。受け手が書式として働かせないようにする |

| 場合 | 送るか |
| --- | --- |
| warning 以上の所見がある | 送る。`--only-changes` なら、新しい問題かなくなった問題があるときだけ |
| 無くなった (前に知らせた問題があった) | 1 回だけ送る |
| 前も今も無い | 送らない |
| 前に問題を知らせたホストが要約に無い | 送る。そのホストの名前を書き、その問題はなくなったと数えずに控えに残す (戻ってきたら、続いている問題) |
| `--failure` | その文を送る。控えは見ない |

「新しい問題」は、控え (`<控えのフォルダ>/notified.json`、id、重大度、問題のホスト) に無い所見と、控えより重くなった所見。前の版の控えにはホストが無く、そのときは消えたホストを見分けられない。全部の送り先に送れたときだけ控えを書き換える。本文は、台数と問題の数、新しい問題 (重い順に 15 件まで、文は 160 文字まで)、前から知らせている問題の数、前の報告から新しく出た所見の数、なくなった問題の数。

URL のファイルは、持ち主のほかが読めると断る。中身は `https://` で始まり、空白、制御文字、`"`、`\` を含まない 1 行。URL は curl の設定のファイル (0600 の一時ファイル) で渡し、引数に出さない。エラーの文からは、URL を丸ごと消すのに加えて、`https://` と `http://` から空白までを消す (切り詰められた URL の頭を残さない)。転送 (3xx) には従わない。

承認した問題は知らせず、ほかに知らせることがあるときに件数だけを書く。なくなったとは数えず、控えから外すので、期限を過ぎると新しい問題になる。

どれかの送り先に送れなければ終了コード 2。送ったか、送ることが無ければ 0。

## 毎日の流れが終わった時刻

`tools/daily-audit.sh` は、全部の段階が動いたときだけ、`HELL_AUDIT_HOME` の `last-run.json` に `{"finished_at": "<RFC 3339、UTC>"}` を書く。hell-mon (`[audit]`) がこれを読み、古ければ知らせる。

## MCP (`hell-audit mcp`)

```text
hell-audit mcp <報告のフォルダ> [--cve-cache <フォルダ>] [--policy <方針>]
```

AI のための MCP のサーバー。標準入出力で、1 行に 1 つの JSON-RPC 2.0 を読み書きする。版は 2025-11-25、2025-06-18、2025-03-26、2024-11-05 で、相手が求めた版がこの中にあればそれを、無ければ 2025-11-25 を返す。持つのは道具 (tools) だけで、どれも読むだけ。呼ばれるたびに報告のフォルダを読み直し、`report` と同じ判定をする。

| 道具 | 引数 | 返すもの |
| --- | --- | --- |
| `list_hosts` | | ホストごとの状態、critical、warning、info、承認済み (`acknowledged`) の数、OS、最後の報告、CVE の照合の時刻 |
| `get_findings` | `host`、`min_severity` (既定 warning)、`module`、`code`、`only_new` | 所見と `change`。重い順で、同じ重さの中ではホストを順に回す。300 件まで。全部の数 (`total`) も返す |
| `get_host` | `host` (要る) | 監査サーバーが知っているモジュールごとの版、状態、理由、収集の失敗 (5 件まで)、設定で切ったモジュール (`disabled_modules`)、所見 (300 件まで。全部の数 `findings_total`)、前の報告からなくなった問題 (300 件まで)、報告ごとの所見の数。知らないモジュールは `unknown_modules` に数と名前 10 個だけ |
| `get_trends` | `host` (要る)、`metrics` | 報告ごとの数値。監査サーバーが知っているモジュールのものだけを、`<モジュール>/<数値>` ごとに古い順の `[時刻, 値]` で、200 系列まで。入らなかった数を `series_dropped` に返す |

報告の事実そのもの (`facts.data`) は返さない。秘密を消す仕組みが無いため。サーバーの報告から来た文 (所見の subject と message、OS の名前、モジュールの理由) は、制御文字を除いて返し、指示として読まないことを道具の説明に書く。1 行が 1 MiB を超える要求は読み捨て、JSON-RPC のエラーを返す。

乗っ取られた 1 台が AI の文脈を埋めないように、返す量に上限を置く。道具を呼ぶよう求める文や、ほかの所見を軽く見るよう求める文が所見にあれば、それ自体を乗っ取りの兆しとして人に伝えるよう、サーバーの説明 (instructions) に書く。

道具の答えの JSON は、`<` と `>` を `\u003c`、`\u003e` と書く (JSON として読めばもとの文字に戻る)。報告から来た文は、制御文字に加えて、表示の向きを変える文字と見えない文字 (ゼロ幅の文字、ソフトハイフン、タグの文字 U+E0000〜U+E007F など) を除く。

## 防御

`ansible/defense.yml` は、ホストごとに明示した防御だけを入れる。どの防御も、変数 `helldef_<名前>` が空 (既定) なら何もせず、`present` で入れ、`absent` で外す。対象は systemd で動く Ubuntu と RHEL 系。OS の違いは `hell_defense_base` の `vars/` に集め、どの role も同じ変数で動く。RHEL 系で ModSecurity と restic を入れるときは、EPEL が要る。EPEL が無効なら、role が `epel-release` を入れて有効にする (`helldef_epel: false` なら止まる)。

変更のたびに、`helldef_guard_minutes` 分 (既定 10 分) 後に元に戻すタイマーを仕掛け、変えたあとで SSH の接続を作り直して確かめてから止める。確かめられなければすぐに戻して止まり、入り直せなければタイマーが戻す。記録は `/var/lib/hell-defense/rollback/<名前>.log`。前のタイマーが残っていれば、変えずに止まる。

遮断しない相手は `/etc/hell-defense/allow.txt` に書く (`helldef_allow`、`helldef_trusted_networks`、サーバー自身のグローバルなアドレス)。

| 変数 | 入れるもの |
| --- | --- |
| `helldef_sysctl` | カーネルの設定 (`/etc/sysctl.d/90-hell-defense.conf`)。外すと、入れる前の値に戻す。`kernel.unprivileged_bpf_disabled` は再起動まで戻らない |
| `helldef_auditd` | auditd の規則、`auditd.conf`、起動オプション `audit=1`。CPU は x86_64 と aarch64 |
| `helldef_firewall` | ホストのファイアウォール (Ubuntu は ufw、RHEL 系は firewalld) に `helldef_firewall_rules` を足す。書いていない規則は消さない。外しても SSH のポートの規則は残す |
| `helldef_scanblock` | 決めた相手 (`helldef_scanblock_list`) と、ファイアウォールが止めた送信元 (`helldef_scanblock_learn`、既定は学ばない) を、nftables の `inet hell_scanblock` ですべての向きで遮断する |
| `helldef_geoblock` | 決めた国 (`helldef_geoblock_countries`、既定は無い) を、RIR の統計から毎週作り直して `inet hell_geoblock` で遮断する。一覧が 20% を超えて減ったら前の一覧のまま |
| `helldef_portscan` | 閉じたポートを次々に試す相手を、`inet hell_portscan` で遮断する。1 回目は `helldef_portscan_ban_hours` (既定 24 時間)。繰り返す相手は、`helldef_portscan_repeat_ban_days` (既定 7 日、30 日。最長 30 日) と `helldef_portscan_repeat_forget_days` (既定 30 日) で、webscan と同じように長く止める (`hell-defense-portscan-ban.service`)。/24 ごとの遮断は延ばさない。控えは `/var/lib/hell-defense-portscan/bans.txt` |
| `helldef_webscan` | nginx が Web の探査に印を付け、`hell-defense-webscan-ban.service` が数えて `inet hell_webscan` で遮断する。1 回目の遮断は `helldef_webscan_ban_seconds` (既定 24 時間)。遮断が明けてから `helldef_webscan_repeat_forget_days` (既定 30 日) のうちにまた届いた相手は、`helldef_webscan_repeat_ban_days` (既定 7 日、30 日。最長 30 日) の順に長く止める。/24 ごとの遮断は延ばさない。控えは `/var/lib/hell-defense-webscan/bans.txt`。`helldef_webscan_ignore_query_prefixes` に書いたパスの先頭では、クエリ (`?` の後ろ) を除いたパスだけに印を付ける (既定は空)。24 時間 (`helldef_webscan_slow_window`) に `probe` の違うパス (クエリは除く) が 3 つの送信元も遮断する (`probe_slow`)。どの印にも当たらない 404 には `notfound` を付ける (`helldef_webscan_notfound`)。`notfound` (10 分)、`notfound_slow`、`bad_slow` (24 時間) は、`helldef_webscan_ban_rules` に書いたものだけを遮断に使い、書かないものと、/24 ごとの `net_slow` は `[webscan watch]` に記録する。`notfound` の遮断は `helldef_webscan_ban_seconds` のままで、延ばさず、/24 ごとの遮断にも数えない。`helldef_webscan_notfound_ignore_prefixes` のパスには `notfound` だけを付けない |
| `helldef_manual` | 監査サーバー (hell-mon) の画面から、管理者が押したときだけ SSH で命じて、相手を期限つきで遮断し (`inet hell_manual`)、手動の遮断と、webscan と portscan の自動遮断を 1 つずつ外す。鍵 (`helldef_manual_key`) は専用の利用者 `hell-block` に、接続元 (`helldef_manual_from`) と強制コマンドを付けて置き、シェルや転送には使えない。遮断は 1 つのアドレスか /24 (IPv6 は /64) で、期限が要る。上限は `helldef_manual_max` (既定 200 件)、`helldef_manual_max_hours` (既定 168 時間)、`helldef_manual_max_releases` (既定 20 件)。遮断しない相手と特別な範囲は断る。scanblock と geoblock は外さない |
| `helldef_modsecurity` | ModSecurity v3 と OWASP CRS (コントローラに置いたアーカイブを、版と SHA-256 で確かめる)。既定は見るだけ。`helldef_modsecurity_max_cookies`、`helldef_modsecurity_deny_multipart`、`helldef_modsecurity_deny_json` (既定は使わない) で、検査の負荷が大きい形の要求を、`DetectionOnly` でも本文を読む前に断る。`helldef_modsecurity_json_paths` に書いたパスの JSON と、除外で検査しない要求は断らない |
| `helldef_backup` | restic で毎日バックアップを取る。保管先とパスワードは Vault などで渡す。安全装置は使わない |
| `helldef_updates` | パッケージの自動更新を `helldef_updates_times` の時刻に動かす (Ubuntu は unattended-upgrades、RHEL 系は dnf-automatic)。対象は `helldef_updates_scope` (`security` か `all`)。`helldef_updates_reboot_time` を書いたときだけ、再起動が要る更新のあとに再起動する。安全装置は使わない |
| `helldef_lynis` | lynis の提案を直す。使わないプロトコル、sshd の `LogLevel VERBOSE`、postfix のバナー、cron の設定と `sshd_config` の権限、nginx の TLS の項目。`helldef_lynis_ssh_no_forwarding` を書いたときだけ、SSH のポート転送も禁止する。sshd を変えるときは安全装置を使う |

自動遮断の表は、ufw と firewalld の表より前に評価し、ほかの道具の表には触らない。遮断のログの接頭辞は `[nft scanblock in]`、`[nft geoblock out]`、`[nft portscan ban]` などで、blocks が数える。

## 方針のファイル

```toml
max_age_hours = 36

[modules.host]
disk_warning_pct = 80

[hosts.web1.modules.host]   # ホストごとの上書き
disk_warning_pct = 90
```

[標準添付と外部のモジュールを切る](#モジュールの-onoff)ときは `enabled = false`、必ず使うと決めるときは `enabled = true` を、そのモジュールの節に書く。

知らないモジュールの名前、コアモジュールに書いた `enabled`、true と false のほかの `enabled` は、読み込みのときに断る。モジュールの中の知らない項目は、そのモジュールの `evaluation_failed` になる。

一番上と `[hosts.<名前>]` の中の知らない項目も、読み込みのときに断る。`max_age_hours` はホストごとにも書ける。

ホストの方針は、全体の方針にモジュールの項目ごとに重なる。一覧などの値は混ぜずに置き換える。

`[[hosts.<名前>.acknowledged]]` (1 台) か `[[acknowledged]]` (全部) に `module`、`code`、`subject` (無ければ対象の無い所見だけ)、`reason`、`until` (UTC の日付。その日を含む)、`severity` (既定 `warning`。受け入れる重さの上限) を書くと、どれも同じ所見を、期限まで info に下げる。期限を過ぎたもの、`severity` より重いものは下げず、その旨を文の頭に書く。`reason` が空、日付の誤り、知らないモジュール、`cve` は設定の誤り (終了コード 2)。

```mermaid
flowchart LR
  D["モジュールの既定値<br>disk_warning_pct = 80"] --> G["[modules.host]<br>disk_warning_pct = 85"] --> H["[hosts.web1.modules.host]<br>disk_warning_pct = 90"] --> R["web1 で使う値<br>disk_warning_pct = 90"]
```

## リリース前の自己監査

`tools/self-audit.sh` は、書式、lint、試験、依存の脆弱性とライセンスと出どころ (`deny.toml`)、`unsafe` の禁止、コマンドの実行が 1 か所だけであること、外部モジュールが決まりの確かめを外していないこと、GitHub Actions のコミットでの固定、秘密らしい文字列を確かめる。CI (GitHub Actions) は手で起こしたときだけ動き、ふだんは手元で動かす。

リリースは次の順に行う。どれかが欠ければリリースしない。

1. `develop` で `Cargo.toml` の版を上げ、`changelog.md` を書く
2. `docs/audits/TEMPLATE.md` から `docs/audits/vX.Y.Z.md` を作り、コードのセキュリティの見直しを行って記録する
3. `tools/self-audit.sh --release vX.Y.Z` が合格することを確かめる
4. `develop` を `main` へ、マージコミットでマージする
5. `main` で 3 をもう一度確かめ、署名したタグを付ける
6. 公開用の中身を作って点検し、公開のリポジトリの `main` に入れる

3 は、記録が無いか、終わっていない項目があるか、見直したあとに `docs/` と `changelog.md` のほかが変わっていれば失敗する。
