# 防御の手引き

[English](defense_en.md)

ファイアウォール、自動遮断、WAF、バックアップ、自動更新などの防御を、サーバーごとに選んで入れる。監査の agent を配る role (`audited.yml`、[配布の手引き](deploy_ja.md)) とは別の playbook で、監査は防御が無くても動く。設計は [docs/ai/DESIGN.md](../ai/DESIGN.md) の「防御」と D46〜D52、D75、D94 にある。

## 入れる

`ansible/defense.yml` は、`host_vars` で選んだ防御だけを入れる。何も書かなければ何もしない。どれも `present` で入れ、`absent` で外す。

```yaml
# host_vars/web1.yml
helldef_allow: [203.0.113.10]            # 遮断しない相手 (自分の端末の接続元など)
helldef_firewall: present
helldef_firewall_rules: [{port: 22}, {port: 80}, {port: 443}]
helldef_portscan: present
helldef_geoblock: present
helldef_geoblock_countries: [XX]          # 遮断する国 (ISO 3166-1 の 2 文字)
```

```bash
cd ansible
ansible-playbook -i <inventory> defense.yml --limit web1 --check --diff   # 何が変わるかを見るだけ
ansible-playbook -i <inventory> defense.yml --limit web1
```

| 変数 | 入れるもの |
| --- | --- |
| `helldef_sysctl` | カーネルの設定の強化 |
| `helldef_auditd` | auditd の規則と、起動オプション `audit=1` (次の再起動から) |
| `helldef_firewall` | ufw (Ubuntu) か firewalld (RHEL 系) に、書いた規則を足す。書いていない規則は消さない |
| `helldef_scanblock` | 決めた相手をすべての向きで遮断する。ファイアウォールが止めた相手を学ぶとき (任意) は、学んだ相手を入ってくる向きだけで遮断する |
| `helldef_geoblock` | 決めた国を遮断する。RIR の統計から毎週作り直す |
| `helldef_portscan` | 閉じたポートを次々に試す相手を遮断する。繰り返す相手は長く止める ([説明](#繰り返す相手を長く止める-webscan-と-portscan)) |
| `helldef_webscan` | nginx が Web の探査に印を付け、数えて遮断する (nginx が要る)。繰り返す相手は長く止める ([説明](#繰り返す相手を長く止める-webscan-と-portscan))。ゆっくり探す相手と、404 も数える ([説明](#ゆっくり探す相手と-404-を数える-webscan)) |
| `helldef_manual` | hell-mon の画面から、人が決めた相手を期限つきで遮断し、手動と自動の遮断を 1 つずつ外すための窓口 ([説明](#画面から手動で遮断し解除する)) |
| `helldef_modsecurity` | ModSecurity と OWASP CRS。既定は見るだけ。CRS のアーカイブは `ansible/files/` に置く ([手順](#modsecurity-を入れる)) |
| `helldef_backup` | restic で毎日バックアップ。保管先とパスワードは `ansible-vault` で暗号化して書く |
| `helldef_updates` | パッケージの自動更新を、決めた時刻に動かす ([説明](#パッケージの自動更新の時刻を決める)) |
| `helldef_lynis` | lynis の提案のうち、どのサーバーでも直せるもの ([説明](#lynis-の提案を直す)) |

よく使う項目は、コメント付きのサンプル [host_vars/web1.yml](../../ansible/inventories/example-basic/host_vars/web1.yml) にある。全部の項目は `ansible/roles/hell_defense_*/defaults/main.yml` にある。

- 変更のたびに、10 分後に元に戻すタイマーを仕掛け、変えたあとで SSH で入り直せたら止める。入り直せなければ、サーバーが自分で元に戻す。記録は `/var/lib/hell-defense/rollback/`
- RHEL 系 (Rocky Linux、AlmaLinux など) で ModSecurity と restic を入れるときは、EPEL が要る。EPEL が無効なら、role が `epel-release` を入れて有効にする。有効にさせたくなければ `helldef_epel: false` にする (その場合は止まる)。RHEL 本体では CRB を先に有効にしておく
- ほかのツールで同じ防御 (ファイアウォールの遮断の一覧、WAF など) を動かしているサーバーでは、先にそちらを止めてから入れる

### 送信元を偽ったパケットへの備え

portscan と、scanblock の学習は、確かめていない 1 つのパケット (SYN など) の送信元で相手を決める。送信元を偽れる回線からは、他人のアドレスを遮断させられる。

- 自分の端末の接続元、監視のサービス、前に置いた CDN やリバースプロキシなど、止まると困る相手は `helldef_allow` に書く (サーバー自身のアドレスは role が入れる)。Tailscale などの VPN の範囲は `helldef_trusted_networks` に書く (既定は空。Tailscale なら `[100.64.0.0/10, "fd7a:115c:a1e0::/48"]`)
- scanblock が学んだ相手は、入ってくる向きだけで止める。偽った送信元を学んでも、DNS やパッケージのミラーへの、こちらから出る通信は止まらない
- portscan は、遮断した相手の新しい接続を、公開しているポートも含めて、1 回目は 24 時間、繰り返せば最長 30 日止める。間を空けて何度も偽られると、偽られた相手が最長 30 日つながらなくなる。Let's Encrypt の確かめの送信元のように、アドレスが決まらない相手は `helldef_allow` に書けない。心配なら、`helldef_portscan_repeat_ban_days: []` で 24 時間のままにする
- webscan は、相手が自分の意思で送った要求かどうかを見分けられない。悪意のあるページが、開いた人のブラウザに `https://<サーバー>/.env` などを何回か読ませると、その人のアドレスが 24 時間遮断される。ブラウザが付ける `Sec-Fetch-Site` で除くと、攻撃者も同じヘッダーを付けて遮断を逃れられるので、除いていない。止まると困る人の固定のアドレスは `helldef_allow` に書く
- webscan は、クエリ (`?` の後ろ) も見る。クエリに URL や検索の語が入るアプリでは、`/app/add?url=https://example.com/wp-login.php` のような利用者の要求にも印が付き、遮断してしまう。そのアプリのパスの先頭を `helldef_webscan_ignore_query_prefixes: [/app/]` に書くと、そこではクエリを除いたパスだけを見る (`/app/.env` には印が付く)。`helldef_webscan_ignore_prefixes` に書くと、パスの探査にも印が付かなくなるので使わない。クエリの中の攻撃は数えなくなるので、それは ModSecurity で見る
- webscan の送信元ごとの数は、規則ごとに 30000 件まで覚え、あふれたら、いちばん長く来ていない送信元から忘れる。とても多くのアドレスを持つ相手は、これで自分の古い印を忘れさせられる。404 と危険な印は別に数えるので、404 を並べるだけでは危険な印を忘れさせられない。あふれると `[webscan error]` に出る (監査の `webscan_errors`)
- 404 を大量に起こす相手は、journald の流量の制限に当たり、404 の行の一部が捨てられる。危険な印は別の重さで書くので、一緒には捨てられない。その間、journald の容量は使われる。心配なら `helldef_webscan_notfound: false` にする
- webscan は `$remote_addr` で数える。CDN やリバースプロキシの後ろで使うときは、nginx の realip で本当の送信元にしてから入れる。しないと、中継元を遮断してサイトに誰も届かなくなる
- SYN フラッドには、`helldef_sysctl` の `net.ipv4.tcp_syncookies=1` で、待ち行列があふれても正しい相手の接続を受けられるようにする。回線を埋めるほどの DDoS はサーバーの中では防げないので、事業者の DDoS 対策か CDN を使う
- 安全装置のタイマーは、10 分のうちにサーバーを再起動すると消える (変更は残る)。入れている間は再起動しない

### 繰り返す相手を長く止める (webscan と portscan)

遮断が明けてからまた同じことをした相手は、次から長く止める。日数は変数で変えられる。

| 続けて何回目か | 遮断の長さ (既定) | webscan の変数 | portscan の変数 |
| --- | --- | --- | --- |
| 1 回目 | 24 時間 | `helldef_webscan_ban_seconds` (秒) | `helldef_portscan_ban_hours` (時間) |
| 2 回目 | 7 日 | `helldef_webscan_repeat_ban_days` の 1 つ目 | `helldef_portscan_repeat_ban_days` の 1 つ目 |
| 3 回目から | 30 日 | 同じ変数の最後 | 同じ変数の最後 |

```yaml
helldef_webscan_repeat_ban_days: [3, 7, 14]   # 2 回目 3 日、3 回目 7 日、4 回目から 14 日
helldef_portscan_repeat_ban_days: []          # 延ばさない。いつも 24 時間
```

- 日数は 1〜30 で、短い順に 10 個まで。1 回目より短くはできない
- 遮断が明けてから 30 日 (`helldef_webscan_repeat_forget_days`、`helldef_portscan_repeat_forget_days`) 何も無ければ、1 回目に戻る。遮断するまでの回数は、繰り返す相手でも変わらない
- 延ばすのは 1 つの送信元 (IPv6 は /64) だけ。IPv4 の /24 ごとの遮断は、関係の無い人も巻き込むので 24 時間のまま
- portscan の 1 回目の遮断は nftables の規則が行う。延ばすサービス (`hell-defense-portscan-ban.service`) が止まっていても、24 時間の遮断は働く
- 遮断は、サービスや OS を起動し直しても、残りの時間で戻る
- 日数を短くするか `[]` にして `defense.yml` を動かすと、いまの長い遮断も、始まりから数えて新しい長さに縮む
- 期限の前に人が外した相手は、サービスや OS を起動し直しても戻さず、次に遮断するときは 1 回目に戻す。ただし、サービスが異常終了したときは、外したことを控えに書けないので戻ることがある
- 誤検知した相手も長く止まる。止まると困る相手は、外すだけでなく `helldef_allow` に書く
- 控え (相手のアドレス、回数、時刻) は `/var/lib/hell-defense-webscan/bans.txt` と `/var/lib/hell-defense-portscan/bans.txt` にあり、root だけが読める。`absent` で消える

### ゆっくり探す相手と 404 を数える (webscan)

10 分の間の回数のほかに、次の規則でも数える。既定で遮断に使うのは `probe_slow` だけで、ほかは記録だけにする。

| 規則 | 数えるもの (同じ送信元) | しきい値 (既定) | 既定 | 変数 |
| --- | --- | --- | --- | --- |
| `probe_slow` | 24 時間の間の、危険な形のパス (`probe`) の種類 | 3 | 遮断 | `helldef_webscan_slow_limits.probe` |
| `bad_slow` | 24 時間の間の、壊れた要求 (`bad`) の数 | 30 (仮) | 記録 | `helldef_webscan_slow_limits.bad` |
| `notfound` | 10 分の間の、404 になったパスの種類 | 20 (仮) | 記録 | `helldef_webscan_notfound_limit` |
| `notfound_slow` | 24 時間の間の、404 になったパスの種類 | 60 (仮) | 記録 | `helldef_webscan_slow_limits.notfound` |
| `net_slow` | 24 時間の間の、同じ /24 からの危険な形のパスの種類 | 4 (仮) | いつも記録 | `helldef_webscan_slow_limits.net` |

- パスの種類は、クエリ (`?` の後ろ) を除いて数える。クエリだけを変える探査は、10 分の規則では 1 回ずつ数えるが、`probe_slow` では 1 種類になる
- 404 の印 (`notfound`) は、ほかの印が付かなかった要求にだけ付く。ブラウザやクローラーが自分から取りに来るもの (`/favicon.ico`、`/robots.txt`、`/.well-known/security.txt` など) には付けない
- 404 での遮断は、いつも 24 時間 (`helldef_webscan_ban_seconds`)。悪意のあるページに読まされただけの人かもしれないので、延ばさず、ほかの遮断の回数にも、/24 ごとの遮断にも数えない
- 遮断したら数を 0 に戻す。サービスや OS を起動し直しても、journald から数え直す (journald が残っていなければ、そこから数える)
- 80 番で全部を転送するサイトと、どのパスにも 200 を返すサイト (SPA) では、404 の印は付かない。危険な形の印は付く
- `server { }` の中に `access_log` を書いたサイトでは、404 の印のための行も足す (`defaults/main.yml` に書いてある)

残るもの: 404 になった要求の、送信元、メソッド、パスの先頭 512 文字が journald に残る。クエリは残さない。パスに個人の情報が入るアプリでは、下の `helldef_webscan_notfound_ignore_prefixes` に書くか、`helldef_webscan_notfound: false` で全部やめる。

#### 記録だけの規則を、遮断に使うかの決め方

1. 入れるときに、利用者のいるアプリのパスを `helldef_webscan_notfound_ignore_prefixes: [/app/]` に書く。そこでは 404 の印だけを付けない (`/app/.env` には印が付く)。`helldef_webscan_ignore_query_prefixes` は別の設定で、クエリを見ないだけなので、404 の印は付く
2. 14 日のあいだ、毎日のレポートの `webscan_watched` を見る。見るのは「ほかの印の無い」送信元。危険な形の印もある送信元は、探査とみてよい
3. 14 日続けて、次に当たる送信元が 1 つも届かなければ、その規則を `helldef_webscan_ban_rules` に足す: 自分と利用者の回線、逆引きと正引きで確かめた検索のクローラー、監視のサービス
4. 当たる送信元が届いたら、足さない。原因のパスを除く設定にするか、しきい値をその送信元の数の 2 倍に上げて、もう 7 日見る
5. 14 日で 1 件も届かないか、届いた送信元がどれもほかの規則で止まっているなら、遮断に使っても得るものが無いので、記録のままにする

```yaml
helldef_webscan_ban_rules: [probe_slow, notfound]   # 404 でも遮断する。[] なら、長い時間の規則は全部記録だけ
```

しきい値に届かないまま、続けて来ている送信元は、レポートの `webscan_persistent` に出る。遮断するなら、`helldef_scanblock_list` に書くか、画面から手動で遮断する。

### 画面から手動で遮断し、解除する

hell-mon の画面で管理者が押したときだけ、hell-mon がこのサーバーに SSH でつなぎ、相手を期限つきで遮断するか、遮断を外す。サーバーの側から聞きに行くことはしないので、サーバーが増えても負荷は変わらない。

```yaml
# host_vars/web1.yml
helldef_manual: present
helldef_manual_key: "ssh-ed25519 AAAA... hell-mon-manual-block"   # hell-mon のマシンで作った公開鍵
helldef_manual_from: [100.64.0.1]                                  # その鍵で入れる接続元 (hell-mon のマシン)
```

入れる順:

1. hell-mon のマシンで、このためだけの鍵を作る (hell-mon の `docs/config.md` の `[manual_block]`)。ほかの用途の鍵を使い回さない
2. 公開鍵と、hell-mon のマシンのアドレスを上のように書いて、`defense.yml` を動かす
3. hell-mon の設定に、このサーバーのアドレスとホスト鍵を書く

| 項目 | 既定 | 意味 |
| --- | --- | --- |
| `helldef_manual_key` | (必須) | 公開鍵の 1 行。`ssh-ed25519` だけを受ける |
| `helldef_manual_from` | (必須) | 鍵で入れる接続元のアドレスか CIDR。ここ以外からは、鍵があっても入れない |
| `helldef_manual_max` | 200 | 同時に遮断しておける数 |
| `helldef_manual_max_hours` | 168 | 1 つの遮断の長さの上限 (時間) |
| `helldef_manual_max_releases` | 20 | 自動遮断から同時に外しておける数。0 なら、自動遮断は外させない |

鍵でできること:

| できる | できない |
| --- | --- |
| 1 つのアドレスか /24 (IPv6 は /64) を、期限つきで遮断する | シェル、ほかのコマンド、ファイルの転送、ポートの転送、エージェントの転送 |
| 手動の遮断を 1 つ外す | 期限の無い遮断、/24 より広い範囲の遮断 |
| webscan と portscan の自動遮断から、1 つの相手を 1〜24 時間外す | まとめての解除、scanblock と geoblock (一覧) の解除 |
| | `helldef_allow` の相手、内側のネットワークや VPN などの特別な範囲、命じている接続元自身の遮断 |

- 鍵は、専用の利用者 `hell-block` の `authorized_keys` に、`restrict`、`from=`、`command=` を付けて置く。相手が送ったコマンドは読まず、動くのは窓口に 1 行を渡すプログラムだけ。確かめるのは、root でない別のサービス (nftables を変える権限だけを持つ) の側
- 遮断は表 `inet hell_manual` に入り、入ってくる向きに始まった通信だけを止める。期限は nftables が数えるので、窓口や hell-mon が止まっていても外れる。サーバーを再起動すると、残りの時間で入れ直す
- 自動遮断から外した相手は、決めた長さのあいだ、また自動で遮断されても 15 秒ごとに外し続ける。そのあいだ、その相手の攻撃は自動では止まらない。窓口を止めれば、自動遮断は元の動きに戻る
- 遮断と解除は、サーバーのログ (`journalctl -u hell-defense-manual`) にも残る。止めた通信は、接頭辞 `[nft manual in] ` でカーネルのログに出る (1 分に 20 件まで)
- サーバーの上では、`sudo /usr/local/sbin/hell-defense-manual list` で一覧、`unblock <相手>`、`release <相手>`、`clear` (手動の遮断を全部外す) が使える
- `absent` にすると、手動の遮断は全部外れ、鍵、利用者、窓口が消える
- sshd が `AllowUsers` か `AllowGroups` を使っているなら、先に `hell-block` を足す。足していなければ、role は何も変えずに止まる

残る危険:

- 鍵か、hell-mon の管理者の画面を他人に使われると、上の上限の中で、勝手な遮断 (既定で同時に 200 件、それぞれ /24 まで、7 日まで) と、自動遮断からの除外 (同時に 20 件、24 時間まで) ができる。遮断されて困る相手は `helldef_allow` に書いておく。上限は、その被害の大きさを決める値なので、必要なだけにする
- 鍵は hell-mon のマシンに、パスフレーズなしで置くことになる (人が押したときに自動で使うため)。そのマシンと、鍵のファイルの権限を守る
- Tailscale SSH を有効にしているサーバーでは、Tailscale の経路の 22 番を Tailscale が受け、`authorized_keys` の制限を通らない。Tailscale の ACL で `hell-block` に入れる相手を決めていなければ、この鍵の制限は効かない。Tailscale SSH を使うサーバーでは、sshd が受けるアドレスかポートを `[manual_block]` に書く (この組み合わせは、試験で確かめていない)

### パッケージの自動更新の時刻を決める

```yaml
# host_vars/web1.yml
helldef_updates: present
helldef_updates_times: ["04:30", "12:00"]   # 引用符を付ける。サーバーの時計の地域で読む
helldef_updates_scope: all                  # ふつうの更新も入れる。既定は security (セキュリティの更新だけ)
helldef_updates_reboot_time: "12:30"        # 再起動が要る更新のあと、再起動する時刻。書かなければ再起動しない
```

Ubuntu は unattended-upgrades、RHEL 系は dnf-automatic を使う。どちらも、動かす直前にパッケージの一覧を取り直す。

- 監査の収集 (`hellaudit_on_calendar`、既定は 05:00) より前に 1 回あると、その日の報告に結果が出る
- 再起動は、どの更新の時刻からも 30 分以上あとにする (近ければ止まる)。だれかがログインしていても再起動する。バックアップや、数時間かかる毎日の処理は、更新と再起動の時刻に重ねない。再起動のあとに始めるのがよい
- Ubuntu で `helldef_updates_reboot_time` を書かなければ、ほかのファイルで有効にしていた自動の再起動も切れる
- 入れた直後に、更新が 1 回動くことがある (止まっていて逃した時刻の分を、systemd が動かすため)
- Ubuntu で Tailscale など、ほかの配布元も対象にするなら `helldef_updates_origins` に書く。RHEL 系は、`all` なら有効なリポジトリの全部、`security` ならセキュリティの情報の付いた更新だけが対象
- RHEL 系の再起動は、その回に入れた更新で要るようになったときだけ予約する。手で入れた更新の分は再起動しない。再起動待ちは、監査の `updates` が知らせる
- ほかのツールなどで、同じタイマーに別の設定 (`/etc/systemd/system/apt-daily-upgrade.timer.d/`) を足しているサーバーでは、先にそちらを外す。時刻が足し合わさることがある

### lynis の提案を直す

```yaml
# host_vars/web1.yml
helldef_lynis: present
#helldef_lynis_ssh_no_forwarding: true   # SSH のポート転送も禁止する
#helldef_lynis_permissions: false        # 項目ごとに切れる
```

| 項目 | lynis の ID | 変えるもの | 既定 |
| --- | --- | --- | --- |
| `helldef_lynis_protocols` | NETW-3200 | dccp、sctp、rds、tipc のカーネルモジュールを読み込ませない | 入れる |
| `helldef_lynis_ssh_verbose` | SSH-7408 | sshd の `LogLevel VERBOSE` | 入れる |
| `helldef_lynis_ssh_no_forwarding` | SSH-7408 | sshd の `AllowTcpForwarding no` | **入れない** |
| `helldef_lynis_mail_banner` | MAIL-8818 | postfix の応答から OS とソフトの名前を外す (postfix があるとき) | 入れる |
| `helldef_lynis_permissions` | FILE-7524 | cron の設定と `sshd_config` を、root だけが読めるようにする | 入れる |
| `helldef_lynis_nginx_tls` | HTTP-6710 | nginx の設定のどこにも無い TLS の項目を足す (nginx が動いているとき) | 入れる |

- `helldef_lynis_ssh_no_forwarding` を入れると、`ssh -L`、`-R`、`-D`、このサーバーを踏み台にする `ssh -J`、VS Code の Remote-SSH などが使えなくなる。エージェント転送と、Tailscale SSH は変わらない
- `LogLevel VERBOSE` では、鍵を何本も持つ端末からつなぐと、合わない鍵ごとに `Failed publickey` が残る。ログインできていても、監査の `logins` の失敗の数が増える
- 権限を絞ると、`sshd -T` や `cat /etc/crontab` には sudo が要る。cron と sshd は root で読むので変わらない
- nginx の項目は、自分で書いていないサイトにだけ効く。TLS 1.2 の古い暗号しか使えない相手は、つながらなくなる。Ubuntu の `nginx.conf` には `ssl_prefer_server_ciphers off` があるので、lynis の提案を消すには、サイトの設定に `ssl_prefer_server_ciphers on;` を書く
- `absent` にするか項目を切ると、入れる前の値に戻す。入れたあとで人が変えた権限とバナーは、そのままにする

### ModSecurity を入れる

nginx はディストリビューションのものが入っていること。role は nginx を入れない。

1. OWASP CRS のアーカイブを配布元に置く。サーバーからは取りに行かない。[リリースのページ](https://github.com/coreruleset/coreruleset/releases)から `coreruleset-4.32.0-minimal.tar.gz` と `.asc` を取り、署名を確かめて、`ansible/files/` に置く (git には入らない)。別の所に置くなら `helldef_modsecurity_crs_archive` に書く。版と SHA-256 は role に固定してあり、違うものなら止まる

   ```bash
   gpg --fetch-key https://coreruleset.org/security.asc
   gpg --verify coreruleset-4.32.0-minimal.tar.gz.asc coreruleset-4.32.0-minimal.tar.gz
   ```

   鍵の指紋は `3600 6F0E 0BA1 6783 2158 8211 38EE ACA1 AB8A 6E72`

2. サイトごとに次を決めて、[host_vars のサンプル](../../ansible/inventories/example-basic/host_vars/web1.yml)の「WAF」の行を使う

   | 決めること | 項目 | 既定 |
   | --- | --- | --- |
   | 見るだけか、止めるか | `helldef_modsecurity_engine` | `DetectionOnly` (見るだけ) |
   | 検査の厳しさ (1〜4) | `helldef_modsecurity_paranoia` | `1` |
   | 受けるファイルの大きさ | `helldef_modsecurity_body_limit` | 約 13 MB。nginx の `client_max_body_size` と合わせる |
   | 誤検知の除外 | `helldef_modsecurity_exclusions` | Let's Encrypt の検証だけ |
   | サイトが `return 444` を使っているか | 使っていて webscan も入れるなら `helldef_webscan_attack_status: []` | 使っていない前提 |
   | 止めてはいけない URL | `helldef_modsecurity_check_urls` | 無し |
   | 検査の負荷が大きい形の要求を断るか | `helldef_modsecurity_max_cookies`、`helldef_modsecurity_deny_multipart`、`helldef_modsecurity_deny_json` | 断らない ([説明](#検査の負荷が大きい要求を断る)) |

3. `DetectionOnly` で入れて、1 週間ほど動かす。止めるはずだった要求は、サーバーの `/var/log/modsecurity/audit.json` に残る (要求の中身が入るので、root だけが読める)

   ```bash
   sudo jq -r '.transaction | "\(.request.uri) \([.messages[].details.ruleId] | join(","))"' /var/log/modsecurity/audit.json
   ```

4. ふつうの利用者の要求が載っていたら、そのパスとルールの番号だけを除外に書いて、もう一度入れる
   - 外のサービスが呼ぶ API で、本文に何が入るか決められないもの (AI のサービスが呼ぶ MCP の受け口など) は、ルールごとの除外では追いつかない。例えば Claude のコネクタの要求は、本文の `_meta` の項目の名前が 930120 (OS のファイルの読み出し) に当たることがある。重大な攻撃として切るので、webscan も入れていれば 1 回で送信元が遮断され、同じ /24 の別の送信元でも起きると /24 ごと遮断される
   - こういうパスは、サービスが公開している送信元の範囲からの要求だけ、検査しないようにする (サンプルの `/mcp` の 2 行)。遮断の許可リスト (`helldef_allow`) に範囲を入れても、要求は切られたままになる
   - 検査を外すのは、nginx で接続元を同じ範囲に絞り、アプリが認証をしているパスだけにする。公開の範囲は変わることがあるので、nginx の設定と一緒に見直す
5. `helldef_modsecurity_engine: "On"` にして入れる。攻撃らしさの点数が足りると 406、重大な攻撃 (OS のコマンド、ファイルの読み出しなど) は応答を返さずに切る

### 検査の負荷が大きい要求を断る

libmodsecurity 3.0.18 までには、小さな要求 1 つで検査が数秒〜数十秒かかるか、数 GB のメモリーを使う不具合がある。nginx の処理プロセスが止まるか落ちるので、そのサーバーのサイトが全部つながりにくくなる。直ったのは 3.0.18 と 3.0.19 で、ディストリビューションのパッケージには入っていないことがある (Ubuntu 26.04 の 3.0.14 には、2026-12-25 の時点で無い)。版は `dpkg -l 'libmodsecurity3*'` か `rpm -q libmodsecurity` で分かる。

直った版が入るまでは、サイトが使わない形の要求を、本文を読む前に断る。

| 項目 | 断る要求 | 断ると使えなくなるもの | 応答 |
| --- | --- | --- | --- |
| `helldef_modsecurity_max_cookies: 100` | Cookie が 100 個を超えるもの | ふつうは無い | 400 |
| `helldef_modsecurity_deny_multipart: true` | multipart | ファイルを送るフォーム | 415 |
| `helldef_modsecurity_deny_json: true` | JSON | JSON を受ける API。使うパスは `helldef_modsecurity_json_paths: [/api/]` で残せるが、そこには問題も残る | 415 |

- `DetectionOnly` でも断る。検査そのものの負荷なので、見るだけにしても防げないため
- 除外で `ctl:ruleEngine=Off` にした要求は断らない
- webscan も入れると、400 は壊れた要求として数え、10 分に 10 回で遮断する。415 は数えない
- 応答をメモリーに溜める不具合 (3.0.17 まで) への対処は、いつも入る。設定は要らない

## 確かめる

使い捨ての Linux で、全部を入れる、2 回目は何も変わらない、確かめに失敗したら元に戻る、外す、を通す。

```bash
HELL_AUDIT_DISPOSABLE=1 tools/test-defense.sh [CRS のアーカイブ]
HELL_AUDIT_DISPOSABLE=1 tools/test-manual-block.sh        # 手動の遮断と解除 (root で。本物の sshd と nftables を使う)
HELL_AUDIT_DISPOSABLE=1 tools/test-webscan.sh             # Web の探査の遮断と、その延長 (root で。本物の nginx と nftables を使う)
HELL_AUDIT_DISPOSABLE=1 tools/test-portscan.sh            # ポートの走査の遮断と、その延長 (root で。本物の nftables とカーネルのログを使う)
tools/test-boot.sh                                        # role を入れたサーバーが再起動のあとも起動し、ネットワークと遮断の表が戻ること (docker が要る)
```

入れた防御が働いているかは、監査のモジュール `blocks`、`nftables`、`modsecurity`、`webscan`、`auditd` が見る ([モジュールの一覧](../modules_ja.md))。
