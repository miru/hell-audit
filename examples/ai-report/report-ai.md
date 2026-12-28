# サーバー監査レポート

2 台を監査し、critical が 0 件、warning が 7 件ありました。時刻は UTC で、このレポートは 2026-01-15 22:55 に作りました。

| ホスト | 状態 | critical | warning | OS | 最後の報告 | CVE の照合 |
| --- | --- | --- | --- | --- | --- | --- |
| db1 | 🟡 注意 | 0 | 3 | Rocky Linux 9 | 2026-01-15 21:15 | 2026-01-15 22:30 |
| web1 | 🟡 注意 | 0 | 4 | Ubuntu 26.04 LTS | 2026-01-15 21:15 | 2026-01-15 22:30 |

![報告ごとの所見の数と数値の推移](dashboard.svg)

## AI の見立て

2026-01-15 22:50 に AI が書いた意見です。所見の重大度と一覧は、決まった規則で判定したもので、AI は変えていません。根拠の所見があることだけを確かめています。

### 結論: 🟡 問題あり

AI の判断です。決まった規則での判定は 🟡 注意 (critical 0 件、warning 7 件) です。

侵入を疑う点はありません。急いで見るものは、2 台に残っているセキュリティ更新の 1 件です。

更新は web1 と db1 の両方で 3 日続けて残っていて、更新で直る CVE が 1 件あります。db1 は、更新を反映するための再起動も残っています。

web1 の /var は 3 日で 74% から 86% に増えました。このまま増えると、数日でログを書けなくなるおそれがあります。

web1 の nginx.conf の変化は、作業の記録と時刻が合います。自動遮断は、閉じたポートを探す相手だけに効いています。

### 前回の申し送りの確認結果

| # | 申し送り | 結果 | 確かめたこと |
| --- | --- | --- | --- |
| 1 | db1 への見慣れないログイン | 🟢 済み | 作業の記録で、送信元の 192.0.2.10 が管理者の固定のアドレスと確かめた。 |
| 2 | 2 台のセキュリティ更新 | 🟡 引き続き見る | 今回も 2 台とも残っている。 |
| 3 | web1 の /var の増え方 | 🔴 悪くなった | 79% から 86% に増え、警告のしきい値を超えた。 |

### 起きたことと判断

| # | 優先度 | 起きたこと | 原因 | 判断 | 追加で確かめること |
| --- | --- | --- | --- | --- | --- |
| 1 | 高 | 2 台に、同じ CVE を直すセキュリティ更新が残っている | 2 台とも、配られた更新を 3 日間入れていない。 | 🟡 要確認 | libexample1 と example-libs を使うサービスが、外から届くかを確かめる。 |
| 2 | 中 | web1 の /var の使用率が 86% になった | まだ分からない。ログか、パッケージの控えが増えたと推測する。 | 🟡 要確認 | /var の中で、この 3 日に大きくなったフォルダを確かめる。 |
| 3 | 中 | db1 に再起動が残っている | 前に入れた別の更新 (カーネルなど) の後に、まだ再起動していない (推測)。 | 🟡 要確認 | 再起動の後に、動いているカーネルが新しい版になったかを確かめる。 |
| 4 | 低 | web1 の nginx.conf が変わった | alice が、作業の記録にある設定の変更を行った。 | 🟢 安全 | — |
| 5 | 低 | web1 の自動遮断は、ポートを探す相手だけに効いている | インターネットからの、よくある走査を自動で止めた。 | 🟢 安全 | — |

### 1. 2 台に、同じ CVE を直すセキュリティ更新が残っている (優先度 高、🟡 要確認)

**原因:** 2 台とも、配られた更新を 3 日間入れていない。

web1 の libexample1 と db1 の example-libs に、更新で直る CVE-0000-0001 が残っています。どちらも、直った版 1.0-2 がもう配られています。

EPSS は 3% で、KEV には載っていません。攻撃に使われている兆しは今のところ見えませんが、2 台に共通するので先に直すのがよいと考えます。

自動更新が 2 台とも動いていない可能性があります (推測)。

**追加で確かめること:** libexample1 と example-libs を使うサービスが、外から届くかを確かめる。

**推奨:** web1 で apt upgrade、db1 で dnf upgrade --security を行ってください。

自動更新のタイマーが有効かも、2 台で見てください。

**対象の所見:** web1 `cve/cve_update_pending` (libexample1)、db1 `cve/cve_update_pending` (example-libs)、web1 `updates/security_updates_pending`、db1 `updates/security_updates_pending`

### 2. web1 の /var の使用率が 86% になった (優先度 中、🟡 要確認)

**原因:** まだ分からない。ログか、パッケージの控えが増えたと推測する。

/var は 74%、79%、86% と、毎日 5〜7 ポイントずつ増えています。同じ速さなら、2〜3 日で 100% になります。

SSH の失敗と止めた通信の数はほぼ横ばいなので、攻撃のログで増えたとは考えにくいです。

**追加で確かめること:** /var の中で、この 3 日に大きくなったフォルダを確かめる。

**推奨:** web1 で du -xh --max-depth=2 /var を見て、増えている所を確かめてください。

**対象の所見:** web1 `host/disk_high` (/var)

### 3. db1 に再起動が残っている (優先度 中、🟡 要確認)

**原因:** 前に入れた別の更新 (カーネルなど) の後に、まだ再起動していない (推測)。

前の報告には無かった所見です。再起動するまで、入れた更新の一部は効きません。

**追加で確かめること:** 再起動の後に、動いているカーネルが新しい版になったかを確かめる。

**推奨:** 1 番の更新と一緒に、利用の少ない時間に再起動してください。

**対象の所見:** db1 `updates/reboot_required`

### 4. web1 の nginx.conf が変わった (優先度 低、🟢 安全)

**原因:** alice が、作業の記録にある設定の変更を行った。

/etc/nginx/nginx.conf が、前の報告から変わりました。

作業の記録には、同じ日に alice がこのファイルを置き換えたとあります。その時間のログインは、いつもの 192.0.2.10 からの公開鍵だけでした。

**対象の所見:** web1 `configs/config_file_changed` (/etc/nginx/nginx.conf)

### 5. web1 の自動遮断は、ポートを探す相手だけに効いている (優先度 低、🟢 安全)

**原因:** インターネットからの、よくある走査を自動で止めた。

24 時間に 61 個のパケットを止め、7 つのアドレスを遮断しています。多い送信元は 198.51.100.23 で、SSH の失敗 35 回も同じ相手です。

いつも使う 192.0.2.10 は、遮断の一覧に入っていません。

**対象の所見:** web1 `blocks/block_sets`、web1 `blocks/blocked_traffic` (\[hell-portscan\])、web1 `logins/ssh_login_failures`

### 申し送り (次の回に確かめること)

| # | 申し送った日 | 何を | どう確かめるか |
| --- | --- | --- | --- |
| 1 | 2026-01-13 | 2 台のセキュリティ更新 | security\_updates\_pending と cve\_update\_pending が、2 台とも消えたかを見る。 |
| 2 | 2026-01-14 | web1 の /var の増え方 | disk\_high の使用率が下がったか、増えた原因が分かったかを見る。 |
| 3 | 2026-01-15 | db1 の再起動 | reboot\_required が消えたかを見る。 |


## 何台かに共通する問題

| 所見 | 対象 | ホスト |
| --- | --- | --- |
| `updates/security_updates_pending` |  | db1、web1 |

## db1

| 重大度 | 所見 | 対象 | 内容 | 前の報告と比べて |
| --- | --- | --- | --- | --- |
| warning | `cve/cve_update_pending` | example-libs | example-libs 1.0-1 に、更新で直る CVE が 1 件残っている (1.0-2 で直る): CVE-0000-0001 (EPSS 3%、重い) |  |
| warning | `updates/reboot_required` |  | 更新を反映するための再起動が残っている | **新しい** |
| warning | `updates/security_updates_pending` |  | セキュリティ更新が 3 回続けて残っている (1 件): example-libs.x86\_64 | **新しい** |

| 報告 | / の使用率 (%) | セキュリティ更新 | SSH の失敗 |
| --- | --- | --- | --- |
| 2026-01-15 21:15 | 41 | 1 | 0 |
| 2026-01-14 21:15 | 41 | 1 | 0 |
| 2026-01-13 21:15 | 41 | 1 | 0 |

<details><summary>info 25 件</summary>

- `agent/module_skipped` access は使っていない: 見本では使わない
- `agent/module_skipped` aide は使っていない: 見本では使わない
- `agent/module_skipped` apparmor は使っていない: 見本では使わない
- `agent/module_skipped` auditd は使っていない: 見本では使わない
- `agent/module_skipped` blocks は使っていない: 見本では使わない
- `agent/module_skipped` cargo は使っていない: 見本では使わない
- `agent/module_skipped` certs は使っていない: 見本では使わない
- `agent/module_skipped` configs は使っていない: 見本では使わない
- `agent/module_skipped` docker は使っていない: 見本では使わない
- `agent/module_skipped` exposure は使っていない: 見本では使わない
- `agent/module_skipped` firewall は使っていない: 見本では使わない
- `agent/module_skipped` integrity は使っていない: 見本では使わない
- `agent/module_skipped` kernel は使っていない: 見本では使わない
- `agent/module_skipped` lynis は使っていない: 見本では使わない
- `agent/module_skipped` modsecurity は使っていない: 見本では使わない
- `agent/module_skipped` nftables は使っていない: 見本では使わない
- `agent/module_skipped` nginx は使っていない: 見本では使わない
- `agent/module_skipped` packages は使っていない: 見本では使わない
- `agent/module_skipped` ports は使っていない: 見本では使わない
- `agent/module_skipped` pro は使っていない: 見本では使わない
- `agent/module_skipped` services は使っていない: 見本では使わない
- `agent/module_skipped` sshd は使っていない: 見本では使わない
- `agent/module_skipped` tailscale は使っていない: 見本では使わない
- `agent/module_skipped` time は使っていない: 見本では使わない
- `agent/module_skipped` webscan は使っていない: 見本では使わない

</details>

## web1

| 重大度 | 所見 | 対象 | 内容 | 前の報告と比べて |
| --- | --- | --- | --- | --- |
| warning | `configs/config_file_changed` | /etc/nginx/nginx.conf | 設定のファイルが変わった: /etc/nginx/nginx.conf | **新しい** |
| warning | `cve/cve_update_pending` | libexample1 | libexample1 1.0-1 に、更新で直る CVE が 1 件残っている (1.0-2 で直る): CVE-0000-0001 (EPSS 3%、重い) |  |
| warning | `host/disk_high` | /var | /var の容量の使用率が 86% | **新しい** |
| warning | `updates/security_updates_pending` |  | セキュリティ更新が 3 回続けて残っている (1 件): libexample1.amd64 | **新しい** |

| 報告 | / の使用率 (%) | セキュリティ更新 | SSH の失敗 | 止めた通信 |
| --- | --- | --- | --- | --- |
| 2026-01-15 21:15 | 41 | 1 | 35 | 61 |
| 2026-01-14 21:15 | 41 | 1 | 28 | 47 |
| 2026-01-13 21:15 | 41 | 1 | 31 | 52 |

<details><summary>info 26 件</summary>

- `agent/module_skipped` access は使っていない: 見本では使わない
- `agent/module_skipped` aide は使っていない: 見本では使わない
- `agent/module_skipped` apparmor は使っていない: 見本では使わない
- `agent/module_skipped` auditd は使っていない: 見本では使わない
- `agent/module_skipped` cargo は使っていない: 見本では使わない
- `agent/module_skipped` certs は使っていない: 見本では使わない
- `agent/module_skipped` docker は使っていない: 見本では使わない
- `agent/module_skipped` exposure は使っていない: 見本では使わない
- `agent/module_skipped` firewall は使っていない: 見本では使わない
- `agent/module_skipped` integrity は使っていない: 見本では使わない
- `agent/module_skipped` kernel は使っていない: 見本では使わない
- `agent/module_skipped` lynis は使っていない: 見本では使わない
- `agent/module_skipped` modsecurity は使っていない: 見本では使わない
- `agent/module_skipped` nftables は使っていない: 見本では使わない
- `agent/module_skipped` nginx は使っていない: 見本では使わない
- `agent/module_skipped` packages は使っていない: 見本では使わない
- `agent/module_skipped` ports は使っていない: 見本では使わない
- `agent/module_skipped` pro は使っていない: 見本では使わない
- `agent/module_skipped` services は使っていない: 見本では使わない
- `agent/module_skipped` sshd は使っていない: 見本では使わない
- `agent/module_skipped` tailscale は使っていない: 見本では使わない
- `agent/module_skipped` time は使っていない: 見本では使わない
- `agent/module_skipped` webscan は使っていない: 見本では使わない
- `blocks/block_sets` nftables の集合に入っている数: inet hell\_portscan ban4 (7)。許可の集合: inet hell\_portscan allow4 (1)
- `blocks/blocked_traffic` \[hell-portscan\] が 61 個のパケットを止めた。送信元は 198.51.100.23 (57 回)、203.0.113.7 (4 回)、ポートは tcp/23 (57 回)、tcp/3389 (4 回)
- `logins/ssh_login_failures` SSH のログインの失敗: 認証の失敗 35 回、居ないユーザー 0 回。多い送信元は 198.51.100.23 (35 回)

</details>
