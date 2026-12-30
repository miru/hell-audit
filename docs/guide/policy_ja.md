# 方針の書き方

[English](policy_en.md)

方針のファイル (TOML) は、しきい値や「このサーバーではこれが正しい」という前提を監査サーバーに教える。サーバーには置かない。書かなければ既定値で判定する。

```bash
hell-audit evaluate --host web1 --policy policy.toml report.json
hell-audit cve --host web1 --cache ~/.local/state/hell-audit/cve --policy policy.toml report.json
hell-audit report reports --policy policy.toml > report.md
```

全部の項目と既定値を書いたサンプルが [examples/policy.toml](../../examples/policy.toml) にある。写して、変えたい行の `#` を外す。写しただけなら、判定は変わらない。

```bash
cp examples/policy.toml policy.toml
```

`policy.toml` はリポジトリの `.gitignore` に入っている。自分の環境の値を書くので、git には入れない。

## 形

```toml
# 報告がこの時間より古ければ report_stale (既定 36)
max_age_hours = 36

# 全部のホストに効く、モジュールごとの設定
[modules.host]
disk_warning_pct = 80
disk_critical_pct = 90

[modules.ports]
allowed = ["tcp/22", "tcp/443"]

# ホストごとの上書き
[hosts.web1]
max_age_hours = 30

[hosts.web1.modules.ports]
allowed = ["tcp/22", "tcp/80", "tcp/443"]

[hosts.db1]   # 項目が無くても、書いたホストは報告が届かなければ report_missing になる
```

## 重なり方

ホストごとの設定は、全体の設定に「項目ごと」に重なる。モジュールの節を丸ごと置き換えるのではない。

```mermaid
flowchart TD
  D["モジュールの既定値<br>disk_warning_pct = 80<br>disk_critical_pct = 90"] --> G["[modules.host]<br>disk_warning_pct = 85"]
  G --> H["[hosts.web1.modules.host]<br>disk_critical_pct = 95"]
  H --> R["web1 で使う値<br>disk_warning_pct = 85<br>disk_critical_pct = 95"]
```

上の例で、`db1` には `disk_warning_pct = 85`、`disk_critical_pct = 90` (既定値) が使われる。

1 つの項目の中身 (一覧など) は混ぜずに置き換える。全体で `allowed = ["tcp/22"]`、web1 で `allowed = ["tcp/443"]` と書くと、web1 で許すのは `tcp/443` だけになる。

## 間違いの扱い

| 書き間違い | どうなるか |
| --- | --- |
| 一番上の知らない項目 (`max_age_hour` など) | 方針を読めず、終了コード 2 |
| 知らないモジュールの名前 (`[modules.hots]`) | 方針を読めず、終了コード 2 |
| モジュールの中の知らない項目 | そのモジュールだけ `evaluation_failed` (warning)。ほかのモジュールは判定する |
| コアモジュールに書いた `enabled`、true か false でない `enabled` | 方針を読めず、終了コード 2 |

綴りの間違いで設定が黙って効かないことは無い。

## モジュールを切る

[標準添付モジュール](../modules_ja.md#標準添付モジュール)と外部モジュールは、`enabled` で切れる。コアモジュールは切れない。

```toml
[modules.docker]
enabled = false              # どのホストでも使わない

[hosts.web1.modules.docker]
enabled = true               # web1 では必ず使う
```

| 値 | 意味 |
| --- | --- |
| (書かない) | 使う。サーバーの側で切ってあれば、`module_disabled` (info) で知らせる |
| `false` | 報告に入っていても、判定、推移、CVE の照合に使わない |
| `true` | 必ず使う。サーバーの側で切ると、`module_disabled` が warning になる |

ここで切っても、サーバーは集め続ける。集めるのも止めるには、[配布の手引き](deploy_ja.md#使うモジュールを選ぶ)のようにサーバーの側で切る。大事なモジュールには `enabled = true` を書いておくと、サーバーを乗っ取った相手が切ったときに気付ける。

## 項目がある所

各項目の意味と既定値は、[仕様書](../SPEC_ja.md)の各モジュールの表の「方針の項目」の列にある。

| 節 | 項目 | よく使う場面 |
| --- | --- | --- |
| (一番上) | `max_age_hours` | 集める間隔を変えた |
| `host` | `disk_warning_pct`、`disk_critical_pct`、`memory_available_warning_pct`、`swap_warning_pct` | ディスクを多めに使うサーバー |
| `updates` | `security_pending_reports`、`metadata_max_age_hours`、`restart_pending_reports` | 更新を当てるまでの猶予 |
| `pro` | `pending_reports` | ESM の更新の猶予 |
| `services` | `required` | 動いていてほしいサービス |
| `ports` | `allowed`、`ignore_processes` | 開いていてよいポート |
| `firewall` | `required`、`internal_ports` | ファイアウォールが必ず要る、内側だけに開けるポート |
| `blocks` | `required_sets`、`ignore_outbound` | 自動遮断の集合が必ずある |
| `nftables` | `required_tables`、`ignore_tables` | あるべき表、比べない表 |
| `logins` | `trusted_networks` | 信頼する送信元の範囲 |
| `auditd` | `alert_keys`、`immutable`、`required`、`boot_param`、`trusted_networks` | 監査の規則の前提 |
| `time` | `max_offset_seconds` | 時刻のずれの許容 |
| `certs` | `warning_days`、`critical_days` | 証明書の期限の知らせ方 |
| `configs` | `ignore` | 変わってよい設定のファイル |
| `integrity` | `expected_unowned` | どのパッケージのものでもなくてよいと確かめたファイル |
| `lynis` | `index_drop` | 強化指数の下がり方 |
| `correlate` | `skip` | 当てはまらない突き合わせ |
| `cve` | `internet`、`kernel_subsystems`、`update_warning_hours`、`epss_critical`、`acknowledged`、`kev_names`、`go_modules`、`ghsa`、`check_max_age_hours`、`watch_max_age_hours`、`packages_max_age_hours` | 外から届く部品、影響が無いと確かめた CVE、照合が止まったとみなす時間 |

ここに無いモジュール (sshd、nginx など) には方針の項目が無い。標準添付と外部のモジュールには、どれも [`enabled`](#モジュールを切る) を書ける。

## よくある書き方

### 外から届く部品を教える

`cve` は、外から届く部品の重い CVE を critical にする。何が外から届くかはサーバーの使い方で違うので、ホストごとに書く。

```toml
[hosts.web1.modules.cve]
internet = ["kernel", "openssl", "nginx", "app1"]   # app1 は hellaudit_cargo_locks に書いた名前
```

### CVE の照合が止まったら知らせる

```toml
[modules.cve]
check_max_age_hours = 36       # 既定。最後の照合がこれより古ければ cve_check_stale
watch_max_age_hours = 6        # 短い間隔の照合の最後がこれより古ければ cve_watch_stale。書かなければ見ない
packages_max_age_hours = 6     # 照らしたパッケージの一覧がこれより古ければ cve_packages_stale。書かなければ見ない
```

どれも warning で、1 から 8760 までの時間。下の 2 つは、[CVE の照合を 1 日に何度も動かす](ai_ja.md#cve-の照合を-1-日に何度も動かす)ときだけ書く。毎日の照合が動いていると `cve_check_stale` は出ないので、短い間隔の照合が止まったことは `watch_max_age_hours` で見る。`packages_max_age_hours` は、パッケージの一覧を何度も送らせていないサーバーに書くと、毎日出てしまう。

### 影響が無いと確かめた CVE を承認する

理由と期限を必ず書く。期限を過ぎると、また所見に出る。

```toml
[[hosts.web1.modules.cve.acknowledged]]
package = "nginx"
cve = "CVE-2026-0000"
reason = "この機能を使っていない"
until = "2027-03-01"
```

### 持ち主の無いファイルを 1 つだけ外す

パッケージの中には、入れるときのスクリプトでファイルやリンクを作り、自分の持ち物として記録しないものがある (Debian 系の `screen` が作る、`/dev/null` へのリンクの `screen-cleanup.service` など)。中身を確かめたら、パスを書いて外す。

```toml
[hosts.web1.modules.integrity]
expected_unowned = ["/usr/lib/systemd/system/screen-cleanup.service"]   # screen が作る /dev/null へのリンク
```

外れるのは、パスの全体が同じファイルだけで、ほかに増えたファイルは今までどおり知らせる。`acknowledged` はこの所見には向かない。対象の無い所見なので、期限までは、ほかに増えたファイルも知らせなくなる。

外したファイルは、同じパスで中身が置き換わってもここでは知らせない (持ち主の無いファイルの中身は、もともと比べていない)。`aide` も既定では `/usr/lib` を見ない。置き換わったことに気付きたいファイルは、`hellaudit_aide_paths` に足す。

### 作者が GitHub で出した勧告と照らす

OSV.dev には、GitHub が確かめた勧告は入っているが、作者がリポジトリで出しただけの勧告 (CVE の番号が無いものなど) は入らない。見たい部品ごとに、リポジトリと、勧告の「Package」の欄にある製品の名前を書く。

```toml
[hosts.web1.modules.cve.ghsa]
modsecurity = { repo = "owasp-modsecurity/ModSecurity", packages = ["libmodsecurity3", "libmodsecurity", "ModSecurity", "OWASP ModSecurity", "owasp-modsecurity/ModSecurity"] }
docker-ce = { repo = "moby/moby", packages = ["Docker Engine", "docker-ce"] }
certbot = { repo = "certbot/certbot", packages = ["certbot"] }
```

- 左はソースパッケージか snap の名前。書いたものがホストに無ければ、何もしない
- 同じ製品でも、勧告によって名前の書き方が違うことがある。書いていない名前は `cve_ghsa_not_checked` に出るので、同じ製品のものなら足す
- ディストリビューションのパッケージは、版を上げずに修正だけを取り込むことがある。上流の版で当たったものは `cve_upstream_advisory` に分けて出し、critical にはしない。パッケージの変更の記録で確かめ、影響が無ければ、GHSA の番号で `acknowledged` に書く
- GitHub に送るのはリポジトリの名前だけ。認証は使わないので、1 つのアドレスから 1 時間に 60 回までの上限がある (一覧は 12 時間控える)

### 分かっている所見を承認する

わざとそうしている設定のように、直さないと決めた所見は、理由と期限を付けて承認する。期限 (UTC の日付。その日を含む) までは info に下がり、通知にも終了コードにも数えない。期限を過ぎると、前の理由を添えて、また知らせる。

```toml
[[hosts.web1.acknowledged]]
module = "host"
code = "disk_high"
subject = "/backup"
reason = "古い世代を残すために、わざと埋めている"
until = "2027-03-01"
```

| 項目 | 書くこと |
| --- | --- |
| `module`、`code` | レポートの「所見」の列 (`host/disk_high`) |
| `subject` | レポートの「対象」の列。空なら書かない。全部の対象をまとめて承認する書き方は無い |
| `reason`、`until` | 必ず書く。空の理由や、無い日付はエラーになる |
| `severity` | 受け入れる重さ。既定は `warning` で、critical に重くなったら期限の前でも知らせる。critical を承認するなら `critical` と書く |

- どのサーバーでも承認するなら `[[acknowledged]]` に書く。後から足したサーバーにも効くので、なるべくサーバーごとに書く
- 承認した問題は、レポートの「承認済みの問題」に理由と期限と一緒に毎回出す。通知には件数だけを書く
- 対象が空の所見 (`updates/security_updates_pending` など、いくつかをまとめて 1 件で出すもの) は、中身が増えても同じ所見とみなす。新しい中身を見落とさないように、期限を短くする
- CVE はここには書けない。上の `modules.cve.acknowledged` に、部品と CVE の組で書く

### 動いていてほしいサービスとポート

```toml
[hosts.web1.modules.services]
required = ["nginx.service", "chrony.service"]

[hosts.web1.modules.ports]
allowed = ["tcp/22", "tcp/80", "tcp/443"]
```

`allowed` を書かないと、前の報告に無かったポートが出たときだけ知らせる。

### 監視するホストを決める

`[hosts.<名前>]` を書いたホストは、一度も報告が届いていなくても `hell-audit report` に `report_missing` で出る。入れ忘れや、送信が止まったことに気付ける。名前は、`--host`、`reports/` の下のフォルダ、hell-mon に登録した名前と揃える。
