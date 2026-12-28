# 仕様書に入れてほしい変更

> D15 の決まりで、AI は仕様書 (`docs/SPEC_ja.md`、`docs/SPEC_en.md`) を直接編集しない。
> 実装と仕様書に差が出たら、入れる場所と文をここに書く。仕様書に入ったら、その項目を消す。

S1〜S14 は 2026-12-16 に、S15 は 2026-12-17 に仕様書に入れた (D53)。モジュールの層と ON/OFF (D65〜D67) は、ユーザーの指示で 2026-12-19 に仕様書へ直接入れた (D68)。S16〜S30 は、版 0.2.0 にするときにユーザーが認めて 2026-12-21 に仕様書に入れた (D82)。

## S31 AI の見立ての段落と組み立て (D83)

`docs/SPEC_ja.md` の「AI の見立て」の最後の段落 (`priority` は…) を、次に置き換える。

> `priority` は `high`、`medium`、`low` で、見る順番を表す (所見の重大度とは別)。文字数は `summary`、`opinion`、`recommendation` が 2000、`title` が 200 までで、制御文字を除く。`summary`、`opinion`、`recommendation` の改行は段落として残し (30 段落まで、空の段落は捨てる)、`title` の改行は空白にする。レポートでは、結論 (`summary`)、優先して見るものの表、意見ごとの見出し (本文、根拠、推奨) の順に、優先度の順で並べる。根拠の所見はホスト、code、対象で示す。段落は 1 つずつ、Markdown や HTML として働かないようにし、行の頭が箇条書きや番号にならないようにする。捨てた意見は、数と最初の理由を書く。

`docs/SPEC_en.md` の同じ段落にも、同じ意味の文を入れる。

## S32 AI の見立ての判断と原因 (D84)

`docs/SPEC_ja.md` の「AI の見立て」の JSON の例を次にし、S31 の段落の後に下の文を足す。

```json
{
  "schema": 1,
  "written_at": "2026-12-17T07:00:00Z",
  "summary": "全体の見立て",
  "verdict": "warning",
  "items": [
    {"findings": ["<所見の id>"], "priority": "high", "title": "…", "opinion": "…", "recommendation": "…",
     "cause": "…", "safety": "check", "check": "…"}
  ]
}
```

> `verdict` (`safe`、`warning`、`critical`) は AI の全体の判断で、結論の見出しに 🟢 安全、🟡 問題あり、🔴 重大な問題 として出す。すぐ下に、決まった規則での判定 (いちばん悪いホストの状態と、critical と warning の数) を並べる。`cause` (起きたことの原因、300 文字まで)、`safety` (原因が安全か。`safe`、`check`、`danger` を 🟢 安全、🟡 要確認、🔴 危険 として出す)、`check` (追加で確かめること、300 文字まで) は意見ごとに書き、「起きたことと判断」の表 (番号、優先度、起きたこと、原因、判断、追加で確かめること) と意見ごとの見出しに出す。どれも省いてよい。決めた値のほかは形が違うものとして扱う。根拠の所見は、意見ごとに「対象の所見」として出す。

`docs/SPEC_en.md` にも同じ意味の文を入れる。

## S33 AI の見立ての申し送り (D85)

`docs/SPEC_ja.md` の「AI の見立て」の JSON の例の一番外に次を足し、S32 の段落の後に下の文を足す。

```json
  "handover": [{"since": "2026-12-21", "title": "…", "check": "…"}],
  "handover_results": [{"title": "…", "status": "resolved", "result": "…"}]
```

> `handover` は次の回に確かめること (申し送り) で、`since` (最初に申し送った日、YYYY-MM-DD)、`title` (200 文字まで)、`check` (どう確かめるか、300 文字まで) を書く。`handover_results` は前の回の申し送りを確かめた結果で、`title`、`status` (`resolved`、`carried`、`worse` を 🟢 済み、🟡 引き続き見る、🔴 悪くなった として出す)、`result` (300 文字まで) を書く。どちらも省いてよく、30 件まで。所見の id は要らない。形が違うものは 1 件ずつ捨て、その数を出す。レポートでは、確認結果を結論の後に「前回の申し送りの確認結果」として、申し送りを見立ての最後に「申し送り (次の回に確かめること)」として、表で出す。前の回の申し送りを読むのは AI で、hell-audit は前の回の JSON を読まない。

`docs/SPEC_en.md` にも同じ意味の文を入れる。

## S34 別の道具の AIDE の基準と webscan の遮断 (D86)

`docs/SPEC_ja.md` の「webscan」の「`/etc/nginx/conf.d/hell-defense-webscan.conf` が無ければ使わない。」を次に置き換える。

> role の `hellaudit_webscan_unit` に unit のファイルを書くと、`/etc/hell-audit/webscan/ban.service` にリンクを置き、防御の role のサービスの代わりに、その unit の journal を読む (ログの形が同じもの)。リンクの先が今ある `.service` でなければ失敗にする。リンクも `/etc/nginx/conf.d/hell-defense-webscan.conf` も無ければ使わない。

「aide」の「role で `hellaudit_aide: true` にしたときだけ動く。」を次に置き換える。

> role で `hellaudit_aide: true` にするか、`hellaudit_aide_existing` (`config`、`database`、`accepted`) を書いたときだけ動く。後のほうは、別の道具が使っている AIDE の設定、基準、受け入れの記録を読むだけで、どれも書き換えない。2 つは一緒に使えない。

`docs/SPEC_en.md` にも同じ意味の文を入れる。

## S35 作者が GitHub で出した勧告 (D91)

`docs/SPEC_ja.md` の「CVE の照合」に、次を入れる。

- 図の `OWASP CRS"] --> J` を `OWASP CRS<br>GitHub の勧告"] --> J` にする。`crates/cve` の行と最初の段落の「FIRST EPSS」の後に「、方針に書いた部品の GitHub の勧告」を足す
- 所見の表に次の 3 行を足す

> | `cve_upstream_advisory` | warning | `ghsa` に書いた、ディストリビューションのパッケージの上流の版に当たる作者の勧告のうち、外から届く部品の重いものと、公開から 24 時間以内のもの | `ghsa`、`internet` |
> | `cve_upstream_advisory` | info | そのほかの、上流の版に当たる作者の勧告 | `ghsa` |
> | `cve_ghsa_not_checked` | info | 版の範囲を読めない勧告、製品の名前が方針に無い勧告、上流の版を読めない部品がある | `ghsa` |

- `cve_source_failed` の行の一覧に「GitHub の勧告」を足す
- `go_modules` の説明の後に、次の段落と例を足す

> `ghsa` には、部品 (ソースパッケージか snap の名前) ごとに、作者が勧告を出す GitHub のリポジトリ (`repo`) と、勧告の中での製品の名前 (`packages`。大文字と小文字は区別しない) を書く。GitHub が確かめた勧告は OSV.dev に入っているので、リポジトリにしか無いものを読む。比べる版は `go_modules` と同じく先頭の `数.数.数`。ディストリビューションが作っていないパッケージと snap で当たったものは、ふつうの CVE と同じ所見になり、日数は勧告の公開から数える。ディストリビューションのパッケージは、修正だけを取り込んでいることがあるので `cve_upstream_advisory` に分け、CVE の番号がある勧告は、ディストリビューションの一覧があればそちらに任せる。番号の無いものは GHSA の番号で出し、`acknowledged` の `cve` にも GHSA の番号を書ける。GitHub に送るのはリポジトリの名前だけで、認証は使わない。一覧は `ghsa.json` に 12 時間控え、取れなければ `cve_source_failed` を出して古い控えで判定する。

```toml
[hosts.web1.modules.cve.ghsa]
docker-ce = { repo = "moby/moby", packages = ["Docker Engine", "docker-ce"] }
```

- `--cache` のフォルダの一覧に `ghsa.json` を足す

`docs/SPEC_en.md` にも同じ意味の文を入れる。

## S36 持ち主の無いファイルを方針で外す (D92)

`docs/SPEC_ja.md` の「integrity」の表の `unowned_system_file` の行の「方針の項目」に `expected_unowned` を書き、表の後に次の文を入れる。

> `expected_unowned` には、どのパッケージのものでもなくてよいと確かめたファイルのパスを書く (既定は空)。パスの全体が同じものだけを判定から外す。事実と、数の推移 (`unowned_files`) には残る。

`docs/SPEC_en.md` にも同じ意味の文を入れる。

## S37 検査の負荷が大きい要求を断る (D93)

`docs/SPEC_ja.md` の防御の表の `helldef_modsecurity` の行の説明の終わりに、次の文を足す。

> `helldef_modsecurity_max_cookies`、`helldef_modsecurity_deny_multipart`、`helldef_modsecurity_deny_json` (既定は使わない) で、検査の負荷が大きい形の要求を、`DetectionOnly` でも本文を読む前に断る。`helldef_modsecurity_json_paths` に書いたパスの JSON と、除外で検査しない要求は断らない

`docs/SPEC_en.md` にも同じ意味の文を入れる。

## S38 手動の遮断と解除の role (D94)

`docs/SPEC_ja.md` の防御の表の `helldef_webscan` の行の後に、次の行を足す。

> | `helldef_manual` | 監査サーバー (hell-mon) の画面から、管理者が押したときだけ SSH で命じて、相手を期限つきで遮断し (`inet hell_manual`)、手動の遮断と、webscan と portscan の自動遮断を 1 つずつ外す。鍵 (`helldef_manual_key`) は専用の利用者 `hell-block` に、接続元 (`helldef_manual_from`) と強制コマンドを付けて置き、シェルや転送には使えない。遮断は 1 つのアドレスか /24 (IPv6 は /64) で、期限が要る。上限は `helldef_manual_max` (既定 200 件)、`helldef_manual_max_hours` (既定 168 時間)、`helldef_manual_max_releases` (既定 20 件)。遮断しない相手と特別な範囲は断る。scanblock と geoblock は外さない |

`docs/SPEC_en.md` にも同じ意味の行を入れる。

## S39 webscan と portscan の遮断の延長 (D95)

`docs/SPEC_ja.md` の防御の表の `helldef_webscan` の行の説明の終わりに、次の文を足す。

> 1 回目の遮断は `helldef_webscan_ban_seconds` (既定 24 時間)。遮断が明けてから `helldef_webscan_repeat_forget_days` (既定 30 日) のうちにまた届いた相手は、`helldef_webscan_repeat_ban_days` (既定 7 日、30 日。最長 30 日) の順に長く止める。/24 ごとの遮断は延ばさない。控えは `/var/lib/hell-defense-webscan/bans.txt`

同じ表の `helldef_portscan` の行の説明を、次に替える。

> 閉じたポートを次々に試す相手を、`inet hell_portscan` で遮断する。1 回目は `helldef_portscan_ban_hours` (既定 24 時間)。繰り返す相手は、`helldef_portscan_repeat_ban_days` (既定 7 日、30 日。最長 30 日) と `helldef_portscan_repeat_forget_days` (既定 30 日) で、webscan と同じように長く止める (`hell-defense-portscan-ban.service`)。/24 ごとの遮断は延ばさない。控えは `/var/lib/hell-defense-portscan/bans.txt`

`docs/SPEC_en.md` にも同じ意味の文を入れる。

## S40 webscan がクエリを見ないパス (D96)

`docs/SPEC_ja.md` の防御の表の `helldef_webscan` の行の説明の終わりに、次の文を足す。

> `helldef_webscan_ignore_query_prefixes` に書いたパスの先頭では、クエリ (`?` の後ろ) を除いたパスだけに印を付ける (既定は空)

`docs/SPEC_en.md` にも同じ意味の文を入れる。

## S41 webscan の長い時間と 404 の規則 (D97)

`docs/SPEC_ja.md` の防御の表の `helldef_webscan` の行の説明の終わりに、次の文を足す。

> 24 時間 (`helldef_webscan_slow_window`) に `probe` の違うパス (クエリは除く) が 3 つの送信元も遮断する (`probe_slow`)。どの印にも当たらない 404 には `notfound` を付ける (`helldef_webscan_notfound`)。`notfound` (10 分)、`notfound_slow`、`bad_slow` (24 時間) は、`helldef_webscan_ban_rules` に書いたものだけを遮断に使い、書かないものと、/24 ごとの `net_slow` は `[webscan watch]` に記録する。`notfound` の遮断は `helldef_webscan_ban_seconds` のままで、延ばさず、/24 ごとの遮断にも数えない。`helldef_webscan_notfound_ignore_prefixes` のパスには `notfound` だけを付けない

`docs/SPEC_ja.md` の「webscan」の表の終わりに、次の 2 行を足す。

> | `webscan_watched` | info | 遮断に使っていない規則に、送信元が届いた (`[webscan watch]`) |
> | `webscan_persistent` | info | 遮断も許可もされていない、印の付いた送信元が、前の報告から続けて来ている |

`docs/SPEC_en.md` にも同じ意味の文と行を入れる。

## S42 configs の見る場所 (D100)

`docs/SPEC_ja.md` の「configs」の段落で、「`/etc/systemd/system/` の `.service` と `.timer`」を「`/etc/systemd/system/` の `.service`、`.socket`、`.timer`」に替え、「`/etc/default/grub.d/`、」の後に次を足す。

> 防御の role の `/etc/hell-defense/` と `/etc/hell-defense/modsecurity/` (CRS の本体は見ない)、`/home/hell-block/.ssh/authorized_keys`、

`docs/SPEC_en.md` の同じ段落では、「`.service` and `.timer` files」を「`.service`, `.socket` and `.timer` files」に替え、「`/etc/default/grub.d/`,」の後に次を足す。

> `/etc/hell-defense/` and `/etc/hell-defense/modsecurity/` from the defense roles (not the CRS rules themselves), `/home/hell-block/.ssh/authorized_keys`,
