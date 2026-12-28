# モジュール開発の標準

[English](module-dev_en.md)

hell-audit に、第三者が作ったモジュール (**外部モジュール**) を組み込むための決まり。AI に頼んで作ることを前提に、この文書と見本 [contrib/example-service](../contrib/example-service) だけで正しいモジュールを書けるようにしてある。

- 頼む人が読む所: [AI への頼み方](#ai-への頼み方)、[組み込む前に人が確かめること](#組み込む前に人が確かめること)
- 作る AI が読む所: 全部。終わりは[できあがりの条件](#できあがりの条件)で確かめる

## AI への頼み方

hell-audit のリポジトリを手元に置き、そのフォルダで AI に次のように頼む。`<…>` は書き換える。

```text
docs/module-dev_ja.md を全部読み、その決まりに従って、hell-audit の外部モジュールを作ってください。

- 対象: <ソフトウェアの名前と版。公式の文書の URL>
- id: <作った人>-<名前>
- ライセンス: <MIT など>
- 知りたいこと: <止まっていないか、版が古くないか、危ない設定が無いか、など>
- 問題とみなす条件: <例: 止まっていたら warning、認証なしなら critical>
- 対象のサーバーで取った本物の出力: <貼る。秘密、アドレス、ホスト名は書き換える>

出力の形や意味が分からないときは、推測せずに聞いてください。
最後に「できあがりの条件」を 1 つずつ確かめ、動かしたコマンドと結果を見せてください。
```

本物の出力を渡すのがいちばん大事。渡さないと、AI は出力の形を想像で書くことになる。

## モジュールの層

| 層 | id の形 | 置き場所 | ON/OFF |
| --- | --- | --- | --- |
| コア | `sshd` | `crates/modules/src/` | いつも動く |
| 標準添付 | `nginx` | `crates/modules/src/bundled/` | 設定で切れる |
| **外部** | `acme-widget` (必ず `-` を含む) | `contrib/acme-widget/` | 設定で切れる |

どれも同じ `Module` trait を実装する。外部モジュールを作るときに変えてよいのは、次の 3 か所だけ。`crates/core` やほかのモジュールは変えない。

1. `contrib/<id>/` (新しいフォルダ)
2. `crates/modules/Cargo.toml` の依存の 1 行
3. `crates/modules/src/external.rs` の登録の 1 行

`Cargo.lock` は cargo が書き換える。

## 動く場所

```mermaid
flowchart LR
  subgraph S["監査されるサーバー (root)"]
    direction TB
    D["detect<br>対象はあるか"] --> C["collect<br>出力を集める"] --> P["parse<br>事実にする"]
  end
  subgraph M["監査サーバー"]
    E["evaluate<br>所見を出す"]
  end
  P -- "報告 (事実だけ)" --> E
```

| 関数 | 仕事 | してよいこと |
| --- | --- | --- |
| `manifest` | 宣言を返す | `static` の値を返すだけ |
| `detect` | 対象が入っているかを見る | `host.has_command`、`host.exists` |
| `collect` | 出力とファイルを集める。解釈しない | `HostCtx` の関数だけ |
| `parse` | 集めた文を事実にする | 計算だけ (サーバー、時刻、乱数に触らない) |
| `evaluate` | 事実、前の事実、方針から所見を出す | 計算だけ。時刻は `input.now` |

## 守る決まり

外部モジュールは root で動く agent に入る。だから、次のことを必ず守る。「確かめ」は、破ったときに見つける仕組み。

| # | 決まり | 確かめ |
| --- | --- | --- |
| 1 | サーバーを変えない。書き込み、起動、停止、読み直しをするコマンドや引数を使わない | 人 |
| 2 | サーバーには `HostCtx` だけで触る。`std::fs`、`std::process`、`std::net`、環境変数、スレッドを使わない | clippy |
| 3 | 通信しない。コマンドにも外へ問い合わせる引数を付けない | clippy (コマンドの引数は人) |
| 4 | 動かすコマンドを `commands` に全部書く。名前だけで、パスは書かない | 実行時に断る |
| 5 | コマンドの引数と、読むパスは、コードに書いた定数だけ。サーバーで読んだ値を入れない。`sh -c` を使わない | 型 (プログラム名とパス)、人 (引数) |
| 6 | 報告に秘密を入れない。トークン、パスワード、URL の問い合わせ部分、ログの本文、設定の全文を `Data` に入れない | 見本の `secrets` |
| 7 | 攻撃者が書ける文 (ユーザー名、パス、User-Agent など) は `clean(文, 長さ)` を通し、種類の多いものは `tools::top` で数を切る。事実は 128 KiB まで | 大きさは見本の `check` |
| 8 | 分からないものを「問題なし」にしない。知らない値、足りない項目は `ModuleError::Parse` にする | 試験を書く |
| 9 | `unwrap`、`expect`、`panic!`、`x[i]`、`unsafe` を使わない (試験の中は、`unsafe` のほかはよい) | clippy、コンパイラ |
| 10 | 方針の構造体に `#[serde(deny_unknown_fields, default)]` を付ける。項目の名前に `enabled` を使わない | 見本の `check` (`enabled` は人) |
| 11 | 依存を足さない。使えるのは `hell-audit-core`、`serde`、`serde_json`、`time` (workspace のもの) | 人。`build.rs`、proc-macro、`git`、`path` は自己監査 |
| 12 | 決まりの確かめを `#[allow(...)]` などで外さない | 自己監査 |

clippy は [contrib/clippy.toml](../contrib/clippy.toml)、自己監査は [tools/self-audit.sh](../tools/self-audit.sh)。どちらも間違いを見つけるためのもので、悪意のあるコードは止められない。

## 作る手順

### 1. 見本を写す

```bash
cp -R contrib/example-service contrib/acme-widget
```

`contrib/acme-widget/Cargo.toml` の `name` を `hell-audit-module-acme-widget` に、`description` を対象の説明に、`license` を自分のモジュールのライセンスにする ([ライセンス](#ライセンス))。ほかの行は変えない (`[lints] workspace = true` を消すと自己監査に失敗する)。

### 2. 宣言を書く

```rust
static MANIFEST: Manifest = Manifest {
    id: "acme-widget",
    version: 1,
    title: "widget の状態",
    commands: &["widgetctl"],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Daily,
};
```

| 項目 | 決まり |
| --- | --- |
| `id` | `<作った人>-<名前>`。英小文字で始め、英小文字、数字、`-` だけで 40 字まで。フォルダの名前と同じにする。後から変えない |
| `version` | 1 から。`Data` の形か意味を変えたら 1 上げる。版の違う前の事実とは比べなくなる |
| `title` | 一覧に出る短い説明 |
| `commands` | 動かすコマンドの名前の全部。`/usr/sbin`、`/usr/bin`、`/sbin`、`/bin` の順に探す。`/usr/local/bin` は探さない |
| `families` | `Debian` は Ubuntu、`Rhel` は RHEL、Rocky Linux、AlmaLinux など。確かめていない OS は書かない |
| `privilege` | `Root` は root が要る。`User` は要らない |
| `interval` | `Daily` にする (今は使っていない) |

### 3. 集める

```rust
fn detect(&self, host: &HostCtx) -> Availability {
    if host.has_command("widgetctl") {
        Availability::Ready
    } else {
        Availability::Missing("widget が入っていない".into())
    }
}

fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
    let status = CommandSpec::new("widgetctl").args(["status", "--json"]);
    Ok(RawOutput::new()
        .with("status", host.run(status)?.stdout)
        .with_ok("config", host.read("/etc/widget.conf", 64 * 1024)))
}
```

`?` は、無ければ判定できないものに使う (モジュールが `failed` になる)。`with_ok` は、無くても続けられるものに使う。失敗は `HostCtx` が覚えていて、報告の `errors` に載る。

`HostCtx` の関数。パスは `&'static str` なので、コードに書いた定数しか渡せない。

| 関数 | 返すもの |
| --- | --- |
| `os()` | `OsInfo` (`id`、`version_id`、`family`) |
| `has_command(名前)` | 宣言したコマンドが入っているか |
| `run(CommandSpec)` | `CommandOutput` (`code`、`stdout`、`stderr`) |
| `exists(パス)`、`modified(パス)` | あるか、書き換えられた時刻 |
| `read(パス, 上限)` | ファイルの中身。上限 (バイト) を超えたら失敗 |
| `read_tail(パス, 上限)` | 終わりの分だけと、頭を切ったかどうか。ログに使う |
| `read_matching(フォルダ, 終わりの文字, 上限)` | 直下の、名前が合うファイルの中身の一覧 |
| `read_in_subdirs(フォルダ, ファイル, 上限)` | `フォルダ/*/ファイル` の、フォルダの名前と中身 |
| `list_files(フォルダ)` | 直下のファイルのパスと、リンクの先 |
| `sha256(パス, 上限)`、`sha256_dir(フォルダ, 終わりの文字, 上限)` | 中身を送らずに、変わったかを見るためのハッシュ |
| `process_exe(pid)` | プロセスの実行ファイルの場所 |

`CommandSpec` の既定は、120 秒、標準出力 8 MiB、終了コード 0 だけが成功。`.arg` `.args` で引数、`.timeout(Duration)`、`.max_output(バイト)`、`.ok_codes(&[0, 3])`、`.env(名前, 値)` で変える。シェルは通らないので、`|`、`*`、`$` は働かない。

`hell_audit_core::tools` には、`journal()` (この 24 時間の journalctl)、`top(数えたもの, n)`、`list(数えたもの, n)`、`parse_network`、`contains` がある。

#### ディストリビューションの違い

集め方が違えば `collect` の中で `host.os().family` を見て分ける。`parse` の出力 (`Data`) は同じ形にして、`evaluate` には OS の違いを持ち込まない。

```rust
let log = match host.os().family {
    OsFamily::Rhel => "/var/log/widget/widget.log",
    _ => "/var/log/widget.log",
};
```

### 4. 事実にする

`Data` は監査サーバーに届く、ただ 1 つのもの。判定に使うものだけを入れる。

- 読めなかったものは `Option` の `None` にし、「無い」や `0` と混ぜない
- 推移を見たい数値は `Facts::new(&data)?.metric("failed_jobs", Some(数))` で足す。レポートの推移に出る
- 「この 24 時間」を数えるものは、ログの時刻で切る。agent は 1 日 1 回動く

### 5. 所見を出す

```rust
Finding::new(Severity::Warning, "widget_down", "", "widget が止まっている")
```

| 重大度 | 使うとき |
| --- | --- |
| `Critical` | すぐに人が動くべきもの。認証なしで外に開いている、など |
| `Warning` | 放っておくと困るもの |
| `Info` | 知らせるだけ。問題とは数えない |

- `code` は英小文字、数字、`_` だけ。意味を後から変えない。ほかのモジュールと区別しやすい言葉で始める (`widget_…`)
- `subject` は何についての所見か (ジョブの名前など)。無ければ空。同じ `code` で同じ `subject` の所見を 2 つ出さない。同じ問題かどうかはホスト、モジュール、code、subject で決まるので、日ごとに変わる値 (件数、時刻) は `subject` でなく `message` に書く
- `message` は日本語で 1 文。何が起きているかを書く
- 前の報告と比べるときは `input.previous::<Data>()`。`None` (初めての報告、版が違う) なら何も言わない
- しきい値は方針の項目にして、既定値を付ける。利用者は `policy.toml` の `[modules.acme-widget]` に書く

### 6. 試験を書く

見本の `tests` を置き換える。次の 4 つは必ず書く。

1. `check(&Widget, Layer::External)` が空 (決まりの確かめ)
2. 正常なサーバーの出力で、所見が 0 件
3. 問題のあるサーバーの出力で、期待した `code` が出る
4. 知らない出力で `parse` が `Err` になる

```rust
let host = FakeHost::new(&[("/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n")])?;
let sample = Sample {
    host: &host,
    runner: FakeRunner::new().on("widgetctl status", 0, 本物から取った出力),
    secrets: &["s3cr3t-token"],      // 出力に混ぜておき、報告に出ないことを確かめる
    policy: json!({}),
};
let checked = sample.check(&Widget)?; // 決まりを破っていれば、その一覧が Err で返る
```

期待する結果は、対象の仕様と、頼んだ人の条件から決める。動かした結果を写さない。出力は本物から取り、秘密、アドレス、ホスト名は書き換える (アドレスは `192.0.2.1` など)。

### 7. 組み込む

`crates/modules/Cargo.toml` の `[dependencies]` に 1 行。

```toml
hell-audit-module-acme-widget = { path = "../../contrib/acme-widget" }
```

`crates/modules/src/external.rs` に 1 行 (crate の名前の `-` は `_` になる)。

```rust
pub(crate) fn register(set: ModuleSet) -> ModuleSet {
    set.external(hell_audit_module_acme_widget::Widget)
}
```

agent と監査サーバーの**両方**を作り直して入れ替える。片方だけだと、監査サーバーは `module_unknown` か `module_absent` を出す。

### 8. 説明を書く

`contrib/acme-widget/README.md` に、何を見るか、動かすコマンドと読むファイル、所見の表 (code、重大度、条件、方針の項目)、確かめた OS と対象の版、ライセンスを書く。仕様書やモジュールの一覧には足さない (コアと標準添付だけが載る)。

## できあがりの条件

全部がそろったら完成。AI は、動かしたコマンドと結果を頼んだ人に見せる。

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`。登録したモジュールは `crates/modules/tests/contract.rs` も自動で確かめる
- [ ] `cargo run -q -p hell-audit -- modules` の一覧に、`外部` として出る
- [ ] 変えたのが `contrib/<id>/` と登録の 2 行 (と `Cargo.lock`) だけ
- [ ] 対象が入った使い捨ての Linux で `sudo hell-audit-agent collect --module <id> --output report.json` を動かし、`report.json` を読んで、値が正しく、秘密が無い
- [ ] 対象の入っていないサーバーで `skipped` になる
- [ ] `contrib/<id>/README.md` がある

Linux で動かせなかったら、「確かめていない」と書く。動いたことにしない。

## 組み込む前に人が確かめること

**外部モジュールは root で動く。** 組み込むことは、その作者に全部のサーバーの root を渡すことと同じ。機械の確かめに合格しても、悪意が無いとは言えない。

1. `contrib/<id>/` を全部読む。1 ファイル、数百行のはずで、読めないほど大きいか、分かりにくければ断る
2. `commands` と引数を見る。対象を変えるもの、外と通信するもの、任意のコードを動かせるもの (`sh`、`python3`、`curl` など) があれば断る
3. `Cargo.toml` の依存が、見本より増えていない
4. 報告に入る `Data` に、外に出て困るものが無い
5. `Cargo.toml` の `license` と README のライセンスが同じで、自分の使い方 (とくに、組み込んだ実行ファイルを人に配るか) に合う

git の URL や crates.io から直接は組み込めない。版が黙って変わらず、読んだものがそのまま入るように、ソースを `contrib/` に写す。実行ファイルを後から読み込むプラグインの仕組みも、同じ理由で無い。

## ON/OFF

組み込んだモジュールは、何も書かなければ動く。切るときは次のどちらか。

```toml
# サーバー: /etc/hell-audit/agent.toml (集めない。Ansible なら hellaudit_modules)
[modules]
acme-widget = false
```

```toml
# 監査サーバー: policy.toml (届いても使わない)
[modules.acme-widget]
enabled = false
```

詳しくは[仕様書](SPEC_ja.md#モジュールの-onoff)。

## 互換性

- hell-audit は 1.0 より前で、`Module` trait と `HostCtx` は変わることがある。変えたときは `changelog.md` に書き、`contrib/` の中のモジュールは同じ変更で直す。外に置いたモジュールは、写し直すときにコンパイラが教える
- 事実 (`Data`) の形を変えたら `version` を上げる。所見の `code` の意味は変えず、新しい `code` を足す
- 外部モジュールからは、ほかのモジュールの事実を読めない。突き合わせ (`Correlation`) は本体だけのもの

## ライセンス

hell-audit は MIT か Apache-2.0 の、使う人が選んだ方 ([LICENSE-MIT](../LICENSE-MIT)、[LICENSE-APACHE](../LICENSE-APACHE))。見本も同じなので、写して変えて配ってよい。見本から写した部分が残るモジュールを配るときは、選んだライセンスの条件に従う。MIT なら、hell-audit の著作権の表示と許諾の文 (`LICENSE-MIT` の全文) を添える。

モジュールのライセンスは作った人が決め、SPDX の書き方 (`MIT`、`Apache-2.0` など) で `Cargo.toml` の `license` と README に書く。迷ったら hell-audit と同じ `MIT OR Apache-2.0` にする。AI は、ライセンスを勝手に決めず、頼んだ人に確かめる。ほかのソフトウェアのコードを写すときは、そのライセンスで許されていることを確かめ、出どころを README に書く。

## よくある間違い

| 間違い | 正しくは |
| --- | --- |
| `host.run(...)` の失敗を `unwrap_or_default()` で消す | `?` か `with_ok`。空の出力は「問題なし」に見える |
| 止まっているサービスで終了コードが 0 でなく、`failed` になる | `.ok_codes(&[0, 3])` のように、意味のあるコードを足す |
| 知らない状態を `_ => false` にする | `_ => return Err(ModuleError::Parse(...))` |
| `evaluate` で今の時刻を取る | `input.now` を使う |
| 入っていないのに `Ready` を返す | `detect` で `Missing(理由)`。入っていないのは問題ではない |
| 版が古いかどうかを、コードに書いた版の番号で決める | 版は事実として残し、基準は方針の項目にする |
| `status` の中の件数を `subject` に入れる | `message` に書く。`subject` に入れると毎日「新しい問題」になる |
