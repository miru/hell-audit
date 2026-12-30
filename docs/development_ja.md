# 開発者向けの手引き

[English](development_en.md)

hell-audit を直す人のための手引き。中の仕組みは[内部構造](architecture_ja.md)、守る決まりと経緯は [docs/ai/DECISIONS.md](ai/DECISIONS.md) にある。

## 守ること

変更のたびに次を崩していないかを見る。どれも[リリースの前の自己監査](#リリース)で確かめる項目でもある。

1. 集める側は読むだけ。設定を変えず、待ち受けも外への通信もしない
2. root で動く部分は、外から取ったデータを読まない
3. 外部コマンドは `crates/core/src/runner.rs` だけが動かす。サーバーの中のデータを引数に入れない
4. 失敗を「問題なし」に見せない。集められなかった、照らせなかった、判定できなかったことは所見にする
5. 報告は乗っ取られたサーバーが書いたものかもしれないとして扱う
6. `unsafe` を使わない

## 手元で確かめる

GitHub Actions は手動でだけ動く (D27)。ふだんの確かめは手元で行う。

```bash
tools/self-audit.sh
```

| 確かめ | 中身 |
| --- | --- |
| 書式 | `cargo fmt --all --check` |
| lint | `cargo clippy --workspace --all-targets --locked -- -D warnings` |
| 試験 | `cargo test --workspace --locked` |
| 依存 | 脆弱性、ライセンス、出どころ ([cargo-deny](https://github.com/EmbarkStudios/cargo-deny) と `deny.toml`) |
| `unsafe` | 使っていない |
| コマンドの実行 | `runner.rs` の 1 か所だけ |
| GitHub Actions | コミットで固定している |
| 秘密 | 秘密らしい文字列が無い |

### Linux での確かめ

systemd、lynis、SELinux など、本物の Linux でしか分からないものは、使い捨ての Linux で動かす。手元の Mac では Lima の VM を使う。

```mermaid
flowchart TD
  A["変更"] --> B["tools/self-audit.sh<br>(Mac でも Linux でも)"]
  B --> C{"何を変えたか"}
  C -- "モジュールの集め方" --> D["tools/test-on-host.sh<br>Ubuntu の VM で全モジュール"]
  C -- "role、systemd の unit" --> E["tools/test-role.sh<br>Ubuntu と<br>SELinux が有効な Rocky 9"]
  C -- "送信" --> F["tools/test-delivery.sh<br>2 台から本物の hell-mon へ"]
  C -- "判定、文書だけ" --> G["self-audit だけで足りる"]
```

| すること | コマンド | 要るもの |
| --- | --- | --- |
| 全モジュールを本物の道具で (使い捨ての Linux、root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-on-host.sh <実行ファイルのフォルダ>` | jq、openssl、lynis、sshd、ufw、nftables、nginx、ModSecurity、auditd、ansible-core、curl、Docker |
| role (使い捨ての Linux、root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-role.sh <実行ファイルのフォルダ> <報告を置く先>` | ansible-core |
| 手動の遮断と解除の role (使い捨ての Linux、root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-manual-block.sh [block\|release\|key\|remove]...` | ansible-core、nftables、動いている sshd、python3、iproute2 |
| webscan と portscan の遮断の数え方 (どこでも) | `tools/test-ban.py` (`tools/self-audit.sh` でも動く) | python3 |
| webscan の role (使い捨ての Linux、root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-webscan.sh` | ansible-core、nginx、nftables、python3、iproute2、curl |
| portscan の role (使い捨ての Linux、root) | `HELL_AUDIT_DISPOSABLE=1 tools/test-portscan.sh` | ansible-core、nftables、python3、iproute2 |
| role を入れたサーバーの再起動 (cloud-init の有効な Ubuntu) | `tools/test-boot.sh [イメージ]` | docker |
| RHEL 系の systemd をコンテナで | `tools/test-role-in-container.sh <イメージ> <実行ファイルのフォルダ>` | Docker、jq |
| 毎日の流れと短い間隔の流れの通し (Linux。外には何も送らない) | `tools/test-flows.sh <hell-audit の実行ファイル>` | python3、util-linux (`unshare`) |
| 2 台から hell-mon に届くか | `HELL_AUDIT_DISPOSABLE=1 tools/test-delivery.sh <静的な実行ファイルのフォルダ> <hell-mon のリポジトリ>` | Docker、ansible-core、jq、hell-mon をビルドする道具 |
| ディストリビューションごとに | `tools/test-in-container.sh <イメージ> <実行ファイルのフォルダ>` | Docker、jq |
| 上のどれかを Mac の VM で | `tools/in-vm.sh <VM の名前> '<上のコマンド>'` | Lima |

`HELL_AUDIT_DISPOSABLE=1` が要る試験は、サーバーの設定を変える。使い捨ての環境でだけ動かす。

VM の作り方と、それぞれの試験に要るものは [docs/ai/STATE.md](ai/STATE.md) の「確かめ方」にある。ARM の VM でのビルドの target は `aarch64-unknown-linux-musl`。

## モジュールを足す

第三者のモジュール (外部モジュール) は[モジュール開発の標準](module-dev_ja.md)だけで作れる。ここに書くのは、hell-audit に標準で入れるモジュールの足し方。

| 足す先 | 条件 | 置き場所と登録 |
| --- | --- | --- |
| コア | どの対応 OS にも初めからある機能だけを見る。切れないので、慎重に足す | `crates/modules/src/<名前>.rs`、`lib.rs` の `builtin()` に `.with(...)` |
| 標準添付 | OSS やサービスを見る | `crates/modules/src/bundled/<名前>.rs`、`bundled/mod.rs` の `register()` に `.bundled(...)` |

```mermaid
flowchart TD
  A["Module を実装"] --> B["層を選んで登録"]
  B --> C["試験<br>FakeRunner で決めた出力"]
  C --> D["本物の Linux で<br>test-on-host.sh"]
  D --> E["仕様書<br>modules_ja.md<br>changelog.md"]
```

1. 上の表の場所に `<名前>.rs` を作り、`Module` trait を実装する。守る決まりと `HostCtx` の関数は、外部モジュールと[同じ](module-dev_ja.md#守る決まり)
   - `manifest`: id、版 (1 から)、使うコマンドの全部、対応する OS、root が要るか
   - `detect`: 道具が無ければ `Availability::Missing(理由)`
   - `collect`: `HostCtx` の `run` と `read` だけを使う。読むパスはコードに書いた定数にする
   - `parse`: 生の出力を事実にする。報告に入れてよいものだけを残す (ログの全文、秘密、攻撃者が長く書ける文字列は入れない)
   - `evaluate`: 事実、前の事実、方針から所見を出す。方針の構造体には `#[serde(deny_unknown_fields, default)]` を付ける
2. 上の表の関数に登録する。ほかの所は変えない。`crates/modules/tests/contract.rs` が、登録した全部のモジュールの決まりを確かめる
3. 試験を書く。`hell_audit_core::testing` の `FakeRunner` は、決めたコマンドの出力を返す作りもののサーバー。実物の出力を `crates/modules/tests/fixtures/` に置いてもよい (実際のアドレスやホスト名は消す)
4. 本物の Linux で `tools/test-on-host.sh` を動かす。Ubuntu と RHEL 系の両方で
5. 文書を直す: [仕様書](SPEC_ja.md) に所見の表、[モジュールの一覧](modules_ja.md) に 1 行、`changelog.md` に 1 行

事実の形 (`facts.data`) を変えたら、モジュールの `version` を上げる。版の違う前の事実は比べる相手にならないので、「前の報告と比べる」所見は 1 回出なくなる。

### 突き合わせを足す

複数のモジュールの事実を比べる判定は、`Correlation` trait で書き、`crates/modules/src/correlate.rs` に足す。監査サーバーだけで動く。

## 文書を直す

| 変えたもの | 直す文書 |
| --- | --- |
| 所見、方針の項目、報告の形 | [仕様書](SPEC_ja.md) (日英) |
| モジュールの追加、削除 | 仕様書、[モジュールの一覧](modules_ja.md) (日英)、README の表。外部モジュールなら `contrib/<id>/README.md` だけ |
| `Module` trait、`HostCtx`、`tools`、確かめの道具 | [モジュール開発の標準](module-dev_ja.md) (日英)、`contrib/example-service` |
| コマンド、role の変数、手順 | [使い方の手引き](guide/) (日英) |
| 利用者が書く設定の項目 (方針、通知、agent、inventory) | [設定ファイルのサンプル](../examples/README_ja.md)。既定値はコメントのまま書く |
| レポートの形、AI の見立ての欄 | [見本](../examples/ai-report/README_ja.md) (`UPDATE_SAMPLES=1 cargo test -p hell-audit sample` で作り直して差分を読む)、[指示のひな形](../tools/ai/daily-review.md)、README の出力例 (日英) |
| crate の分け方、流れ、信頼の境界 | [内部構造](architecture_ja.md) (日英) |
| どれでも | `changelog.md` に 1 行 |
| 決めたこと、今の状態 | [docs/ai/DECISIONS.md](ai/DECISIONS.md)、[docs/ai/STATE.md](ai/STATE.md) |

AI エージェントは仕様書を直接編集しない (D15)。入れる場所と文を [docs/ai/SPEC_CHANGES.md](ai/SPEC_CHANGES.md) に日英で書き、人が許したときに仕様書へ移す。

図は Mermaid で Markdown の中に書く。1 枚の図で言うことは 1 つにし、上に、その図で分かることを 1 文で書く。実際のアドレス、ホスト名、ユーザー名は書かない (例は `web1` などにする)。

## ブランチ

ブランチは 2 つ。`main` はリリースしたもので、直接は変えない。作業は `develop` から作業用のブランチを切り、`develop` へのプルリクエストにする。リリースするときに `develop` を `main` へマージする。サーバーに入れるのは、`main` のリリースした版だけにする。

開発もこの公開のリポジトリで行うので、`develop` と、そこへのプルリクエストは誰でも読める。push の前に、公開しない値 (実際のサーバーの名前やアドレス、個人の情報) が、ファイル、コミットの文と作者、プルリクエストの文に無いことを確かめる。push したものは、後から消しても残ることがある。

脆弱性の直しは、`develop` に入れたときに弱点が分かる。非公開の Security Advisory の下書きで用意し、リリースの直前に `develop` に入れる。直していない弱点は、公開の Issue、プルリクエスト、文書に書かない。

## リリース

`develop` で版と記録を用意し、`main` にマージしてから、タグを付けて公開する。

```mermaid
flowchart TD
  A["develop で<br>Cargo.toml の版を上げ<br>changelog.md を書く"] --> B["docs/audits/vX.Y.Z.md を<br>TEMPLATE.md から作り<br>コードを見直して記録"]
  B --> C["tools/self-audit.sh<br>--release vX.Y.Z"]
  C -- 不合格 --> B
  C -- 合格 --> D["develop を main へ<br>マージコミットでマージ"]
  D --> E["main で<br>self-audit.sh --release を<br>もう一度通し、署名したタグ"]
  E --> F["main とタグを push し<br>GitHub のリリースを作る"]
```

`develop` から `main` へは、マージコミットでマージする。squash や rebase でマージすると、自己監査の記録にある「対象のコミット」が `main` の履歴に入らず、`--release` が失敗する。

`tools/self-audit.sh --release vX.Y.Z` は、自己監査の記録が無いか、終わっていない項目があるか、見直した後に `docs/` と `changelog.md` のほかが変わっていれば失敗する。どれかが欠ければリリースしない。見る項目は [docs/audits/TEMPLATE.md](audits/TEMPLATE.md) にある。

## コミットと PR

- コミットには署名する
- コミットとプルリクエストに、AI の作業の場所 (セッションやプロジェクト) へのリンクを書かない (D89)
- PR は積まずに、どれも `develop` に向けて出す。`main` に向けるのは、リリースのときの `develop` からの PR だけ
- D30 の決まりで、README は日本語 (`README_ja.md`) と英語 (`README.md`) の両方を直す
