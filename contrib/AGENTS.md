# 外部モジュールの置き場所

ここには、第三者が作ったモジュールを 1 つ 1 フォルダ (`contrib/<作った人>-<名前>/`) で置く。`example-service` は写して使う見本で、実行ファイルには組み込まない。

Modules made by third parties go here, one folder each. Copy `example-service` to start.

## モジュールを作る、直すとき

1. 先に [docs/module-dev_ja.md](../docs/module-dev_ja.md) ([English](../docs/module-dev_en.md)) を全部読む。決まり、手順、`HostCtx` の関数、できあがりの条件は、そこだけに書いてある
2. 変えてよいのは `contrib/<id>/` と、登録の 2 行 (`crates/modules/Cargo.toml`、`crates/modules/src/external.rs`) だけ。`contrib/clippy.toml` は変えない
3. 対象のコマンドの出力を推測で書かない。本物の出力が無ければ、頼んだ人に求める
4. 終わりに「できあがりの条件」を確かめ、動かしたコマンドと結果を示す。動かせなかったものは「確かめていない」と書く

モジュールは root で動く。サーバーを変えない、通信しない、秘密を報告に入れない。
