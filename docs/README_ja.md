# 文書の地図

[English](README.md)

目的に合わせて、どこから読めばよいかをまとめる。

```mermaid
flowchart LR
  R["README<br>何をするか、全体図"] --> Q{"何をしたいか"}
  Q -- "試す" --> GS["はじめての監査"]
  Q -- "配る" --> DP["配布の手引き"]
  Q -- "所見に対処する" --> OP["日々の運用"]
  Q -- "しきい値を変える" --> PO["方針の書き方"]
  Q -- "仕組みを知る" --> AR["内部構造"]
  Q -- "直す、足す" --> DV["開発者向けの手引き"]
  GS & DP & OP & PO & AR & DV -. "code と条件を引く" .-> SP["仕様書"]
```

## 使う人向け

| 文書 | 中身 |
| --- | --- |
| [はじめての監査](guide/getting-started_ja.md) | ビルドから、1 台の判定、CVE の照合、レポートまでを手で |
| [配布の手引き](guide/deploy_ja.md) | Ansible で配る、hell-mon に送る、SSH で取る、外す |
| [日々の運用](guide/operations_ja.md) | レポートの読み方、所見への対処、AIDE の基準、届かないとき |
| [設定ファイルのサンプル](../examples/README_ja.md) | 自分で用意する設定ファイルの全部の、コメント付きのサンプルと置き場所 |
| [方針の書き方](guide/policy_ja.md) | `policy.toml` の形、重なり方、よくある書き方 |
| [防御の手引き](guide/defense_ja.md) | ファイアウォール、自動遮断、WAF、バックアップを選んで入れる、外す |
| [毎日の監査、通知、AI の見立て](guide/ai_ja.md) | 毎日の流れ、Slack への通知、MCP、AI の定期タスク、ダッシュボードの図 |
| [AI の見立てを入れたレポートのテンプレート](../examples/ai-report/README_ja.md) | レポートの見本 (架空のデータ)、様式の説明、AI への指示のひな形、自分の環境で作る手順 |
| [モジュールの一覧](modules_ja.md) | コアと標準添付のモジュールが何を見るか、要る道具 |
| [用語集](glossary_ja.md) | 文書とメッセージで使うことば |

## 決まりの正本

| 文書 | 中身 |
| --- | --- |
| [仕様書](SPEC_ja.md) ([English](SPEC_en.md)) | 所見の code、重大度、条件、方針の項目、報告の形、リリースの手順 |
| [変更の記録](../changelog.md) | 版ごとの変更 |

## 直す人向け

| 文書 | 中身 |
| --- | --- |
| [内部構造](architecture_ja.md) | crate の分け方、モジュールの流れ、報告、判定、CVE、信頼の境界 |
| [モジュール開発の標準](module-dev_ja.md) | 第三者のモジュールを AI に頼んで作り、組み込むための決まり |
| [開発者向けの手引き](development_ja.md) | 確かめ方、モジュールの足し方、文書の直し方、ブランチ、リリース |
| [自己監査の記録](audits/) | リリースの前のコードの見直し |

## AI エージェントの引き継ぎ

AI エージェントが替わっても作業を続けられるように残している記録。人が読んでもよい。

| 文書 | 中身 |
| --- | --- |
| [docs/ai/STATE.md](ai/STATE.md) | 今の段階、次にすること、確かめ方 |
| [docs/ai/DECISIONS.md](ai/DECISIONS.md) | 決めたことと理由 |
| [docs/ai/DESIGN.md](ai/DESIGN.md) | まだ作っていない部分も含む、目指す形 |
| [docs/ai/SPEC_CHANGES.md](ai/SPEC_CHANGES.md) | 仕様書にまだ入れていない文 |

仕様書と手引きには英語版がある。英語の文書の地図は [README.md](README.md)。日本語版を直したら、英語版も同じ変更で直す。
