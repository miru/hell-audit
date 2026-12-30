//! 組み上がったコマンドの、終了コードと入力の確かめ。
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;
use std::process::{Command, Output};

const REPORT: &str = r#"{"schema":1,"agent_version":"0.1.0","hostname":"x",
  "os":{"id":"ubuntu","version_id":"26.04","pretty_name":"","family":"debian"},
  "generated_at":"2001-01-01T00:00:00Z","modules":{}}"#;

fn evaluate(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hell-audit"))
        .current_dir(dir)
        .arg("evaluate")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn exit_codes_tell_problems_from_failures() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
    write("report.json", REPORT);
    write("bad.json", "{\"schema\":1,\"os\":\"\\u001b[2J\"}");
    write("typo.toml", "[modules.hots]\n");

    let old = evaluate(dir.path(), &["--host", "web1", "report.json"]);
    assert_eq!(old.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&old.stdout).contains("web1 agent/report_stale"));

    for args in [
        &["--host", "web1", "bad.json"][..],
        &["--host", "web1", "missing.json"],
        &["--host", "../web1", "report.json"],
        &["--host", "web1", "report.json", "--policy", "typo.toml"],
    ] {
        let out = evaluate(dir.path(), args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(!out.stderr.contains(&0x1b), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
    }
}

/// 切ったモジュールは、推移にも、なくなった問題にも、AI に渡す状態にも出ない
#[test]
fn a_module_turned_off_by_policy_is_left_out_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("in/web1")).unwrap();
    for day in [1, 2] {
        let path = dir.path().join(format!("in/web1/{day}.json"));
        std::fs::write(path, report(day, 60 + day, "Ubuntu")).unwrap();
    }
    let write = |text: &str| std::fs::write(dir.path().join("policy.toml"), text).unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_hell-audit"))
            .current_dir(dir.path())
            .args(["report", "in", "--policy", "policy.toml"])
            .output()
            .unwrap()
    };
    write("");
    let text = String::from_utf8(run().stdout).unwrap();
    assert!(text.contains("lynis の点数"), "{text}");
    write("[modules.lynis]\nenabled = false\n");
    let text = String::from_utf8(run().stdout).unwrap();
    assert!(!text.contains("lynis の点数"), "{text}");
    assert!(
        text.contains("`agent/module_disabled` lynis は監査サーバーの方針で切っている"),
        "{text}"
    );
    write("[modules.host]\nenabled = false\n");
    let out = run();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("host は切れない"));
}

/// `host` の報告。`/` の使用率だけを変える
fn report(day: u32, disk: u32, os: &str) -> String {
    serde_json::json!({
        "schema": 1, "agent_version": "0", "hostname": "liar",
        "os": {"id": "ubuntu", "version_id": "26.04", "pretty_name": os, "family": "debian"},
        "generated_at": format!("2001-01-{day:02}T00:00:00Z"),
        "modules": {"host": {"version": 1, "duration_ms": 1, "status": "failed",
            "reason": format!("disk {disk} <b>|`x` http://evil.test")},
            "lynis": {"version": 1, "duration_ms": 1, "status": "ok", "facts": {
                "data": {}, "metrics": {"hardening_index": disk}}}},
    })
    .to_string()
}

#[test]
fn report_covers_every_host_and_compares_with_the_one_before() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hell-audit"))
            .current_dir(dir.path())
            .arg("report")
            .args(args)
            .output()
            .unwrap()
    };
    std::fs::create_dir(dir.path().join("in")).unwrap();
    assert_eq!(run(&["in"]).status.code(), Some(2), "ホストが無い");

    write("in/web1/a.json", &report(2, 70, "Ubuntu | <script>"));
    write("in/web1/b.json", &report(1, 60, "old"));
    write("in/db1/a.json", &report(2, 50, "Ubuntu"));
    std::fs::create_dir(dir.path().join("in/empty1")).unwrap();
    let out = run(&["in", "--cve-cache", "cve"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(1));
    for expected in [
        "3 台を監査し",
        "Ubuntu \\| &lt;script&gt;",
        "`agent/module_failed` | host | db1、web1 |",
        "`agent/report_missing`",
        "`cve/cve_check_missing`",
        "| 続いている |",
        "| 2001-01-02 00:00 | 70 |\n| 2001-01-01 00:00 | 60 |",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    for bad in ["liar", "<script", "<b>", "http://"] {
        assert!(!text.contains(bad), "{bad}");
    }

    // 1 台の壊れた報告で、ほかのサーバーの監査を止めない。方針にあって届いていないものも出す
    write("in/web1/c.json", "{");
    let bomb = format!(
        "{{\"schema\":1,\"modules\":[{}0]}}",
        "{\"\":0},".repeat(60_000)
    );
    write("in/web1/d.json", &bomb);
    write("policy.toml", "[hosts.never1]\n[hosts.db1]\n");
    write("cve/hosts/db1.json", "{");
    let out = run(&["in", "--policy", "policy.toml", "--cve-cache", "cve"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(1));
    for expected in [
        "4 台を監査し",
        "読めない報告が 2 件ある: c.json",
        "column 1 |  |\n",
        "`agent/report_missing` |  | empty1、never1 |",
        "CVE の照合の控え: cve/hosts/db1.json を読めない",
        "`agent/module_failed` | host | db1、web1 |",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
}

/// 承認した問題は、数と終了コードから外れるが、レポートと要約には理由と期限を付けて残る
#[test]
fn acknowledged_problems_stay_visible_but_are_not_problems() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write("in/web1/a.json", &report(2, 70, "Ubuntu"));
    write("in/web1/b.json", &report(1, 60, "Ubuntu"));
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_hell-audit"))
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        (
            out.status.code(),
            text,
            String::from_utf8(out.stderr).unwrap(),
        )
    };
    let plain = ["report", "in", "--json", "summary.json"];
    let with = [&plain[..], &["--policy", "policy.toml"]].concat();
    let summary = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(dir.path().join("summary.json")).unwrap()).unwrap()
    };
    // 今ある問題を、要約に書いてあるとおりに全部承認する
    assert_eq!(run(&plain).0, Some(1));
    let problems: Vec<_> = summary()["hosts"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["severity"] != "info")
        .cloned()
        .collect();
    assert!(problems.len() > 1);
    let policy = |until: &str| -> String {
        problems
            .iter()
            .map(|f| {
                format!(
                    "[[hosts.web1.acknowledged]]\nmodule = {}\ncode = {}\nsubject = {}\nseverity = {}\nreason = \"試験 <b>\"\nuntil = \"{until}\"\n",
                    f["module"], f["code"], f["subject"], f["severity"]
                )
            })
            .collect()
    };
    write("policy.toml", &policy("9999-12-31"));
    let (code, text, _) = run(&with);
    assert_eq!(code, Some(0), "{text}");
    for expected in [
        &*format!("承認済みの問題が {} 件", problems.len()),
        "| web1 | 🟢 正常 | 0 | 0 |",
        "warning 以上の所見はありません。",
        "| warning | `agent/module_failed` | host | host の収集に失敗した: disk 70 ",
        "| 試験 &lt;b&gt; | 9999-12-31 |",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    assert!(!text.contains("なくなったもの"), "{text}");
    assert_eq!(summary()["hosts"][0]["state"], "ok");
    let (code, text, _) = run(&[
        "evaluate",
        "--host",
        "web1",
        "in/web1/a.json",
        "--policy",
        "policy.toml",
    ]);
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("(承認済み、9999-12-31 まで: 試験 <b>)"),
        "{text}"
    );

    write("policy.toml", &policy("2001-01-01"));
    let (code, text, _) = run(&with);
    assert_eq!(code, Some(1));
    assert!(text.contains("承認の期限 2001-01-01 を過ぎた"), "{text}");

    // 綴りの間違いと、CVE をまとめて隠す書き方は断る
    for (module, expected) in [
        ("hots", "というモジュールは無い"),
        ("cve", "modules.cve.acknowledged"),
    ] {
        write(
            "policy.toml",
            &format!(
                "[[acknowledged]]\nmodule = \"{module}\"\ncode = \"x\"\nreason = \"x\"\nuntil = \"2027-03-01\"\n"
            ),
        );
        let (code, _, err) = run(&with);
        assert_eq!(code, Some(2));
        assert!(err.contains(expected), "{err}");
    }
}

/// パッケージだけの報告が同じフォルダに混ざっても、毎日の判定、推移、「新しい」は変わらない
#[test]
fn a_partial_report_does_not_stand_in_for_the_daily_one() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("in/web1")).unwrap();
    let write = |name: &str, text: &str| {
        std::fs::write(dir.path().join("in/web1").join(name), text).unwrap();
    };
    let run = || {
        let out = Command::new(env!("CARGO_BIN_EXE_hell-audit"))
            .current_dir(dir.path())
            .args(["report", "in", "--json", "out.json"])
            .output()
            .unwrap();
        // 作った時刻の行は毎回変わる
        let text = String::from_utf8(out.stdout).unwrap();
        let json = std::fs::read_to_string(dir.path().join("out.json")).unwrap();
        let mut json: serde_json::Value = serde_json::from_str(&json).unwrap();
        json["generated_at"] = "".into();
        (text.lines().skip(3).collect::<Vec<_>>().join("\n"), json)
    };
    write("1.json", &report(1, 60, "Ubuntu"));
    write("2.json", &report(2, 70, "Ubuntu"));
    let before = run();
    let mut partial: serde_json::Value = serde_json::from_str(&report(3, 0, "Ubuntu")).unwrap();
    partial["partial"] = true.into();
    partial["modules"] = serde_json::json!({"packages": {"version": 2, "duration_ms": 1,
        "status": "ok", "facts": {"data": {"kernel_release": "", "packages": []}}}});
    write("3.json", &partial.to_string());
    assert_eq!(run(), before);

    // それしか無ければ、報告は届いていないとみなす
    std::fs::remove_file(dir.path().join("in/web1/1.json")).unwrap();
    std::fs::remove_file(dir.path().join("in/web1/2.json")).unwrap();
    assert!(run().0.contains("`agent/report_missing`"));
}

/// 毎日の照合が続いていても、短い間隔の流れが止まったことを、方針に書いた期限で知らせる
#[test]
fn a_stopped_short_interval_check_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("in/web1")).unwrap();
    std::fs::create_dir_all(dir.path().join("cve/hosts")).unwrap();
    std::fs::write(dir.path().join("in/web1/1.json"), report(1, 60, "Ubuntu")).unwrap();
    let now = time::OffsetDateTime::now_utc();
    let ago = |hours: i64| {
        let at = now - time::Duration::hours(hours);
        at.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let run = |policy: &str, watched: Option<i64>| {
        let mut state = serde_json::json!({"baseline": null, "items": [],
            "last": {"at": ago(3), "findings": []}});
        if let Some(hours) = watched {
            state["watched"] = ago(hours).into();
        }
        std::fs::write(dir.path().join("cve/hosts/web1.json"), state.to_string()).unwrap();
        std::fs::write(dir.path().join("policy.toml"), policy).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_hell-audit"))
            .current_dir(dir.path())
            .args([
                "report",
                "in",
                "--cve-cache",
                "cve",
                "--policy",
                "policy.toml",
            ])
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let watch = "[modules.cve]\nwatch_max_age_hours = 6\n";
    // 書かなければ見ない (0.3.0 と同じ)
    for (policy, watched) in [("", None), ("", Some(100)), (watch, Some(5))] {
        let text = run(policy, watched);
        assert!(!text.contains("cve_watch_stale"), "{text}");
        assert!(!text.contains("cve_check_stale"), "{text}");
    }
    let text = run(watch, Some(7));
    assert!(
        text.contains("`cve/cve_watch_stale`") && text.contains("7 時間前"),
        "{text}"
    );
    assert!(run(watch, None).contains("まだ 1 度も動いていない"));
    let text = run("[modules.cve]\ncheck_max_age_hours = 2\n", None);
    assert!(text.contains("最後の CVE の照合が 3 時間前"), "{text}");
}

/// ネットワークを使う前に断るところまで
#[test]
fn cve_waits_for_the_cache_and_needs_a_packages_report_it_can_read() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("in/web1")).unwrap();
    std::fs::create_dir(dir.path().join("packages")).unwrap();
    std::fs::create_dir(dir.path().join("cve")).unwrap();
    let mut full: serde_json::Value = serde_json::from_str(&report(1, 60, "Ubuntu")).unwrap();
    full["modules"]["packages"] = serde_json::json!({"version": 2, "duration_ms": 1,
        "status": "ok", "facts": {"data": {"kernel_release": "", "packages": []}}});
    std::fs::write(dir.path().join("in/web1/1.json"), full.to_string()).unwrap();
    let run = |packages: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_hell-audit"))
            .current_dir(dir.path())
            .args(["cve", "in/web1", "--host", "web1", "--cache", "cve"])
            .args(["--packages", packages, "--wait", "0"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        String::from_utf8(out.stderr).unwrap()
    };
    let lock = dir.path().join("cve/lock");
    let _held = hell_audit_core::lock::exclusive(&lock, std::time::Duration::ZERO)
        .unwrap()
        .unwrap();
    // まだ 1 つも届いていないフォルダは、全体の報告で照らす
    assert!(run("packages").contains("別の照合が動いていて"));
    // 無いフォルダと、壊れたものだけのフォルダを、黙って前の一覧で済ませない
    assert!(run("missing").contains("missing"));
    std::fs::write(dir.path().join("packages/packages.json"), "{").unwrap();
    assert!(!run("packages").contains("別の照合が動いていて"));
}

#[test]
fn prune_needs_a_folder_and_a_sane_number_of_days() {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hell-audit"))
            .current_dir(dir.path())
            .arg("prune")
            .args(args)
            .output()
            .unwrap()
    };
    std::fs::create_dir(dir.path().join("in")).unwrap();
    assert_eq!(run(&[]).status.code(), Some(2));
    assert_eq!(
        run(&["--reports", "in", "--days", "0"]).status.code(),
        Some(2)
    );
    assert_eq!(run(&["--reports", "missing"]).status.code(), Some(2));
    let out = run(&["--reports", "in"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("120 日より古い報告を 0 件消した"));
}

#[test]
fn report_writes_summary_dashboard_and_checked_ai_notes() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write("in/web1/a.json", &report(2, 70, "Ubuntu"));
    write("in/web1/b.json", &report(1, 60, "Ubuntu"));
    std::fs::create_dir(dir.path().join("out")).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hell-audit"))
            .current_dir(dir.path())
            .arg("report")
            .args(args)
            .output()
            .unwrap()
    };
    let out = run(&["in", "--json", "summary.json", "--svg", "out/dash.svg"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("summary.json")).unwrap()).unwrap();
    assert_eq!(summary["hosts"][0]["name"], "web1");
    assert_eq!(summary["hosts"][0]["state"], "warning");
    let failed = summary["hosts"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["code"] == "module_failed")
        .unwrap()
        .clone();
    assert_eq!(failed["change"], "continuing");
    let svg = std::fs::read_to_string(dir.path().join("out/dash.svg")).unwrap();
    assert!(svg.starts_with("<svg") && svg.contains("lynis の点数 (最新 70)"));
    assert!(String::from_utf8_lossy(&out.stdout).contains("](dash.svg)"));

    let notes = serde_json::json!({
        "schema": 1,
        "written_at": time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339).unwrap(),
        "summary": "2 日続けて <b>失敗</b>\n- 箇条書きに見せかける\n12. 番号に見せかける\n    字下げ\n===",
        "verdict": "critical",
        "items": [
            {"findings": [failed["id"]], "priority": "high", "title": "host が動かない",
             "opinion": "[click](http://evil.test)\n2 段落目", "recommendation": "root で動かす",
             "cause": "root で <i>動かしていない</i>", "safety": "check", "check": "agent の unit を見る"},
            {"findings": ["ffffffffffffffff"], "priority": "low", "title": "x", "opinion": "y"},
        ],
        "handover": [
            {"since": "2026-12-16", "title": "aide の <基準>", "check": "aide --check を見る"},
        ],
        "handover_results": [
            {"title": "webscan の除外", "status": "resolved", "result": "遮断は無かった"},
            {"title": "nginx の更新", "status": "carried", "result": "まだ古い版"},
        ],
    });
    write("notes.json", &notes.to_string());
    let text = String::from_utf8(run(&["in", "--notes", "notes.json"]).stdout).unwrap();
    for expected in [
        "## AI の見立て",
        "### 結論: 🔴 重大な問題\n\nAI の判断です。決まった規則での判定は 🟡 注意 (critical 0 件、warning 29 件) です。\n\n2 日続けて &lt;b&gt;失敗&lt;/b&gt;\n\n\\- 箇条書きに見せかける\n\n12\\. 番号に見せかける\n\n字下げ\n\n\\===\n",
        "### 起きたことと判断\n\n| # | 優先度 | 起きたこと | 原因 | 判断 | 追加で確かめること |\n| --- | --- | --- | --- | --- | --- |\n| 1 | 高 | host が動かない | root で &lt;i&gt;動かしていない&lt;/i&gt; | 🟡 要確認 | agent の unit を見る |\n",
        "### 1. host が動かない (優先度 高、🟡 要確認)\n\n**原因:** root で &lt;i&gt;動かしていない&lt;/i&gt;\n\n\\[click\\](http&#58;//evil.test)\n\n2 段落目\n\n**追加で確かめること:** agent の unit を見る\n",
        "**対象の所見:** web1 `agent/module_failed` (host)",
        "**推奨:** root で動かす",
        "### 前回の申し送りの確認結果\n\n| # | 申し送り | 結果 | 確かめたこと |\n| --- | --- | --- | --- |\n| 1 | webscan の除外 | 🟢 済み | 遮断は無かった |\n| 2 | nginx の更新 | 🟡 引き続き見る | まだ古い版 |\n\n### 起きたことと判断",
        "### 申し送り (次の回に確かめること)\n\n| # | 申し送った日 | 何を | どう確かめるか |\n| --- | --- | --- | --- |\n| 1 | 2026-12-16 | aide の &lt;基準&gt; | aide --check を見る |\n",
        "意見 1 件を捨てた (2 件目: 今の所見に無い id",
    ] {
        assert!(text.contains(expected), "{expected}\n{text}");
    }
    // AI が止まっていても、レポートは作る
    let out = run(&["in", "--notes", "missing.json"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("AI の見立ては使わなかった"));
}

#[test]
fn mcp_answers_over_stdio() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("web1")).unwrap();
    std::fs::write(dir.path().join("web1/a.json"), REPORT).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_hell-audit"))
        .current_dir(dir.path())
        .args(["mcp", "."])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_hosts","arguments":{}}}"#,
    ];
    let mut stdin = child.stdin.take().unwrap();
    for r in requests {
        writeln!(stdin, "{r}").unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<serde_json::Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "hell-audit");
    assert!(
        lines[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("\"name\": \"web1\"")
    );
}

#[test]
fn linked_host_folders_count_and_pipes_do_not_hang() {
    let dir = tempfile::tempdir().unwrap();
    let hosts = dir.path().join("in");
    std::fs::create_dir_all(hosts.join("web1")).unwrap();
    std::fs::create_dir_all(dir.path().join("elsewhere/db1")).unwrap();
    std::fs::write(hosts.join("web1/a.json"), report(2, 70, "Ubuntu")).unwrap();
    std::fs::write(
        dir.path().join("elsewhere/db1/a.json"),
        report(2, 50, "Ubuntu"),
    )
    .unwrap();
    // CVE の照合 (毎日の流れ) はリンクをたどるので、レポートでも黙って飛ばさない
    std::os::unix::fs::symlink(dir.path().join("elsewhere/db1"), hosts.join("db1")).unwrap();
    // 名前付きパイプを開いて待ち続けない
    let fifo = Command::new("mkfifo")
        .arg(hosts.join("web1/pipe.json"))
        .status()
        .unwrap();
    assert!(fifo.success());
    let mut child = Command::new(env!("CARGO_BIN_EXE_hell-audit"))
        .current_dir(dir.path())
        .args(["report", "in"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            panic!("名前付きパイプで止まった");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("2 台を監査し"), "{text}");
    assert!(
        text.contains("読めない報告が 1 件ある: pipe.json"),
        "{text}"
    );
}

/// リポジトリのファイル (設定のサンプルなど)
fn repo_file(path: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .unwrap()
}

/// サンプルの中の設定を全部効かせる。説明は `# ` と 1 つの空白で始まり、設定は `#` を消すだけで効く
fn uncomment(sample: &str) -> String {
    let is_setting = |rest: &str| rest.starts_with("  ") || !rest.starts_with([' ', '#']);
    sample
        .lines()
        .map(|line| match line.strip_prefix('#') {
            Some(rest) if !rest.is_empty() && is_setting(rest) => rest,
            _ => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// サンプルは、写したままでも、全部の項目を効かせても読める。項目の中身は、本物の報告で
/// `tools/test-on-host.sh` が確かめる
#[test]
fn the_sample_policy_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
    let sample = repo_file("examples/policy.toml");
    write("report.json", REPORT);
    write("as-is.toml", &sample);
    write("all.toml", &uncomment(&sample));
    let run = |policy| {
        let args = ["--host", "web1", "report.json", "--policy", policy];
        let out = evaluate(dir.path(), &args);
        assert_eq!(out.status.code(), Some(1), "{policy}: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let plain = evaluate(dir.path(), &["--host", "web1", "report.json"]);
    assert_eq!(run("as-is.toml").as_bytes(), plain.stdout);
    assert!(!run("all.toml").contains("evaluation_failed"));
    // どのモジュールの切り替えも、書ける名前だけを載せている
    assert!(uncomment(&sample).contains("[modules.docker]\nenabled = false"));
}

/// 綴りを間違えた変数は、Ansible が黙って無視する。サンプルの名前が role にあるかを見る
#[test]
fn the_sample_inventory_uses_variables_that_exist() {
    let roles = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ansible/roles");
    let defaults: String = std::fs::read_dir(roles)
        .unwrap()
        .map(|role| role.unwrap().path().join("defaults/main.yml"))
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .collect();
    let known: Vec<&str> = defaults
        .lines()
        .filter_map(|line| Some(line.split_once(':')?.0))
        .collect();
    let mut seen = 0;
    for file in ["group_vars/audited.yml", "host_vars/web1.yml"] {
        let text = uncomment(&repo_file(&format!(
            "ansible/inventories/example-basic/{file}"
        )));
        for line in text.lines().filter(|l| !l.starts_with([' ', '#'])) {
            let Some((name, _)) = line.split_once(':') else {
                continue;
            };
            assert!(known.contains(&name), "{file}: {name} は role に無い");
            seen += 1;
        }
    }
    assert!(seen > 20, "{seen}");
}

/// 手動の遮断が断る特別な範囲は、遮断の一覧が抜く範囲と同じ。片方だけ直すと、片方では
/// 内側のネットワークや VPN の範囲を止められるようになる
#[test]
fn the_manual_block_refuses_the_ranges_the_block_lists_skip() {
    let reserved = |path: &str| {
        let text = repo_file(path);
        let from = text.find("\nRESERVED = [").expect(path);
        let list = &text[from..from + text[from..].find(")]").expect(path)];
        let ranges: Vec<String> = list
            .split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect();
        assert!(ranges.len() > 20, "{path}: {ranges:?}");
        ranges
    };
    assert_eq!(
        reserved("ansible/roles/hell_defense_manual/files/hell-defense-manual"),
        reserved("ansible/roles/hell_defense_base/files/hell-defense-blocklist"),
    );
}
