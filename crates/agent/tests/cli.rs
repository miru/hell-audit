//! 設定のファイルの読み方と、モジュールの一覧。集めるのは Linux だけなので、パッケージの一覧のほかは動かさない。
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};

fn agent(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hell-audit-agent"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn settings_are_checked_before_use() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.toml");
    let check = |text: &str, mode: u32| {
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        agent(&["check-config", path.to_str().unwrap()])
    };
    assert!(check("[modules]\nnginx = false\n", 0o644).status.success());
    let core = check("[modules]\nhost = false\n", 0o644);
    assert!(!core.status.success());
    assert!(
        String::from_utf8_lossy(&core.stderr).contains("host はコアのモジュールなので切れない")
    );
    // ほかのユーザーが書ける設定は使わない
    assert!(!check("[modules]\n", 0o666).status.success());
    assert!(!check(&"#".repeat(70_000), 0o644).status.success());
    assert!(!agent(&["check-config", "/nonexistent"]).status.success());
}

#[test]
fn the_list_says_which_modules_can_be_turned_off() {
    let out = agent(&["modules"]);
    let list: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let layer = |id: &str| {
        let list = list.as_array().unwrap();
        list.iter().find(|m| m["id"] == id).unwrap()["layer"].clone()
    };
    assert_eq!(layer("host"), "core");
    assert_eq!(layer("nginx"), "bundled");
}

/// 設定のサンプルは、写したままでも、全部の項目を効かせても読める。切れるモジュールが全部載っている
#[test]
fn the_sample_settings_name_every_module_that_can_be_turned_off() {
    let sample = include_str!("../../../examples/agent.toml");
    let out = agent(&["modules"]);
    let list: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut all = sample.to_owned();
    for module in list.as_array().unwrap() {
        if module["layer"] == "bundled" {
            let id = module["id"].as_str().unwrap();
            let line = format!("\n#{id} = true\n");
            assert!(all.contains(&line), "{id} がサンプルに無い");
            all = all.replace(&line, &format!("\n{id} = false\n"));
        }
    }
    assert!(!all.contains("= true"), "切れないモジュールが載っている");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.toml");
    for text in [sample, &all] {
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let out = agent(&["check-config", path.to_str().unwrap()]);
        assert!(out.status.success(), "{out:?}");
    }
}

/// パッケージだけの報告には印が付き、設定で切ったものは動かさない
#[cfg(target_os = "linux")]
#[test]
fn packages_only_is_marked_and_keeps_to_the_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("agent.toml");
    std::fs::write(&path, "[modules]\ncargo = false\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = agent(&[
        "collect",
        "--packages-only",
        "--config",
        path.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["partial"], true);
    let modules: Vec<&String> = report["modules"].as_object().unwrap().keys().collect();
    assert_eq!(modules, ["packages"]);
    assert_eq!(report["disabled"], serde_json::json!(["cargo"]));

    let both = agent(&["collect", "--packages-only", "--module", "host"]);
    assert!(!both.status.success());
}
