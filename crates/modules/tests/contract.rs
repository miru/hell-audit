//! 組み込んだモジュールの全部が、モジュールの決まりを守っているか。
//! 外部モジュールも、登録すればここで確かめる。

use hell_audit_core::Layer;
use hell_audit_core::testing::contract;
use hell_audit_modules::builtin;

#[test]
fn every_registered_module_keeps_the_contract() {
    let modules = builtin();
    assert_eq!(modules.rejected(), [""; 0], "id が重なるか、層に合わない");
    let broken: Vec<String> = modules
        .iter()
        .filter_map(|m| Some(contract::check(m, modules.layer(m.manifest().id)?)))
        .flatten()
        .collect();
    assert!(broken.is_empty(), "{broken:#?}");
}

/// 層を変えるのは、使う人の設定に関わる変更。うっかり動かさない
#[test]
fn core_modules_are_the_ones_we_chose() {
    let modules = builtin();
    let of = |layer| -> Vec<&str> {
        let mut ids: Vec<&str> = modules
            .iter()
            .map(|m| m.manifest().id)
            .filter(|id| modules.layer(id) == Some(layer))
            .collect();
        ids.sort_unstable();
        ids
    };
    assert_eq!(
        of(Layer::Core),
        [
            "access",
            "apparmor",
            "auditd",
            "blocks",
            "configs",
            "exposure",
            "firewall",
            "host",
            "integrity",
            "kernel",
            "logins",
            "nftables",
            "packages",
            "ports",
            "pro",
            "services",
            "sshd",
            "time",
            "updates"
        ]
    );
    assert_eq!(
        of(Layer::Bundled),
        [
            "aide",
            "cargo",
            "certs",
            "docker",
            "lynis",
            "modsecurity",
            "nginx",
            "tailscale",
            "webscan"
        ]
    );
}
