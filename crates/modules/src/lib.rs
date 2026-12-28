//! この実行ファイルに組み込んだモジュール。agent と監査サーバーが同じ一覧を使う。
//!
//! - コア: OS の標準の機能だけを見る。このフォルダに置き、いつも動く
//! - 標準添付 ([`bundled`]): OSS やサービスを見る。設定で切れる
//! - 外部 ([`external`]): 第三者が作ったもの。`contrib/` の crate で、設定で切れる
//!
//! コアのモジュールは、標準添付と外部のモジュールを使わない。

pub mod access;
pub mod apparmor;
pub mod auditd;
pub mod blocks;
pub mod bundled;
pub mod clock;
pub mod configs;
mod correlate;
pub mod exposure;
mod external;
pub mod firewall;
pub mod host;
pub mod integrity;
pub mod kernel;
pub mod logins;
pub mod nftables;
pub mod packages;
pub mod ports;
pub mod pro;
pub mod services;
pub mod sshd;
pub mod updates;

use hell_audit_core::ModuleSet;

pub fn builtin() -> ModuleSet {
    let core = ModuleSet::new()
        .with(host::Host)
        .with(kernel::Kernel)
        .with(updates::Updates)
        .with(pro::Pro)
        .with(packages::Packages)
        .with(services::Services)
        .with(exposure::Exposure)
        .with(ports::Ports)
        .with(firewall::Firewall)
        .with(access::Access)
        .with(sshd::Sshd)
        .with(logins::Logins)
        .with(blocks::Blocks)
        .with(nftables::Nftables)
        .with(auditd::Auditd)
        .with(apparmor::Apparmor)
        .with(clock::Clock)
        .with(integrity::Integrity)
        .with(configs::Configs)
        .correlate(correlate::Correlate);
    external::register(bundled::register(core))
}
