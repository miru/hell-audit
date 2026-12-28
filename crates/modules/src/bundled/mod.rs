//! 標準添付のモジュール。OSS やサービスを見るもので、設定で切れる。

pub mod aide;
pub mod cargo;
pub mod certs;
pub mod docker;
pub mod lynis;
pub mod modsecurity;
pub mod nginx;
pub mod tailscale;
pub mod webscan;

use hell_audit_core::ModuleSet;

pub(crate) fn register(set: ModuleSet) -> ModuleSet {
    set.bundled(nginx::Nginx)
        .bundled(modsecurity::ModSecurity)
        .bundled(webscan::Webscan)
        .bundled(docker::Docker)
        .bundled(tailscale::Tailscale)
        .bundled(certs::Certs)
        .bundled(cargo::Cargo)
        .bundled(lynis::Lynis)
        .bundled(aide::Aide)
}
