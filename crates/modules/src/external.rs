//! 外部モジュール (`contrib/` の crate) の登録。作り方は `docs/module-dev_ja.md`。
//!
//! 1 つにつき、`crates/modules/Cargo.toml` の依存に 1 行、ここに 1 行を足す。ほかの所は変えない。

use hell_audit_core::ModuleSet;

pub(crate) fn register(set: ModuleSet) -> ModuleSet {
    set
    // .external(hell_audit_module_acme_widget::Widget)
}
