//! サーバーの側の設定。agent が読む TOML のファイルで、どのモジュールを使うかだけを書く。
//!
//! ```toml
//! [modules]
//! docker = false
//! ```
//!
//! 書いていないモジュールは使う。しきい値などの方針は、ここではなく監査サーバーに置く ([`crate::policy`])。

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use thiserror::Error;

use crate::module::ModuleSet;

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    modules: BTreeMap<String, bool>,
}

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("{0}")]
    Toml(#[from] toml::de::Error),
    #[error("{0} というモジュールは無い")]
    Unknown(String),
    #[error("{0} はコアのモジュールなので切れない")]
    Core(String),
}

impl Settings {
    /// 切るモジュール。書き間違いは黙って無視せず、失敗にする
    pub fn disabled(text: &str, modules: &ModuleSet) -> Result<BTreeSet<String>, SettingsError> {
        let settings: Settings = toml::from_str(text)?;
        let mut out = BTreeSet::new();
        for (id, on) in settings.modules {
            if modules.get(&id).is_none() {
                return Err(SettingsError::Unknown(id));
            }
            if on {
                continue;
            }
            if !modules.can_turn_off(&id) {
                return Err(SettingsError::Core(id));
            }
            out.insert(id);
        }
        Ok(out)
    }
}
