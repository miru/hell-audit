//! サーバーの側の流れ: モジュールを順に動かして、報告を作る。

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use time::OffsetDateTime;

use crate::host::HostCtx;
use crate::module::{Availability, Module, ModuleSet, Privilege};
use crate::os::OsInfo;
use crate::report::{ModuleReport, Outcome, Report, SCHEMA};
use crate::runner::{Runner, Shared};
use crate::text::clean;

pub struct Collector {
    pub os: OsInfo,
    pub hostname: String,
    pub agent_version: String,
    /// ふだんは `/`。試験のときだけ変える
    pub root: PathBuf,
    pub runner: Arc<dyn Runner>,
    pub is_root: bool,
    /// 設定で切ったモジュール。動かさず、切ったことを報告に残す
    pub disabled: BTreeSet<String>,
}

impl Collector {
    /// `only` が空なら全部を動かす
    pub fn collect(&self, modules: &ModuleSet, only: &[String], now: OffsetDateTime) -> Report {
        // 同じコマンドの結果は、この収集の間だけ分け合う
        let runner: Arc<dyn Runner> = Arc::new(Shared::new(self.runner.clone()));
        let modules = modules
            .iter()
            .filter(|m| only.is_empty() || only.iter().any(|id| id == m.manifest().id))
            .filter(|m| !self.disabled.contains(m.manifest().id))
            .map(|m| (m.manifest().id.to_owned(), self.run_module(m, &runner)))
            .collect::<BTreeMap<_, _>>();
        Report {
            schema: SCHEMA,
            agent_version: self.agent_version.clone(),
            hostname: clean(&self.hostname, 253),
            os: self.os.clone(),
            generated_at: now,
            modules,
            disabled: self.disabled.clone(),
            partial: !only.is_empty(),
        }
    }

    pub(crate) fn run_module(&self, module: &dyn Module, runner: &Arc<dyn Runner>) -> ModuleReport {
        let manifest = module.manifest();
        let host = HostCtx::new(self.os.clone(), self.root.clone(), runner.clone(), manifest);
        let started = Instant::now();
        // 1 つのモジュールの不具合で、ほかの結果まで失わないようにする
        let outcome = catch_unwind(AssertUnwindSafe(|| self.outcome(module, &host)))
            .unwrap_or_else(|_| Outcome::Failed {
                reason: "モジュールの内部エラー".into(),
            });
        ModuleReport {
            version: manifest.version,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            outcome,
            errors: host.take_errors(),
        }
    }

    fn outcome(&self, module: &dyn Module, host: &HostCtx) -> Outcome {
        let manifest = module.manifest();
        let skipped = |reason: &str| Outcome::Skipped {
            reason: clean(reason, 300),
        };
        if !manifest.families.contains(&self.os.family) {
            return skipped("対応していない OS");
        }
        // 権限が足りないまま集めると、欠けた結果を正常と取り違える
        if manifest.privilege == Privilege::Root && !self.is_root {
            return Outcome::Failed {
                reason: "root の権限が要る".into(),
            };
        }
        if let Availability::Missing(reason) = module.detect(host) {
            return skipped(&reason);
        }
        match module.collect(host).and_then(|raw| module.parse(&raw)) {
            Ok(facts) => Outcome::Ok { facts },
            Err(e) => Outcome::Failed {
                reason: clean(&e.to_string(), 300),
            },
        }
    }
}
