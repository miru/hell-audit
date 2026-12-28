//! Let's Encrypt (certbot) の証明書の期限。
//!
//! 証明書の名前はサーバーの中のデータなので、コマンドの引数には渡さず、ここで読む。

use hell_audit_core::text::clean;
use hell_audit_core::{
    Availability, EvalInput, Facts, Finding, HostCtx, Interval, Manifest, Module, ModuleError,
    OsFamily, Privilege, RawOutput, Severity,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use x509_cert::Certificate;

pub struct Certs;

static MANIFEST: Manifest = Manifest {
    id: "certs",
    version: 1,
    title: "証明書の期限 (certbot)",
    commands: &[],
    families: &[OsFamily::Debian, OsFamily::Rhel],
    privilege: Privilege::Root,
    interval: Interval::Daily,
};

const LIVE: &str = "/etc/letsencrypt/live";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Data {
    pub certificates: Vec<Cert>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cert {
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Policy {
    warning_days: i64,
    critical_days: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            warning_days: 21,
            critical_days: 7,
        }
    }
}

impl Module for Certs {
    fn manifest(&self) -> &'static Manifest {
        &MANIFEST
    }

    fn detect(&self, host: &HostCtx) -> Availability {
        if host.exists(LIVE) {
            Availability::Ready
        } else {
            Availability::Missing("certbot の証明書が無い".into())
        }
    }

    fn collect(&self, host: &HostCtx) -> Result<RawOutput, ModuleError> {
        let files = host.read_in_subdirs(LIVE, "fullchain.pem", 256 * 1024)?;
        Ok(RawOutput::new().with("certificates", serde_json::to_string(&files)?))
    }

    fn parse(&self, raw: &RawOutput) -> Result<Facts, ModuleError> {
        let files: Vec<(String, String)> = serde_json::from_str(raw.require("certificates")?)?;
        let certificates = files
            .iter()
            .map(|(name, pem)| {
                let name = clean(name, 200);
                // 先頭がサーバーの証明書で、続きは中間の証明書
                match not_after(pem) {
                    Some(not_after) => Ok(Cert { name, not_after }),
                    None => Err(ModuleError::Parse(format!("証明書 {name}"))),
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let count = u32::try_from(certificates.len()).ok();
        Ok(Facts::new(&Data { certificates })?.metric("certificates", count))
    }

    fn evaluate(&self, input: &EvalInput<'_>) -> Result<Vec<Finding>, ModuleError> {
        let data: Data = input.facts.typed()?;
        let policy: Policy = input.policy()?;
        Ok(data
            .certificates
            .iter()
            .filter_map(|cert| {
                let left = cert.not_after - input.now;
                let days = left.whole_days();
                let (severity, code) = if left.is_negative() {
                    (Severity::Critical, "cert_expired")
                } else if days <= policy.critical_days {
                    (Severity::Critical, "cert_expiring")
                } else if days <= policy.warning_days {
                    (Severity::Warning, "cert_expiring")
                } else {
                    return None;
                };
                let message = if left.is_negative() {
                    format!("証明書 {} の期限が切れている", cert.name)
                } else {
                    format!("証明書 {} の期限まで {days} 日", cert.name)
                };
                Some(Finding::new(severity, code, &cert.name, message))
            })
            .collect())
    }
}

fn not_after(pem: &str) -> Option<OffsetDateTime> {
    let chain = Certificate::load_pem_chain(pem.as_bytes()).ok()?;
    let validity = chain.first()?.tbs_certificate.validity;
    let seconds = validity.not_after.to_unix_duration().as_secs();
    OffsetDateTime::from_unix_timestamp(i64::try_from(seconds).ok()?).ok()
}
