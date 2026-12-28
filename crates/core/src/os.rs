//! 監査されるサーバーのディストリビューション。

use serde::{Deserialize, Serialize};

use crate::text::clean;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsFamily {
    /// Ubuntu (Debian も同じ扱いだが、確かめているのは Ubuntu)
    Debian,
    /// RHEL と、その互換のもの (Rocky Linux、AlmaLinux、CentOS Stream など)
    Rhel,
    /// 対応していないもの
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    pub id: String,
    pub version_id: String,
    pub pretty_name: String,
    pub family: OsFamily,
}

impl OsInfo {
    /// `/etc/os-release` を読む
    pub fn parse(text: &str) -> Self {
        let get = |key: &str| {
            text.lines()
                .filter_map(|line| line.split_once('='))
                .find(|(k, _)| k.trim() == key)
                .map(|(_, v)| clean(v.trim().trim_matches(['"', '\'']), 100))
                .unwrap_or_default()
        };
        let id = get("ID");
        let like = get("ID_LIKE");
        let is = |name: &str| id == name || like.split_whitespace().any(|w| w == name);
        let family = if is("debian") || is("ubuntu") {
            OsFamily::Debian
        } else if is("rhel") || id == "centos" {
            OsFamily::Rhel
        } else {
            OsFamily::Other
        };
        OsInfo {
            id,
            version_id: get("VERSION_ID"),
            pretty_name: get("PRETTY_NAME"),
            family,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_supported_families() {
        let family = |text: &str| OsInfo::parse(text).family;
        assert_eq!(family("ID=ubuntu\nID_LIKE=debian\n"), OsFamily::Debian);
        assert_eq!(
            family("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n"),
            OsFamily::Rhel
        );
        assert_eq!(
            family("ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\n"),
            OsFamily::Rhel
        );
        assert_eq!(family("ID=\"rhel\"\nID_LIKE=\"fedora\"\n"), OsFamily::Rhel);
        assert_eq!(family("ID=fedora\n"), OsFamily::Other);
        assert_eq!(family(""), OsFamily::Other);
    }

    #[test]
    fn reads_quoted_values() {
        let os =
            OsInfo::parse("PRETTY_NAME=\"Ubuntu 26.04.1 LTS\"\nID=ubuntu\nVERSION_ID=\"26.04\"\n");
        assert_eq!(os.version_id, "26.04");
        assert_eq!(os.pretty_name, "Ubuntu 26.04.1 LTS");
    }
}
