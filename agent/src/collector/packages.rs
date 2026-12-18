//! Implement PackageDatabaseReader to add future OS package formats such as RPM.

use std::fs;
use std::path::Path;

use crate::contracts::{CollectorSource, CollectorWarning, OsPackageItem, PackageManagerKind};

const MAX_PKG_DB_FILE_BYTES: u64 = 32 * 1024 * 1024;

pub trait PackageDatabaseReader: Send + Sync {
    fn manager(&self) -> PackageManagerKind;
    fn relative_db_path(&self) -> &'static str;
    fn parse_content(&self, content: &str) -> Result<Vec<OsPackageItem>, String>;
}

pub struct DpkgStatusReader;

impl PackageDatabaseReader for DpkgStatusReader {
    fn manager(&self) -> PackageManagerKind {
        PackageManagerKind::Dpkg
    }

    fn relative_db_path(&self) -> &'static str {
        "var/lib/dpkg/status"
    }

    fn parse_content(&self, content: &str) -> Result<Vec<OsPackageItem>, String> {
        let mut packages = Vec::new();
        for stanza in content.split("\n\n") {
            let mut pkg_name: Option<&str> = None;
            let mut version: Option<&str> = None;
            let mut installed = false;

            for line in stanza.lines() {
                if line.starts_with(' ') || line.starts_with('\t') {
                    continue;
                }
                if let Some(rest) = line.strip_prefix("Package:") {
                    pkg_name = Some(rest.trim());
                } else if let Some(rest) = line.strip_prefix("Version:") {
                    version = Some(rest.trim());
                } else if let Some(rest) = line.strip_prefix("Status:") {
                    installed = rest
                        .split_whitespace()
                        .last()
                        .is_some_and(|s| s == "installed");
                }
            }

            let (Some(name), Some(ver)) = (pkg_name, version) else {
                continue;
            };
            if installed && !name.is_empty() && !ver.is_empty() {
                packages.push(OsPackageItem {
                    name: String::from(name),
                    installed_version: String::from(ver),
                    candidate_version: None,
                    manager: self.manager(),
                });
            }
        }
        Ok(packages)
    }
}

pub struct ApkInstalledReader;

impl PackageDatabaseReader for ApkInstalledReader {
    fn manager(&self) -> PackageManagerKind {
        PackageManagerKind::Apk
    }

    fn relative_db_path(&self) -> &'static str {
        "lib/apk/db/installed"
    }

    fn parse_content(&self, content: &str) -> Result<Vec<OsPackageItem>, String> {
        let mut packages = Vec::new();
        for stanza in content.split("\n\n") {
            let mut pkg_name: Option<&str> = None;
            let mut version: Option<&str> = None;

            for line in stanza.lines() {
                if let Some(rest) = line.strip_prefix("P:") {
                    pkg_name = Some(rest.trim());
                } else if let Some(rest) = line.strip_prefix("V:") {
                    version = Some(rest.trim());
                }
            }

            let (Some(name), Some(ver)) = (pkg_name, version) else {
                continue;
            };
            if !name.is_empty() && !ver.is_empty() {
                packages.push(OsPackageItem {
                    name: String::from(name),
                    installed_version: String::from(ver),
                    candidate_version: None,
                    manager: self.manager(),
                });
            }
        }
        Ok(packages)
    }
}

pub fn default_package_readers() -> Vec<Box<dyn PackageDatabaseReader>> {
    vec![Box::new(DpkgStatusReader), Box::new(ApkInstalledReader)]
}

pub fn collect_os_packages(
    root: &Path,
    warnings: &mut Vec<CollectorWarning>,
) -> Vec<OsPackageItem> {
    collect_os_packages_with_readers(root, &default_package_readers(), warnings)
}

pub fn collect_os_packages_with_readers(
    root: &Path,
    readers: &[Box<dyn PackageDatabaseReader>],
    warnings: &mut Vec<CollectorWarning>,
) -> Vec<OsPackageItem> {
    let mut all_packages = Vec::new();

    for reader in readers {
        let db_path = root.join(reader.relative_db_path());
        if !db_path.exists() {
            continue;
        }

        let meta = match fs::metadata(&db_path) {
            Ok(m) => m,
            Err(err) => {
                warnings.push(CollectorWarning {
                    collector: CollectorSource::OsPackages,
                    path: db_path.display().to_string(),
                    reason: format!("failed to stat package database: {err}"),
                });
                continue;
            }
        };

        if meta.len() > MAX_PKG_DB_FILE_BYTES {
            warnings.push(CollectorWarning {
                collector: CollectorSource::OsPackages,
                path: db_path.display().to_string(),
                reason: format!(
                    "package database exceeds {} bytes limit",
                    MAX_PKG_DB_FILE_BYTES
                ),
            });
            continue;
        }

        let content = match fs::read_to_string(&db_path) {
            Ok(c) => c,
            Err(err) => {
                warnings.push(CollectorWarning {
                    collector: CollectorSource::OsPackages,
                    path: db_path.display().to_string(),
                    reason: format!("failed to read package database: {err}"),
                });
                continue;
            }
        };

        match reader.parse_content(&content) {
            Ok(mut pkgs) => all_packages.append(&mut pkgs),
            Err(reason) => warnings.push(CollectorWarning {
                collector: CollectorSource::OsPackages,
                path: db_path.display().to_string(),
                reason,
            }),
        }
    }

    all_packages
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dpkg_installed_packages_only() {
        let reader = DpkgStatusReader;
        let sample = "\
Package: nginx
Status: install ok installed
Version: 1.24.0-2ubuntu7

Package: old-lib
Status: deinstall ok config-files
Version: 0.9.1
";
        let items = reader.parse_content(sample).expect("parse dpkg");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "nginx");
        assert_eq!(items[0].installed_version, "1.24.0-2ubuntu7");
        assert_eq!(items[0].manager, PackageManagerKind::Dpkg);
    }

    #[test]
    fn parses_apk_installed_stanzas() {
        let reader = ApkInstalledReader;
        let sample = "\
C:Q1abc=
P:musl
V:1.2.5-r0

C:Q1def=
P:busybox
V:1.36.1-r29
";
        let items = reader.parse_content(sample).expect("parse apk");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "musl");
        assert_eq!(items[1].name, "busybox");
        assert_eq!(items[1].manager, PackageManagerKind::Apk);
    }
}
