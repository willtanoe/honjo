//! Canonicalizes target paths against fs_root and rejects traversal or symlink escapes outside docroot.

use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Hard ceiling for privileged file reads/copies during quarantine & restore (16 MiB).
pub const MAX_EXECUTION_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Computes lowercase hex SHA-256 while streaming at most `max_bytes` bytes.
pub fn streaming_sha256<R: Read>(reader: &mut R, max_bytes: u64) -> Result<(String, u64), String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("failed to read stream for sha256: {e}"))?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| String::from("file size overflow"))?;
        if total > max_bytes {
            return Err(format!(
                "file exceeds maximum allowed size of {max_bytes} bytes"
            ));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok((hex, total))
}

#[cfg(unix)]
pub mod unix_fd {
    use super::*;
    use std::ffi::CString;
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    pub struct PinnedDir {
        pub file: File,
        pub dev: u64,
        pub ino: u64,
    }

    impl PinnedDir {
        pub fn verify_identity(&self) -> Result<(), String> {
            let meta = self
                .file
                .metadata()
                .map_err(|e| format!("failed to fstat pinned directory: {e}"))?;
            if meta.dev() != self.dev || meta.ino() != self.ino {
                return Err(String::from(
                    "pinned directory identity (dev, ino) changed during operation",
                ));
            }
            Ok(())
        }
    }

    fn c_segment(seg: &str) -> Result<CString, String> {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') || seg.contains('\0') {
            return Err(format!("invalid path segment '{seg}'"));
        }
        CString::new(seg).map_err(|_| String::from("segment contains null byte"))
    }

    /// Opens `fs_root` and walks `logical_dir` segment-by-segment using `openat(..., O_NOFOLLOW | O_DIRECTORY)`.
    pub fn open_dir_nofollow_walk(fs_root: &Path, logical_dir: &str) -> Result<PinnedDir, String> {
        let clean_dir = validate_strict_posix_path(logical_dir)?;
        let root_c = CString::new(fs_root.as_os_str().as_bytes())
            .map_err(|_| String::from("fs_root contains null byte"))?;
        let root_fd = unsafe {
            libc::open(
                root_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root_fd < 0 {
            return Err(format!(
                "failed to open fs_root directory: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut current = unsafe { File::from_raw_fd(root_fd) };
        for seg in clean_dir.trim_start_matches('/').split('/') {
            if seg.is_empty() {
                continue;
            }
            let c_seg = c_segment(seg)?;
            let next_fd = unsafe {
                libc::openat(
                    current.as_raw_fd(),
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_fd < 0 {
                return Err(format!(
                    "failed to open directory segment '{seg}' with O_NOFOLLOW: {}",
                    std::io::Error::last_os_error()
                ));
            }
            current = unsafe { File::from_raw_fd(next_fd) };
        }
        let meta = current
            .metadata()
            .map_err(|e| format!("failed to fstat pinned directory: {e}"))?;
        Ok(PinnedDir {
            file: current,
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    /// Walks relative path components under `base` using `O_NOFOLLOW | O_DIRECTORY` and returns
    /// `(parent_dir_file, final_filename)`.
    pub fn open_parent_under_dir(
        base: &File,
        rel_path: &str,
        create_missing: bool,
    ) -> Result<(File, String), String> {
        let trimmed = rel_path.trim_start_matches('/');
        if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\\') {
            return Err(String::from("invalid relative path under pinned directory"));
        }
        let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return Err(String::from("empty relative target path"));
        }
        let file_name = *parts
            .last()
            .ok_or_else(|| String::from("missing filename"))?;
        let _ = c_segment(file_name)?;
        let parent_parts = &parts[..parts.len() - 1];

        let dup_fd = unsafe { libc::fcntl(base.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(format!(
                "failed to dup base dirfd: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut current = unsafe { File::from_raw_fd(dup_fd) };

        for seg in parent_parts {
            let c_seg = c_segment(seg)?;
            let mut next_fd = unsafe {
                libc::openat(
                    current.as_raw_fd(),
                    c_seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_fd < 0 && create_missing {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    let mk = unsafe { libc::mkdirat(current.as_raw_fd(), c_seg.as_ptr(), 0o755) };
                    if mk < 0 {
                        return Err(format!(
                            "failed to mkdirat '{seg}': {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                    next_fd = unsafe {
                        libc::openat(
                            current.as_raw_fd(),
                            c_seg.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                }
            }
            if next_fd < 0 {
                return Err(format!(
                    "failed to traverse directory '{seg}' with O_NOFOLLOW: {}",
                    std::io::Error::last_os_error()
                ));
            }
            current = unsafe { File::from_raw_fd(next_fd) };
        }
        Ok((current, String::from(file_name)))
    }

    pub fn open_regular_file_at(
        parent: &File,
        file_name: &str,
    ) -> Result<(File, fs::Metadata), String> {
        let c_name = c_segment(file_name)?;
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(format!(
                "failed to open target file '{file_name}' with O_NOFOLLOW: {}",
                std::io::Error::last_os_error()
            ));
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file
            .metadata()
            .map_err(|e| format!("failed to fstat target file: {e}"))?;
        if !meta.file_type().is_file() {
            return Err(String::from("target is not a regular file"));
        }
        Ok((file, meta))
    }

    pub fn rename_at(
        from_dir: &File,
        from_name: &str,
        to_dir: &File,
        to_name: &str,
    ) -> Result<(), std::io::Error> {
        let c_from = c_segment(from_name)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let c_to = c_segment(to_name)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let rc = unsafe {
            libc::renameat(
                from_dir.as_raw_fd(),
                c_from.as_ptr(),
                to_dir.as_raw_fd(),
                c_to.as_ptr(),
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn unlink_at(parent: &File, file_name: &str) -> Result<(), String> {
        let c_name = c_segment(file_name)?;
        let rc = unsafe { libc::unlinkat(parent.as_raw_fd(), c_name.as_ptr(), 0) };
        if rc < 0 {
            return Err(format!(
                "unlinkat failed for '{file_name}': {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    /// Streams into a fresh temp file inside `parent` created with `O_CREAT | O_EXCL | O_NOFOLLOW`,
    /// applies `fchmod`/`fchown` directly on the fd, fsyncs, and atomically renames within `parent`.
    pub fn write_atomic_stream_at<R: Read>(
        parent: &File,
        file_name: &str,
        reader: &mut R,
        max_bytes: u64,
        mode: u32,
        owner: Option<(u32, u32)>,
    ) -> Result<(String, u64), String> {
        let _ = c_segment(file_name)?;
        let tmp_name = format!(
            ".{file_name}.honjo-tmp-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let c_tmp = c_segment(&tmp_name)?;
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c_tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                (mode & 0o777) as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(format!(
                "failed to create temp file with O_NOFOLLOW: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut tmp_file = unsafe { File::from_raw_fd(fd) };
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;

        let copy_res: Result<(), String> = (|| {
            loop {
                let n = reader
                    .read(&mut buf)
                    .map_err(|e| format!("failed to read source stream: {e}"))?;
                if n == 0 {
                    break;
                }
                total = total
                    .checked_add(n as u64)
                    .ok_or_else(|| String::from("file size overflow"))?;
                if total > max_bytes {
                    return Err(format!(
                        "file exceeds maximum allowed size of {max_bytes} bytes"
                    ));
                }
                hasher.update(&buf[..n]);
                tmp_file
                    .write_all(&buf[..n])
                    .map_err(|e| format!("failed to write temp file: {e}"))?;
            }
            if unsafe { libc::fchmod(tmp_file.as_raw_fd(), (mode & 0o7777) as libc::mode_t) } < 0 {
                return Err(format!(
                    "fchmod failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if let Some((uid, gid)) = owner {
                if unsafe { libc::fchown(tmp_file.as_raw_fd(), uid, gid) } < 0 {
                    return Err(format!(
                        "fchown failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
            }
            tmp_file
                .sync_all()
                .map_err(|e| format!("fsync failed: {e}"))?;
            Ok(())
        })();

        if let Err(err) = copy_res {
            let _ = unlink_at(parent, &tmp_name);
            return Err(err);
        }
        drop(tmp_file);
        if let Err(err) = rename_at(parent, &tmp_name, parent, file_name) {
            let _ = unlink_at(parent, &tmp_name);
            return Err(format!("renameat failed: {err}"));
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            hex.push_str(&format!("{byte:02x}"));
        }
        Ok((hex, total))
    }
}

pub const FORBIDDEN_PREFIXES: &[&str] = &[
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/etc/honjo",
    "/etc/hosting-agent",
    "/var/lib/agent-vault",
    "/var/lib/honjo-agent",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/boot",
    "/usr/bin",
];

fn check_forbidden_prefix(path_str: &str) -> Result<(), String> {
    for forbidden in FORBIDDEN_PREFIXES {
        if path_str == *forbidden || path_str.starts_with(&format!("{forbidden}/")) {
            return Err(format!("path touches forbidden prefix '{forbidden}'"));
        }
    }
    Ok(())
}

pub fn validate_strict_posix_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > 4096 {
        return Err(String::from("path length must be 1..=4096 bytes"));
    }
    if raw.contains('\0') || raw.contains('\\') || !raw.starts_with('/') {
        return Err(String::from(
            "path must be absolute POSIX without null bytes or backslashes",
        ));
    }

    for seg in raw.split('/') {
        if seg == "." || seg == ".." {
            return Err(String::from(
                "dot and parent traversal segments are forbidden",
            ));
        }
    }

    let trimmed = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw
    };
    if trimmed.is_empty() || trimmed == "/" {
        return Err(String::from(
            "root directory '/' is never a valid scoped target",
        ));
    }

    check_forbidden_prefix(trimmed)?;

    Ok(String::from(trimmed))
}

pub fn map_onto_fs_root(fs_root: &Path, logical_posix: &str) -> PathBuf {
    fs_root.join(logical_posix.trim_start_matches('/'))
}

pub fn resolve_scoped_file(
    fs_root: &Path,
    scoped_docroot: &str,
    vhost_config_path: &str,
    requested_path: &str,
) -> Result<PathBuf, String> {
    let clean_docroot = validate_strict_posix_path(scoped_docroot)?;
    let clean_vhost = validate_strict_posix_path(vhost_config_path)?;
    let clean_target = validate_strict_posix_path(requested_path)?;

    let canonical_docroot = fs::canonicalize(map_onto_fs_root(fs_root, &clean_docroot))
        .map_err(|e| format!("failed to canonicalize scoped docroot: {e}"))?;

    let canonical_target = fs::canonicalize(map_onto_fs_root(fs_root, &clean_target))
        .map_err(|e| format!("failed to canonicalize target file: {e}"))?;
    let canon_root = fs::canonicalize(fs_root).unwrap_or_else(|_| fs_root.to_path_buf());
    if let Ok(rel) = canonical_target.strip_prefix(&canon_root) {
        let logical = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
        check_forbidden_prefix(&logical)?;
    }

    if canonical_target.starts_with(&canonical_docroot) {
        return Ok(canonical_target);
    }

    if let Ok(canonical_vhost) = fs::canonicalize(map_onto_fs_root(fs_root, &clean_vhost)) {
        if canonical_target == canonical_vhost {
            return Ok(canonical_target);
        }
    }

    Err(format!(
        "target '{}' resolves outside scoped docroot '{}'",
        clean_target, clean_docroot
    ))
}

pub fn resolve_scoped_directory(
    fs_root: &Path,
    scoped_docroot: &str,
    requested_dir: &str,
) -> Result<PathBuf, String> {
    let clean_docroot = validate_strict_posix_path(scoped_docroot)?;
    let clean_dir = validate_strict_posix_path(requested_dir)?;

    let canonical_docroot = fs::canonicalize(map_onto_fs_root(fs_root, &clean_docroot))
        .map_err(|e| format!("failed to canonicalize scoped docroot: {e}"))?;
    let canonical_dir = fs::canonicalize(map_onto_fs_root(fs_root, &clean_dir))
        .map_err(|e| format!("failed to canonicalize target directory: {e}"))?;
    let canon_root = fs::canonicalize(fs_root).unwrap_or_else(|_| fs_root.to_path_buf());
    if let Ok(rel) = canonical_dir.strip_prefix(&canon_root) {
        let logical = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
        check_forbidden_prefix(&logical)?;
    }

    if !canonical_dir.starts_with(&canonical_docroot) {
        return Err(format!(
            "directory '{}' resolves outside scoped docroot '{}'",
            clean_dir, clean_docroot
        ));
    }

    Ok(canonical_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_root(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "honjo-pathguard-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp root");
        dir
    }

    #[test]
    fn blocks_dot_dot_and_forbidden_prefixes() {
        assert!(validate_strict_posix_path("../etc/passwd").is_err());
        assert!(validate_strict_posix_path("/var/www/a/../../etc/passwd").is_err());
        assert!(validate_strict_posix_path("/etc/shadow").is_err());
        assert!(validate_strict_posix_path("/etc/passwd").is_err());
        assert!(validate_strict_posix_path("/etc/sudoers").is_err());
        assert!(validate_strict_posix_path("/etc/honjo/node-01.key").is_err());
        assert!(validate_strict_posix_path("/var/lib/honjo-agent/webroot-baseline.json").is_err());
        assert!(validate_strict_posix_path("/root/.ssh/id_rsa").is_err());
        assert!(validate_strict_posix_path("/proc/self/environ").is_err());
        assert!(validate_strict_posix_path("/sys/class/dmi/id").is_err());
        assert!(validate_strict_posix_path("/dev/sda").is_err());
        assert!(validate_strict_posix_path("/run/secrets/token").is_err());
        assert!(validate_strict_posix_path("/var/lib/agent-vault/job1/file").is_err());
        assert!(validate_strict_posix_path("/etc/hosting-agent/cert.key").is_err());
        assert!(validate_strict_posix_path("/var/www/tenant/index.php").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn blocks_symlink_escaping_docroot() {
        use std::os::unix::fs::symlink;

        let root = make_temp_root("symlink");
        let docroot = root.join("var/www/tenant-a/public_html");
        let outside = root.join("etc");
        let vhost_dir = root.join("etc/nginx/sites-enabled");
        fs::create_dir_all(&docroot).expect("docroot");
        fs::create_dir_all(&vhost_dir).expect("vhost dir");

        fs::write(docroot.join("index.php"), "<?php echo 'ok';").expect("write index");
        fs::write(outside.join("passwd"), "root:x:0:0").expect("write passwd");
        fs::write(vhost_dir.join("tenant-a.conf"), "server {}").expect("write vhost");
        symlink(outside.join("passwd"), docroot.join("escape.txt")).expect("create symlink");

        let ok_res = resolve_scoped_file(
            &root,
            "/var/www/tenant-a/public_html",
            "/etc/nginx/sites-enabled/tenant-a.conf",
            "/var/www/tenant-a/public_html/index.php",
        );
        assert!(ok_res.is_ok());

        let escape_res = resolve_scoped_file(
            &root,
            "/var/www/tenant-a/public_html",
            "/etc/nginx/sites-enabled/tenant-a.conf",
            "/var/www/tenant-a/public_html/escape.txt",
        );
        let _ = fs::remove_dir_all(&root);
        assert!(escape_res.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn dirfd_nofollow_rejects_symlink_component_and_target() {
        use std::os::unix::fs::symlink;

        let root = make_temp_root("dirfd");
        let docroot = root.join("var/www/tenant-a/public_html");
        let outside = root.join("etc");
        fs::create_dir_all(&docroot).expect("docroot");
        fs::create_dir_all(&outside).expect("outside");
        fs::write(outside.join("secret"), "secret").expect("secret");
        symlink(&outside, docroot.join("symdir")).expect("symdir");
        symlink(outside.join("secret"), docroot.join("symfile")).expect("symfile");

        let pinned = unix_fd::open_dir_nofollow_walk(&root, "/var/www/tenant-a/public_html")
            .expect("pin docroot");
        assert!(pinned.verify_identity().is_ok());

        // Symlinked intermediate directory must be rejected.
        assert!(unix_fd::open_parent_under_dir(&pinned.file, "symdir/secret", false).is_err());

        // Symlinked target file must be rejected.
        let (parent, name) =
            unix_fd::open_parent_under_dir(&pinned.file, "symfile", false).expect("parent");
        assert!(unix_fd::open_regular_file_at(&parent, &name).is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
