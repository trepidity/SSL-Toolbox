pub mod assessment;
pub mod cert_types;
pub mod config;
pub mod convert;
pub mod key_csr;
pub mod ldap;
pub mod mssql;
pub mod pfx;
pub mod smtp;
pub mod tls;
pub mod validation;
pub mod vault;
pub mod x509_utils;

pub use cert_types::*;

pub fn new_artifact_path(path: &str) -> anyhow::Result<std::path::PathBuf> {
    use anyhow::Context;
    let target = std::path::Path::new(path);
    let name = target.file_name().context("Choose an output filename")?;
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let resolved = parent
        .canonicalize()
        .with_context(|| format!("Cannot resolve output directory for {path}"))?
        .join(name);
    match resolved.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(resolved),
        Err(error) => Err(error.into()),
        Ok(_) => anyhow::bail!("Refusing to overwrite {path}; choose a new filename"),
    }
}

pub fn write_new_artifact(path: impl AsRef<std::path::Path>, bytes: &[u8]) -> anyhow::Result<()> {
    use anyhow::Context;
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let path = path.as_ref();
    let mut file = options.open(path).with_context(|| {
        format!(
            "Cannot create {}; choose a new, writable filename",
            path.display()
        )
    })?;
    file.write_all(bytes)
        .with_context(|| format!("Failed to write {}", path.display()))
}
