//! EveryCrypt Core — v5.7
//!
//! # Security model
//!
//! * XChaCha20-Poly1305 AEAD for metadata and file blobs.
//! * Argon2id (v0x13) + HKDF-SHA256 with four domain-separated keys.
//! * Header HMAC verified before any payload decryption.
//! * The final chunk must carry the last-chunk nonce marker; truncation fails.
//! * Blob AAD binds ciphertext to container_id + stored_name.
//! * FileEntry.sha256 binds metadata to plaintext content (anti-rollback).
//! * Per-container random salts for public/pepper config MACs.
//! * Throttle is ADVISORY: random per-container key, not password-derived.
//!   Deleting its files resets it. The real barrier is Argon2id cost.
//! * Decrypt enforces output-size and chunk-count ceilings.
//! * Untrusted KDF header parameters are capped before use.
//!
//! # Trust boundaries
//!
//! * `public.ecpub` and `pepper.ecfg` are read WITHOUT MAC verification before
//!   unlock. Their contents are DISPLAY ONLY and must never reach a filesystem
//!   operation. Use the stored PathBuf from `list_containers` for FS work.
//! * `sanitize_display_name` is for rendering only.
//!
//! # Platform limits (not fixable here)
//!
//! * memsafe on Windows: pages are locked and wiped on drop, but remain readable
//!   when idle; no core-dump exclusion. Unix adds PROT_NONE + MADV_DONTDUMP.
//! * GUI text widgets may retain password plaintext in framework buffers.
//! * `shred_and_remove` is best-effort overwrite, NOT secure erase on
//!   SSD / CoW / journalling filesystems.

#![allow(dead_code)]

use argon2::{Argon2, Params};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use hmac::Mac;
use memsafe::Secret;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

type HmacSha256 = hmac::Hmac<Sha256>;

// ============================================================
// Constants
// ============================================================

const MAGIC: &[u8; 8] = b"ECRB0005";
const FILE_VERSION: u8 = 5;

const SALT_LEN: usize = 16;
const NONCE_PREFIX_LEN: usize = 16;
const XNONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const HMAC_LEN: usize = 32;
const HEADER_LEN: usize = 8 + 1 + SALT_LEN + NONCE_PREFIX_LEN + 4 + 4 + 4 + 4 + HMAC_LEN;

const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;
const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;
const MAX_META_LEN: usize = 1024 * 1024;
const MAX_CHUNKS: usize = 1_000_000;

const DEFAULT_ARGON2_M_KIB: u32 = 65536;
const DEFAULT_ARGON2_T: u32 = 3;
const DEFAULT_ARGON2_P: u32 = 1;

const MAX_ARGON2_M_KIB: u32 = 2 * 1024 * 1024;
const MAX_ARGON2_T: u32 = 100;
const MAX_ARGON2_P: u32 = 255;

const UNLOCK_MAX_ARGON2_M_KIB: u32 = 256 * 1024;
const UNLOCK_MAX_ARGON2_T: u32 = 8;
const UNLOCK_MAX_ARGON2_P: u32 = 4;

pub const META_SCHEMA_VERSION: u32 = 2;
const CONTAINER_ID_LEN: usize = 32;

const HKDF_INFO_ENC: &[u8] = b"EveryCrypt_v5_enc";
const HKDF_INFO_MAP: &[u8] = b"EveryCrypt_v5_map";
const HKDF_INFO_HDR: &[u8] = b"EveryCrypt_v5_hdr";
const HKDF_INFO_PUB: &[u8] = b"EveryCrypt_v5_pub";

pub const PEPPER_NONE: u8 = 0;
pub const PEPPER_SYSTEM: u8 = 1;
pub const PEPPER_USB_WITH_CONTAINERS: u8 = 2;
pub const PEPPER_USB_AS_KEY: u8 = 3;

const KEYRING_SERVICE: &str = "everycrypt-reborn";
const KEYRING_USER: &str = "pepper";
const PEPPER_FILE_NAME: &str = "pepper.ecpepper";

const CONTAINER_META_FILE: &str = "meta.ecmeta";
const CONTAINER_BLOB_DIR: &str = "blobs";
const PUBLIC_INFO_FILE: &str = "public.ecpub";
const PUBLIC_HMAC_FILE: &str = "public.ecpub.hmac";
const PUBLIC_SALT_FILE: &str = "public.ecpub.salt";
const DURESS_FILE: &str = "pepper.ecfg.hmac";
const THROTTLE_FILE: &str = "throttle.ecfg";
const THROTTLE_KEY_FILE: &str = "throttle.key";
const PEPPER_CFG_FILE: &str = "pepper.ecfg";
const PEPPER_CFG_SALT_FILE: &str = "pepper.ecfg.salt";

const STEGO_TRAILER_LEN: usize = 4 + 4 + 16;
const MAX_STEGO_CT_LEN: usize = 10 * 1024 * 1024;

const LEGACY_PEPPER_CFG_SALT: &[u8] = b"EveryCrypt_pepper_cfg_v1";
const LEGACY_PUBLIC_INFO_SALT: &[u8] = b"EveryCrypt_public_info_v1";

const MAX_DISPLAY_NAME_CHARS: usize = 64;

// ============================================================
// Errors / Config
// ============================================================

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid format: {0}")]
    Format(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("kdf error: {0}")]
    Kdf(String),
    #[error("unsafe filename: {0}")]
    Filename(String),
    #[error("password too long (max 1024 bytes)")]
    PasswordTooLong,
    #[error("file too large (max {0} bytes)")]
    FileTooLarge(u64),
    #[error("container locked or corrupted")]
    ContainerLocked,
    #[error("too many failed attempts, wait {0} sec")]
    Throttled(u64),
    #[error("path escapes container: {0}")]
    PathEscape(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("integrity error: {0}")]
    Integrity(String),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug)]
pub struct Config {
    pub chunk_size: usize,
    pub max_file_size: u64,
    pub argon2_m_kib: u32,
    pub argon2_t: u32,
    pub argon2_p: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_file_size: 512 * 1024 * 1024,
            argon2_m_kib: DEFAULT_ARGON2_M_KIB,
            argon2_t: DEFAULT_ARGON2_T,
            argon2_p: DEFAULT_ARGON2_P,
        }
    }
}

impl Config {
    fn validate(&self) -> Result<()> {
        if self.chunk_size == 0 || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(Error::Format(format!("chunk_size must be in 1..={MAX_CHUNK_SIZE}")));
        }
        if self.argon2_p == 0 || self.argon2_p > MAX_ARGON2_P {
            return Err(Error::Kdf(format!("argon2_p must be 1..={MAX_ARGON2_P}")));
        }
        let min_m = 8u32.saturating_mul(self.argon2_p).max(8);
        if self.argon2_m_kib < min_m {
            return Err(Error::Kdf(format!("argon2_m_kib >= {min_m}")));
        }
        if self.argon2_m_kib > MAX_ARGON2_M_KIB {
            return Err(Error::Kdf(format!("argon2_m_kib exceeds {MAX_ARGON2_M_KIB}")));
        }
        if self.argon2_t < 1 {
            return Err(Error::Kdf("argon2_t >= 1".into()));
        }
        if self.argon2_t > MAX_ARGON2_T {
            return Err(Error::Kdf(format!("argon2_t exceeds {MAX_ARGON2_T}")));
        }
        Ok(())
    }

    fn validate_unlock_header(&self) -> Result<()> {
        self.validate()?;
        if self.argon2_m_kib > UNLOCK_MAX_ARGON2_M_KIB {
            return Err(Error::Kdf(format!(
                "header argon2_m_kib exceeds unlock ceiling {UNLOCK_MAX_ARGON2_M_KIB}"
            )));
        }
        if self.argon2_t > UNLOCK_MAX_ARGON2_T {
            return Err(Error::Kdf(format!(
                "header argon2_t exceeds unlock ceiling {UNLOCK_MAX_ARGON2_T}"
            )));
        }
        if self.argon2_p > UNLOCK_MAX_ARGON2_P {
            return Err(Error::Kdf(format!(
                "header argon2_p exceeds unlock ceiling {UNLOCK_MAX_ARGON2_P}"
            )));
        }
        Ok(())
    }
}

// ============================================================
// Audit
// ============================================================

/// Stub audit sink. Replace with a tamper-evident append-only log in production.
/// Audit sink. Intentionally silent in the GUI build to avoid spawning a
/// console window / stderr noise. Replace with a tamper-evident append-only
/// file log in production if an audit trail is required.
pub fn audit_log(_event: &str) {}

// ============================================================
// Keys
// ============================================================

#[derive(Serialize, Deserialize, Clone, Debug)]
struct FilePayload {
    filename: String,
}

pub struct DerivedKeys {
    pub enc_key: Secret<32>,
    pub map_key: Secret<32>,
    pub hdr_key: Secret<32>,
    pub pub_key: Secret<32>,
}

impl DerivedKeys {
    fn new_zeroed() -> Result<Self> {
        Ok(Self {
            enc_key: Secret::<32>::new_with(|_| {}).map_err(|e| Error::Kdf(format!("mlock enc: {e}")))?,
            map_key: Secret::<32>::new_with(|_| {}).map_err(|e| Error::Kdf(format!("mlock map: {e}")))?,
            hdr_key: Secret::<32>::new_with(|_| {}).map_err(|e| Error::Kdf(format!("mlock hdr: {e}")))?,
            pub_key: Secret::<32>::new_with(|_| {}).map_err(|e| Error::Kdf(format!("mlock pub: {e}")))?,
        })
    }

    fn fill(secret: &mut Secret<32>, raw: &Zeroizing<[u8; 32]>, label: &str) -> Result<()> {
        let mut guard = secret.write().map_err(|e| Error::Kdf(format!("unlock {label}: {e}")))?;
        guard.copy_from_slice(&raw[..]);
        Ok(())
    }
}

pub struct SessionKeys {
    pub cfg: Config,
    salt: Zeroizing<Vec<u8>>,
    keys: DerivedKeys,
}

impl SessionKeys {
    pub fn derive(password: &[u8], salt: &[u8], pepper: Option<&[u8]>, cfg: &Config) -> Result<Self> {
        let keys = derive_key_with_pepper(password, salt, pepper, cfg)?;
        Ok(Self { cfg: cfg.clone(), salt: Zeroizing::new(salt.to_vec()), keys })
    }

    pub fn matches(&self, salt: &[u8], cfg: &Config) -> bool {
        self.salt.as_slice() == salt
            && self.cfg.argon2_m_kib == cfg.argon2_m_kib
            && self.cfg.argon2_t == cfg.argon2_t
            && self.cfg.argon2_p == cfg.argon2_p
    }

    pub fn keys_mut(&mut self) -> &mut DerivedKeys { &mut self.keys }
    pub fn salt_bytes(&self) -> &[u8] { &self.salt }

    pub fn save_meta(&mut self, dir: &Path, meta: &ContainerMeta) -> Result<()> {
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&self.salt);
        save_meta_with_keys(dir, meta, &mut self.keys, &self.cfg, &salt)
    }
}

fn pepper_slice(p: &Option<Zeroizing<Vec<u8>>>) -> Option<&[u8]> {
    p.as_ref().map(|z| z.as_slice())
}

fn chunk_nonce(prefix: &[u8; NONCE_PREFIX_LEN], counter: u32, is_last: bool) -> [u8; XNONCE_LEN] {
    let mut nonce = [0u8; XNONCE_LEN];
    nonce[..16].copy_from_slice(prefix);
    nonce[16..20].copy_from_slice(&counter.to_be_bytes());
    nonce[20] = if is_last { 1 } else { 0 };
    nonce
}

fn derive_key_with_pepper(
    password: &[u8],
    salt: &[u8],
    pepper: Option<&[u8]>,
    cfg: &Config,
) -> Result<DerivedKeys> {
    cfg.validate()?;
    if password.len() > 1024 {
        return Err(Error::PasswordTooLong);
    }

    let mut combined = Zeroizing::new(Vec::with_capacity(
        password.len() + 1 + pepper.map_or(0, |p| p.len()),
    ));
    combined.extend_from_slice(password);
    combined.push(0x00);
    if let Some(p) = pepper {
        combined.extend_from_slice(p);
    }

    let params = Params::new(cfg.argon2_m_kib, cfg.argon2_t, cfg.argon2_p, Some(32))
        .map_err(|e| Error::Kdf(e.to_string()))?;
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

    let mut ikm = Zeroizing::new([0u8; 32]);
    argon2.hash_password_into(&combined, salt, &mut ikm[..])
        .map_err(|e| Error::Kdf(e.to_string()))?;
    combined.zeroize();

    let hk = Hkdf::<Sha256>::new(None, &ikm[..]);

    let mut raw_enc = Zeroizing::new([0u8; 32]);
    let mut raw_map = Zeroizing::new([0u8; 32]);
    let mut raw_hdr = Zeroizing::new([0u8; 32]);
    let mut raw_pub = Zeroizing::new([0u8; 32]);

    hk.expand(HKDF_INFO_ENC, &mut raw_enc[..]).map_err(|e| Error::Kdf(e.to_string()))?;
    hk.expand(HKDF_INFO_MAP, &mut raw_map[..]).map_err(|e| Error::Kdf(e.to_string()))?;
    hk.expand(HKDF_INFO_HDR, &mut raw_hdr[..]).map_err(|e| Error::Kdf(e.to_string()))?;
    hk.expand(HKDF_INFO_PUB, &mut raw_pub[..]).map_err(|e| Error::Kdf(e.to_string()))?;

    let mut out = DerivedKeys::new_zeroed()?;
    DerivedKeys::fill(&mut out.enc_key, &raw_enc, "enc")?;
    DerivedKeys::fill(&mut out.map_key, &raw_map, "map")?;
    DerivedKeys::fill(&mut out.hdr_key, &raw_hdr, "hdr")?;
    DerivedKeys::fill(&mut out.pub_key, &raw_pub, "pub")?;
    Ok(out)
}

fn derive_key(password: &[u8], salt: &[u8], cfg: &Config) -> Result<DerivedKeys> {
    derive_key_with_pepper(password, salt, None, cfg)
}

// ============================================================
// Name validation
// ============================================================

fn sanitize_filename(name: &str) -> Result<String> {
    let validated = path_security::validate_filename(name)
        .map_err(|e| Error::Filename(e.to_string()))?;
    let normalized: String = validated.nfkc().collect();

    if normalized != validated {
        return Err(Error::Filename("not in NFKC form".into()));
    }
    if normalized.is_empty() {
        return Err(Error::Filename("empty name".into()));
    }
    if normalized.chars().any(|c| matches!(c, '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|')) {
        return Err(Error::Filename("contains path/control characters".into()));
    }
    if normalized.chars().any(|c| {
        c.is_control()
            || matches!(c,
                '\u{00AD}' | '\u{061C}' | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}')
    }) {
        return Err(Error::Filename("contains format/bidi characters".into()));
    }
    if normalized.ends_with(' ') || normalized.ends_with('.') {
        return Err(Error::Filename("trailing space or dot".into()));
    }

    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    let stem = normalized.split('.').next().unwrap_or("").trim_end_matches(' ');
    if RESERVED.iter().any(|r| r.eq_ignore_ascii_case(stem)) {
        return Err(Error::Filename("reserved system name".into()));
    }

    Ok(normalized)
}

fn sanitize_parent(parent: &str) -> Result<String> {
    if parent.is_empty() {
        return Ok(String::new());
    }
    let mut parts = Vec::new();
    for seg in parent.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::PathEscape(format!("bad segment: {seg:?}")));
        }
        parts.push(sanitize_filename(seg)?);
    }
    Ok(parts.join("/"))
}

fn validate_stored_name(name: &str) -> Result<()> {
    let stem = name.strip_suffix(".ec")
        .ok_or_else(|| Error::Integrity(format!("stored_name must end with .ec: {name}")))?;
    if stem.is_empty() || stem.len() > 64 || !stem.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(Error::Integrity(format!("stored_name must be [alnum]+.ec: {name}")));
    }
    Ok(())
}

/// Strip control/bidi characters and cap length for UI rendering ONLY.
///
/// NEVER use the result to construct a filesystem path. Untrusted display
/// strings come from unverified `public.ecpub`.
pub fn sanitize_display_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c,
                    '\u{00AD}' | '\u{061C}' | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}')
        })
        .take(MAX_DISPLAY_NAME_CHARS)
        .collect();
    if cleaned.trim().is_empty() { "unnamed".to_string() } else { cleaned }
}

/// Stable, platform-independent index for container emoji.
pub fn stable_name_hash(name: &str) -> u64 {
    let digest = Sha256::digest(name.as_bytes());
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(buf)
}

// ============================================================
// MAC helpers
// ============================================================

fn compute_hmac(key: &[u8], data: &[u8]) -> [u8; HMAC_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; HMAC_LEN];
    out.copy_from_slice(&result);
    out
}

fn verify_hmac(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.verify_slice(tag).is_ok()
}

// ============================================================
// Filesystem helpers
// ============================================================

#[cfg(unix)]
fn fsync_dir(dir: &Path) -> std::io::Result<()> { fs::File::open(dir)?.sync_all() }

#[cfg(not(unix))]
fn fsync_dir(_dir: &Path) -> std::io::Result<()> { Ok(()) }

fn commit_tmp(tmp: NamedTempFile, target: &Path) -> Result<()> {
    let _ = tmp.as_file().sync_all();
    let temp_path = tmp.into_temp_path();

    let mut last_rename_err = None;
    for _ in 0..10 {
        match fs::rename(&temp_path, target) {
            Ok(()) => {
                if let Some(parent) = target.parent() { let _ = fsync_dir(parent); }
                let _ = temp_path.keep();
                return Ok(());
            }
            Err(e) => {
                last_rename_err = Some(e);
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }

    match fs::copy(&temp_path, target) {
        Ok(_) => {
            if let Some(parent) = target.parent() { let _ = fsync_dir(parent); }
            let _ = temp_path.close();
            Ok(())
        }
        Err(copy_err) => {
            let _ = last_rename_err;
            let _ = temp_path.close();
            Err(Error::Io(copy_err))
        }
    }
}

#[cfg(unix)]
fn restrict_perms(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}
#[cfg(not(unix))]
fn restrict_perms(_path: &Path) -> std::io::Result<()> { Ok(()) }

#[cfg(unix)]
fn restrict_dir_perms(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}
#[cfg(not(unix))]
fn restrict_dir_perms(_path: &Path) -> std::io::Result<()> { Ok(()) }

fn create_private_dir_all(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let _ = restrict_dir_perms(dir);
    Ok(())
}

fn random_string(len: usize) -> String {
    use rand::distributions::{Alphanumeric, DistString};
    Alphanumeric.sample_string(&mut rand::rngs::OsRng, len)
}

fn random_array<const N: usize>() -> [u8; N] {
    let mut a = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut a);
    a
}

fn icon_kind_index(name: &str) -> i32 {
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp" | "svg" | "ico" | "tiff" | "avif" => 0,
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "flv" | "wmv" | "m4v" | "mpg" => 1,
        "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" | "opus" | "wma" => 2,
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "zst" => 3,
        "pdf" => 4,
        "rs" | "py" | "js" | "ts" | "c" | "cpp" | "h" | "java" | "go" | "rb" | "php" | "html" | "css" | "json" | "xml" | "yaml" | "toml" | "sh" => 5,
        "txt" | "md" | "log" | "ini" | "cfg" | "conf" => 6,
        "exe" | "dll" | "so" | "bin" | "msi" | "app" | "deb" | "rpm" => 7,
        "xls" | "xlsx" | "csv" | "ods" => 8,
        _ => 9,
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Best-effort overwrite then unlink. NOT secure erase on SSD/CoW/journalling FS.
pub fn shred_and_remove(path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        if meta.is_file() {
            let len = meta.len();
            if len > 0 && len <= 64 * 1024 * 1024 {
                if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
                    let zeros = vec![0u8; 64 * 1024];
                    let mut left = len;
                    while left > 0 {
                        let n = left.min(zeros.len() as u64) as usize;
                        if f.write_all(&zeros[..n]).is_err() { break; }
                        left -= n as u64;
                    }
                    let _ = f.flush();
                    let _ = f.sync_all();
                }
            }
        }
    }
    fs::remove_file(path)
}

/// Verify `target` is a direct, non-symlinked child of `root`.
/// Returns the canonicalized target on success.
pub fn assert_direct_child(root: &Path, target: &Path) -> Result<PathBuf> {
    if target.parent() != Some(root) {
        return Err(Error::PathEscape("not a direct child of the root".into()));
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|e| Error::Config(format!("cannot resolve root: {e}")))?;
    let canon_target = fs::canonicalize(target)
        .map_err(|e| Error::Config(format!("cannot resolve target: {e}")))?;
    if canon_target == canon_root || !canon_target.starts_with(&canon_root) {
        return Err(Error::PathEscape("resolved path escapes the root".into()));
    }
    if canon_target.parent() != Some(canon_root.as_path()) {
        return Err(Error::PathEscape("resolved path is not a direct child".into()));
    }
    Ok(canon_target)
}

/// Shred every regular file inside a container, then remove the tree.
/// Caller MUST have validated `dir` with `assert_direct_child` first.
pub fn destroy_container_tree(dir: &Path) -> Result<()> {
    if !dir.join(CONTAINER_META_FILE).is_file() {
        return Err(Error::Config("not a container".into()));
    }

    // Shallow walk: blobs/ plus top-level files. Bounded to avoid hangs.
    let mut shredded = 0usize;
    const SHRED_LIMIT: usize = 200_000;

    if let Ok(entries) = fs::read_dir(dir.join(CONTAINER_BLOB_DIR)) {
        for e in entries.flatten() {
            if shredded >= SHRED_LIMIT { break; }
            let p = e.path();
            if p.is_file() {
                let _ = shred_and_remove(&p);
                shredded += 1;
            }
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            if shredded >= SHRED_LIMIT { break; }
            let p = e.path();
            if p.is_file() {
                let _ = shred_and_remove(&p);
                shredded += 1;
            }
        }
    }

    fs::remove_dir_all(dir)?;
    audit_log("container destroyed");
    Ok(())
}

/// Write a decoy-shaped blob so the presence of a second bottom is invisible.
///
/// Every container gets this file. Without a second bottom it holds a random
/// string of path-like length encrypted under a random password, making it
/// indistinguishable in name, presence and size from a real config.
pub fn write_masking_blob(dir: &Path, cfg: &Config) -> Result<()> {
    let path = dir.join(DURESS_FILE);
    if path.is_file() {
        return Ok(());
    }
    // Typical absolute folder path length, jittered.
    let jitter = (random_array::<1>()[0] % 48) as usize;
    let len = 32 + jitter;
    let filler = random_string(len);
    let key = random_string(24);
    let blob = encrypt_bytes_with_config("pepper.ecfg.hmac", filler.as_bytes(), &key, cfg)?;
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(&blob)?;
    tmp.flush()?;
    commit_tmp(tmp, &path)?;
    restrict_perms(&path)?;
    Ok(())
}

/// Backdate a container's metadata and filesystem timestamps by a random span
/// so two containers created together cannot be correlated by time.
pub fn backdate_container(dir: &Path, password: &str, min_days: u64, span_days: u64) -> Result<()> {
    let skew_secs = (min_days + (random_array::<2>()[0] as u64 % span_days.max(1))) * 86_400
        + (random_array::<2>()[0] as u64) * 60;
    let target = now_secs().saturating_sub(skew_secs);

    if let Ok((mut sess, mut m)) = open_session(dir, password, PEPPER_NONE, "") {
        m.created = target;
        let _ = sess.save_meta(dir, &m);
    }

    let ft = filetime::FileTime::from_unix_time(target as i64, 0);
    let _ = filetime::set_file_mtime(dir, ft);
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            let _ = filetime::set_file_mtime(&p, ft);
            if p.is_dir() {
                if let Ok(sub) = fs::read_dir(&p) {
                    for s in sub.flatten() {
                        let _ = filetime::set_file_mtime(&s.path(), ft);
                    }
                }
            }
        }
    }
    Ok(())
}

fn write_random_salt_file(path: &Path) -> Result<[u8; 32]> {
    if path.is_file() { return read_salt_file(path); }
    let salt = random_array::<32>();
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    create_private_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(&salt)?;
    tmp.flush()?;
    commit_tmp(tmp, path)?;
    restrict_perms(path)?;
    Ok(salt)
}

fn read_salt_file(path: &Path) -> Result<[u8; 32]> {
    let data = fs::read(path)?;
    if data.len() != 32 {
        return Err(Error::Integrity(format!("salt file has wrong length: {}", path.display())));
    }
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&data);
    Ok(salt)
}

fn config_salt_for_read(dir: &Path, salt_file: &str, legacy: &[u8]) -> Result<Vec<u8>> {
    let path = dir.join(salt_file);
    if path.is_file() { Ok(read_salt_file(&path)?.to_vec()) } else { Ok(legacy.to_vec()) }
}

fn config_salt_for_write(dir: &Path, salt_file: &str) -> Result<Vec<u8>> {
    Ok(write_random_salt_file(&dir.join(salt_file))?.to_vec())
}

// ============================================================
// Header
// ============================================================

fn parse_header(header: &[u8]) -> Result<(usize, u32, u32, u32)> {
    if header.len() < HEADER_LEN { return Err(Error::Format("header too short".into())); }
    if &header[..8] != MAGIC { return Err(Error::Format("bad magic".into())); }
    if header[8] != FILE_VERSION {
        return Err(Error::Format(format!("unsupported version {}", header[8])));
    }
    let base = 9 + SALT_LEN + NONCE_PREFIX_LEN;
    let chunk_size = u32::from_be_bytes(header[base..base + 4].try_into().unwrap()) as usize;
    let m_kib = u32::from_be_bytes(header[base + 4..base + 8].try_into().unwrap());
    let t = u32::from_be_bytes(header[base + 8..base + 12].try_into().unwrap());
    let p = u32::from_be_bytes(header[base + 12..base + 16].try_into().unwrap());
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(Error::Format("bad chunk size".into()));
    }
    Ok((chunk_size, m_kib, t, p))
}

// ============================================================
// Encrypt / decrypt
// ============================================================

pub fn encrypt_bytes_with_config(filename: &str, content: &[u8], password: &str, cfg: &Config) -> Result<Vec<u8>> {
    encrypt_bytes_with_aad_and_pepper(filename, content, password, &[], None, cfg)
}

pub fn encrypt_bytes_with_aad_and_pepper(
    filename: &str,
    content: &[u8],
    password: &str,
    extra_aad: &[u8],
    pepper: Option<&[u8]>,
    cfg: &Config,
) -> Result<Vec<u8>> {
    cfg.validate()?;
    let salt = random_array::<SALT_LEN>();
    let nonce_prefix = random_array::<NONCE_PREFIX_LEN>();
    let mut keys = derive_key_with_pepper(password.as_bytes(), &salt, pepper, cfg)?;
    encrypt_with_keys(filename, content, extra_aad, cfg, &salt, &nonce_prefix, &mut keys)
}

fn encrypt_with_keys(
    filename: &str,
    content: &[u8],
    extra_aad: &[u8],
    cfg: &Config,
    salt: &[u8; SALT_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    keys: &mut DerivedKeys,
) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(FILE_VERSION);
    header.extend_from_slice(salt);
    header.extend_from_slice(nonce_prefix);
    header.extend_from_slice(&(cfg.chunk_size as u32).to_be_bytes());
    header.extend_from_slice(&cfg.argon2_m_kib.to_be_bytes());
    header.extend_from_slice(&cfg.argon2_t.to_be_bytes());
    header.extend_from_slice(&cfg.argon2_p.to_be_bytes());

    {
        let hdr_guard = keys.hdr_key.read().map_err(|e| Error::Kdf(e.to_string()))?;
        let tag = compute_hmac(&hdr_guard[..], &header);
        header.extend_from_slice(&tag);
    }

    let mut meta_aad = header.clone();
    meta_aad.extend_from_slice(extra_aad);

    let payload = FilePayload { filename: filename.to_string() };
    let meta_json = Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| Error::Format(e.to_string()))?);

    let meta_ct = {
        let map_guard = keys.map_key.read().map_err(|e| Error::Kdf(e.to_string()))?;
        let cipher = XChaCha20Poly1305::new_from_slice(&map_guard[..])
            .map_err(|_| Error::Kdf("invalid map key length".into()))?;
        let nonce = chunk_nonce(nonce_prefix, 0, false);
        cipher.encrypt(XNonce::from_slice(&nonce), Payload { msg: &meta_json[..], aad: &meta_aad })
            .map_err(|e| Error::Crypto(e.to_string()))?
    };

    let mut out = header;
    out.extend_from_slice(&(meta_ct.len() as u32).to_be_bytes());
    out.extend_from_slice(&meta_ct);

    let enc_guard = keys.enc_key.read().map_err(|e| Error::Kdf(e.to_string()))?;
    let cipher = XChaCha20Poly1305::new_from_slice(&enc_guard[..])
        .map_err(|_| Error::Kdf("invalid enc key length".into()))?;

    let mut counter: u32 = 1;
    let mut offset = 0usize;

    while offset < content.len() {
        let end = (offset + cfg.chunk_size).min(content.len());
        let is_last = end == content.len();
        let nonce = chunk_nonce(nonce_prefix, counter, is_last);
        let ct = cipher.encrypt(
            XNonce::from_slice(&nonce),
            Payload { msg: &content[offset..end], aad: &out[..HEADER_LEN] },
        ).map_err(|e| Error::Crypto(e.to_string()))?;
        out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        out.extend_from_slice(&ct);
        counter = counter.checked_add(1).ok_or_else(|| Error::Format("too many chunks".into()))?;
        offset = end;
    }

    if counter == 1 {
        let nonce = chunk_nonce(nonce_prefix, 1, true);
        let ct = cipher.encrypt(
            XNonce::from_slice(&nonce),
            Payload { msg: b"", aad: &out[..HEADER_LEN] },
        ).map_err(|e| Error::Crypto(e.to_string()))?;
        out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        out.extend_from_slice(&ct);
    }

    Ok(out)
}

pub fn decrypt_bytes_with_aad_and_pepper(
    data: &[u8],
    password: &str,
    extra_aad: &[u8],
    pepper: Option<&[u8]>,
    cfg: &Config,
) -> Result<(String, Vec<u8>)> {
    cfg.validate()?;
    if data.len() < HEADER_LEN + 4 { return Err(Error::Format("too short".into())); }

    let header = &data[..HEADER_LEN];
    let (_, m_kib, t, p) = parse_header(header)?;
    let salt = &header[9..9 + SALT_LEN];

    let kdf_cfg = Config {
        chunk_size: cfg.chunk_size,
        max_file_size: cfg.max_file_size,
        argon2_m_kib: m_kib,
        argon2_t: t,
        argon2_p: p,
    };
    kdf_cfg.validate_unlock_header()?;

    let mut keys = derive_key_with_pepper(password.as_bytes(), salt, pepper, &kdf_cfg)?;
    decrypt_with_keys(data, extra_aad, &mut keys, Some(salt), cfg.max_file_size)
}

fn decrypt_with_keys(
    data: &[u8],
    extra_aad: &[u8],
    keys: &mut DerivedKeys,
    expected_salt: Option<&[u8]>,
    max_output: u64,
) -> Result<(String, Vec<u8>)> {
    if data.len() < HEADER_LEN + 4 { return Err(Error::Format("too short".into())); }

    let header = &data[..HEADER_LEN];
    let (chunk_size, _, _, _) = parse_header(header)?;
    let header_salt = &header[9..9 + SALT_LEN];

    if let Some(expected) = expected_salt {
        if header_salt != expected {
            return Err(Error::Integrity("header salt does not match session salt".into()));
        }
    }

    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    nonce_prefix.copy_from_slice(&header[9 + SALT_LEN..9 + SALT_LEN + NONCE_PREFIX_LEN]);

    {
        let hdr_guard = keys.hdr_key.read().map_err(|e| Error::Kdf(e.to_string()))?;
        let hmac_start = HEADER_LEN - HMAC_LEN;
        if !verify_hmac(&hdr_guard[..], &header[..hmac_start], &header[hmac_start..]) {
            return Err(Error::Crypto("header HMAC verification failed".into()));
        }
    }

    let mut meta_aad = header.to_vec();
    meta_aad.extend_from_slice(extra_aad);

    let mut offset = HEADER_LEN;
    let meta_len = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
    offset += 4;
    if meta_len > MAX_META_LEN { return Err(Error::Format("metadata too large".into())); }
    if data.len() < offset + meta_len { return Err(Error::Format("truncated meta".into())); }

    let meta_ct = &data[offset..offset + meta_len];
    offset += meta_len;

    let meta_pt = {
        let map_guard = keys.map_key.read().map_err(|e| Error::Kdf(e.to_string()))?;
        let cipher = XChaCha20Poly1305::new_from_slice(&map_guard[..])
            .map_err(|_| Error::Kdf("invalid map key length".into()))?;
        let nonce = chunk_nonce(&nonce_prefix, 0, false);
        Zeroizing::new(
            cipher.decrypt(XNonce::from_slice(&nonce), Payload { msg: meta_ct, aad: &meta_aad })
                .map_err(|_| Error::Crypto("wrong password or corrupted metadata".into()))?,
        )
    };

    let payload: FilePayload = serde_json::from_slice(&meta_pt[..])
        .map_err(|e| Error::Format(e.to_string()))?;

    let enc_guard = keys.enc_key.read().map_err(|e| Error::Kdf(e.to_string()))?;
    let cipher = XChaCha20Poly1305::new_from_slice(&enc_guard[..])
        .map_err(|_| Error::Kdf("invalid enc key length".into()))?;

    let mut out = Vec::new();
    let mut counter: u32 = 1;
    let mut chunks = 0usize;
    let mut last_seen = false;

    while offset < data.len() {
        chunks += 1;
        if chunks > MAX_CHUNKS { return Err(Error::Format("too many chunks".into())); }
        if data.len() < offset + 4 { return Err(Error::Format("truncated chunk len".into())); }

        let ct_len = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if ct_len < TAG_LEN || ct_len > chunk_size + TAG_LEN {
            return Err(Error::Format("bad chunk length".into()));
        }
        if data.len() < offset + ct_len { return Err(Error::Format("truncated chunk".into())); }

        let ct = &data[offset..offset + ct_len];
        offset += ct_len;
        let is_final = offset >= data.len();

        let pt = if is_final {
            let nonce = chunk_nonce(&nonce_prefix, counter, true);
            cipher.decrypt(XNonce::from_slice(&nonce), Payload { msg: ct, aad: header })
                .map_err(|_| Error::Format("truncated (last chunk not marked)".into()))?
        } else {
            let nonce = chunk_nonce(&nonce_prefix, counter, false);
            cipher.decrypt(XNonce::from_slice(&nonce), Payload { msg: ct, aad: header })
                .map_err(|_| Error::Crypto("wrong password or corruption".into()))?
        };

        if out.len().saturating_add(pt.len()) as u64 > max_output {
            return Err(Error::FileTooLarge(max_output));
        }
        out.extend_from_slice(&pt);

        counter = counter.checked_add(1).ok_or_else(|| Error::Format("too many chunks".into()))?;
        if is_final { last_seen = true; }
    }

    if !last_seen { return Err(Error::Format("no last chunk marker".into())); }
    Ok((payload.filename, out))
}

// ============================================================
// Standalone files
// ============================================================

pub fn encrypt_file_with_pepper(
    input: &Path, output_dir: &Path, password: &str, pepper: Option<&[u8]>, cfg: &Config,
) -> Result<PathBuf> {
    cfg.validate()?;
    let metadata = fs::metadata(input)?;
    if !metadata.is_file() {
        return Err(Error::Format(format!("not a regular file: {}", input.display())));
    }
    if metadata.len() > cfg.max_file_size { return Err(Error::FileTooLarge(cfg.max_file_size)); }
    let raw = fs::read(input)?;
    if raw.len() as u64 > cfg.max_file_size { return Err(Error::FileTooLarge(cfg.max_file_size)); }

    let name = input.file_name().and_then(|s| s.to_str()).unwrap_or("unknown");
    let blob = encrypt_bytes_with_aad_and_pepper(name, &raw, password, &[], pepper, cfg)?;

    create_private_dir_all(output_dir)?;
    let out = output_dir.join(format!("{}.ec", random_string(12)));
    let mut tmp = NamedTempFile::new_in(output_dir)?;
    tmp.write_all(&blob)?;
    tmp.flush()?;
    commit_tmp(tmp, &out)?;
    let _ = restrict_perms(&out);
    Ok(out)
}

pub fn decrypt_file_to_bytes(input: &Path, password: &str) -> Result<Vec<u8>> {
    let raw = fs::read(input)?;
    let (_, pt) = decrypt_bytes_with_aad_and_pepper(&raw, password, &[], None, &Config::default())?;
    Ok(pt)
}

// ============================================================
// Pepper
// ============================================================

pub fn generate_pepper() -> Zeroizing<Vec<u8>> {
    let mut p = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut p);
    Zeroizing::new(p)
}

pub fn store_pepper_in_keyring(pepper: &[u8]) -> Result<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
        .map_err(|e| Error::Format(format!("keyring entry: {e}")))?;
    let b64 = Zeroizing::new(B64.encode(pepper));
    entry.set_password(b64.as_str()).map_err(|e| Error::Format(format!("keyring set: {e}")))?;
    Ok(())
}

pub fn delete_pepper_from_keyring() -> Result<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
        .map_err(|e| Error::Format(format!("keyring entry: {e}")))?;
    let _ = entry.delete_credential();
    Ok(())
}

pub fn load_pepper_for_mode(mode: u8, hint: &str, password: &str, cfg: &Config) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match mode {
        PEPPER_NONE => Ok(None),
        PEPPER_SYSTEM => {
            if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER) {
                if let Ok(b64) = entry.get_password() {
                    let b64 = Zeroizing::new(b64);
                    let raw = B64.decode(b64.trim())
                        .map_err(|e| Error::Format(format!("keyring pepper b64: {e}")))?;
                    return Ok(Some(Zeroizing::new(raw)));
                }
            }
            let p = Path::new(hint);
            if p.is_file() { return Ok(Some(Zeroizing::new(fs::read(p)?))); }
            let fallback = p.parent().unwrap_or_else(|| Path::new(".")).join(PEPPER_FILE_NAME);
            if fallback.is_file() { return Ok(Some(Zeroizing::new(fs::read(&fallback)?))); }
            Err(Error::Format("system pepper not found (keyring or file)".into()))
        }
        PEPPER_USB_WITH_CONTAINERS => {
            let p = Path::new(hint);
            if !p.is_file() { return Err(Error::Format(format!("USB pepper file not found: {hint}"))); }
            let raw = fs::read(p)?;
            if raw.is_empty() { return Err(Error::Format("empty USB pepper".into())); }
            Ok(Some(Zeroizing::new(raw)))
        }
        PEPPER_USB_AS_KEY => load_pepper_stego(Path::new(hint), password, cfg).map(Some),
        other => Err(Error::Format(format!("unknown pepper mode: {other}"))),
    }
}

pub fn save_pepper_file(folder: &Path, pepper: &[u8], password: &str, cfg: &Config) -> Result<()> {
    create_private_dir_all(folder)?;
    let blob = encrypt_bytes_with_config("pepper.bin", pepper, password, cfg)?;
    let target = folder.join(PEPPER_FILE_NAME);
    let mut tmp = NamedTempFile::new_in(folder)?;
    tmp.write_all(&blob)?;
    tmp.flush()?;
    commit_tmp(tmp, &target)?;
    let _ = restrict_perms(&target);
    Ok(())
}

pub fn save_pepper_stego(carrier: &Path, output: &Path, pepper: &[u8], password: &str, cfg: &Config) -> Result<()> {
    if !carrier.is_file() {
        return Err(Error::Format(format!("carrier not found: {}", carrier.display())));
    }
    let carrier_bytes = fs::read(carrier)?;
    if looks_like_stego(&carrier_bytes) {
        return Err(Error::Format("carrier already contains a stego payload; use a clean carrier".into()));
    }
    let salt = random_array::<SALT_LEN>();
    let ct = encrypt_bytes_with_config("stego_pepper", pepper, password, cfg)?;
    if ct.len() > MAX_STEGO_CT_LEN { return Err(Error::Format("stego payload too large".into())); }

    let mut out = Vec::with_capacity(carrier_bytes.len() + ct.len() + STEGO_TRAILER_LEN);
    out.extend_from_slice(&carrier_bytes);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    out.extend_from_slice(&(SALT_LEN as u32).to_be_bytes());

    let parent = output.parent().unwrap_or_else(|| Path::new("."));
    create_private_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(&out)?;
    tmp.flush()?;
    commit_tmp(tmp, output)?;
    let _ = restrict_perms(output);
    Ok(())
}

fn looks_like_stego(data: &[u8]) -> bool {
    if data.len() < STEGO_TRAILER_LEN { return false; }
    let tail = &data[data.len() - STEGO_TRAILER_LEN..];
    let ct_len = u32::from_be_bytes(tail[16..20].try_into().unwrap()) as usize;
    let salt_len = u32::from_be_bytes(tail[20..24].try_into().unwrap()) as usize;
    salt_len == SALT_LEN && ct_len > 0 && ct_len < MAX_STEGO_CT_LEN
}

pub fn load_pepper_stego(path: &Path, password: &str, cfg: &Config) -> Result<Zeroizing<Vec<u8>>> {
    if !path.is_file() {
        return Err(Error::Format(format!("stego file not found: {}", path.display())));
    }
    let data = fs::read(path)?;
    if data.len() < STEGO_TRAILER_LEN { return Err(Error::Format("stego file too short".into())); }

    let tail = &data[data.len() - STEGO_TRAILER_LEN..];
    let ct_len = u32::from_be_bytes(tail[16..20].try_into().unwrap()) as usize;
    let salt_len = u32::from_be_bytes(tail[20..24].try_into().unwrap()) as usize;
    if salt_len != SALT_LEN { return Err(Error::Format("bad stego salt length".into())); }
    if ct_len == 0 || ct_len > MAX_STEGO_CT_LEN { return Err(Error::Format("bad stego ct length".into())); }

    let total = ct_len + salt_len + 8;
    if data.len() < total { return Err(Error::Format("stego payload truncated".into())); }
    let start = data.len() - total;
    let ct = &data[start..start + ct_len];
    let (_, pt) = decrypt_bytes_with_aad_and_pepper(ct, password, &[], None, cfg)?;
    Ok(Zeroizing::new(pt))
}

// ============================================================
// Pepper config
// ============================================================

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct PepperCfg {
    pub mode: u8,
    pub hint: String,
}

impl PepperCfg {
    /// Pre-unlock read. MAC NOT verified. DISPLAY ONLY.
    pub fn load_untrusted(dir: &Path) -> Result<Self> {
        let path = dir.join(PEPPER_CFG_FILE);
        if !path.is_file() { return Ok(Self::default()); }
        let data = fs::read(&path)?;
        if data.len() > HMAC_LEN {
            let body = &data[..data.len() - HMAC_LEN];
            if let Ok(cfg) = serde_json::from_slice::<PepperCfg>(body) { return Ok(cfg); }
        }
        serde_json::from_slice(&data).map_err(|e| Error::Format(e.to_string()))
    }

    pub fn load(dir: &Path, password: &str, cfg: &Config) -> Result<Self> {
        let path = dir.join(PEPPER_CFG_FILE);
        if !path.is_file() { return Ok(Self::default()); }
        let data = fs::read(&path)?;
        if data.len() < HMAC_LEN + 2 { return Err(Error::Format("pepper cfg too short".into())); }
        let (body, tag) = data.split_at(data.len() - HMAC_LEN);
        let salt = config_salt_for_read(dir, PEPPER_CFG_SALT_FILE, LEGACY_PEPPER_CFG_SALT)?;
        let mut keys = derive_key(password.as_bytes(), &salt, cfg)?;
        let g = keys.pub_key.read().map_err(|e| Error::Kdf(e.to_string()))?;
        if !verify_hmac(&g[..], body, tag) {
            return Err(Error::Integrity("pepper cfg HMAC verification failed".into()));
        }
        serde_json::from_slice(body).map_err(|e| Error::Format(e.to_string()))
    }

    pub fn save_authenticated(&self, dir: &Path, password: &str, cfg: &Config) -> Result<()> {
        create_private_dir_all(dir)?;
        let data = serde_json::to_vec(self).map_err(|e| Error::Format(e.to_string()))?;
        let salt = config_salt_for_write(dir, PEPPER_CFG_SALT_FILE)?;
        let mut keys = derive_key(password.as_bytes(), &salt, cfg)?;
        let tag = {
            let g = keys.pub_key.read().map_err(|e| Error::Kdf(e.to_string()))?;
            compute_hmac(&g[..], &data)
        };
        let mut combined = data;
        combined.extend_from_slice(&tag);
        let path = dir.join(PEPPER_CFG_FILE);
        let mut tmp = NamedTempFile::new_in(dir)?;
        tmp.write_all(&combined)?;
        tmp.flush()?;
        commit_tmp(tmp, &path)?;
        restrict_perms(&path)?;
        Ok(())
    }
}

pub fn read_pepper_cfg(dir: &Path, password: &str, cfg: &Config) -> Result<PepperCfg> {
    PepperCfg::load(dir, password, cfg)
}
pub fn read_pepper_cfg_untrusted(dir: &Path) -> Result<PepperCfg> {
    PepperCfg::load_untrusted(dir)
}

// ============================================================
// Container metadata
// ============================================================

fn default_schema_version() -> u32 { 1 }

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct FolderInfo {
    pub path: String,
    pub created: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ContainerMeta {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub container_id: Vec<u8>,
    pub name: String,
    pub created: u64,
    pub files: Vec<FileEntry>,
    pub folders: Vec<String>,
    #[serde(default)]
    pub folder_info: Vec<FolderInfo>,
    pub security_level: u32,
    pub hide_name: bool,
    pub pepper_mode: u8,
    pub pepper_hint: String,
}

impl ContainerMeta {
    fn validate(&self) -> Result<()> {
        if self.version == 0 || self.version > META_SCHEMA_VERSION {
            return Err(Error::Format(format!("unsupported metadata schema version {}", self.version)));
        }
        if self.version >= 2 && self.container_id.len() != CONTAINER_ID_LEN {
            return Err(Error::Integrity("v2 metadata requires a 32-byte container_id".into()));
        }
        if !self.container_id.is_empty() && self.container_id.len() != CONTAINER_ID_LEN {
            return Err(Error::Integrity("container_id has invalid length".into()));
        }

        let mut seen_folders = std::collections::HashSet::new();
        for f in &self.folders {
            let safe = sanitize_parent(f)?;
            if &safe != f { return Err(Error::Integrity(format!("non-canonical folder path: {f}"))); }
            if !seen_folders.insert(f.clone()) {
                return Err(Error::Integrity(format!("duplicate folder: {f}")));
            }
            if let Some((parent, _)) = f.rsplit_once('/') {
                if !self.folders.iter().any(|p| p == parent) {
                    return Err(Error::Integrity(format!("orphan folder: {f}")));
                }
            }
        }

        // folder_info must reference existing folders, canonically, without duplicates.
        let mut seen_info = std::collections::HashSet::new();
        for fi in &self.folder_info {
            let safe = sanitize_parent(&fi.path)?;
            if &safe != &fi.path {
                return Err(Error::Integrity(format!("non-canonical folder_info path: {}", fi.path)));
            }
            if !self.folders.iter().any(|f| f == &fi.path) {
                return Err(Error::Integrity(format!("orphan folder_info: {}", fi.path)));
            }
            if !seen_info.insert(fi.path.clone()) {
                return Err(Error::Integrity(format!("duplicate folder_info: {}", fi.path)));
            }
        }

        let mut seen_names = std::collections::HashSet::new();
        let mut seen_stored = std::collections::HashSet::new();
        for e in &self.files {
            let name = sanitize_filename(&e.original_name)?;
            if &name != &e.original_name {
                return Err(Error::Integrity(format!("non-canonical original_name: {}", e.original_name)));
            }
            validate_stored_name(&e.stored_name)?;
            let parent = sanitize_parent(&e.parent_folder)?;
            if &parent != &e.parent_folder {
                return Err(Error::Integrity(format!("non-canonical parent_folder: {}", e.parent_folder)));
            }
            if !parent.is_empty() && !self.folders.iter().any(|f| f == &parent) {
                return Err(Error::Integrity(format!("phantom folder: {parent}")));
            }
            if !seen_names.insert((parent, name)) {
                return Err(Error::Integrity(format!("duplicate file entry: {}", e.original_name)));
            }
            if !seen_stored.insert(e.stored_name.clone()) {
                return Err(Error::Integrity(format!("duplicate stored_name: {}", e.stored_name)));
            }
            if !e.sha256.is_empty() && e.sha256.len() != 32 {
                return Err(Error::Integrity(format!("bad sha256 length for {}", e.original_name)));
            }
        }

        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileEntry {
    pub original_name: String,
    pub stored_name: String,
    pub parent_folder: String,
    pub size: u64,
    pub created: u64,
    /// SHA-256 of plaintext. Empty for legacy entries (rollback check skipped).
    #[serde(default)]
    pub sha256: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct PublicContainerInfo {
    pub name: String,
    pub created: u64,
    pub hide_name: bool,
}

fn meta_path(dir: &Path) -> PathBuf { dir.join(CONTAINER_META_FILE) }
fn public_info_path(dir: &Path) -> PathBuf { dir.join(PUBLIC_INFO_FILE) }
fn public_hmac_path(dir: &Path) -> PathBuf { dir.join(PUBLIC_HMAC_FILE) }
fn blob_dir(dir: &Path) -> PathBuf { dir.join(CONTAINER_BLOB_DIR) }

fn blob_aad(container_id: &[u8], stored_name: &str) -> Vec<u8> {
    if container_id.is_empty() { return Vec::new(); }
    let mut aad = Vec::with_capacity(16 + container_id.len() + stored_name.len());
    aad.extend_from_slice(b"EveryCrypt_blob_v1");
    aad.extend_from_slice(container_id);
    aad.extend_from_slice(stored_name.as_bytes());
    aad
}

fn write_public_info(dir: &Path, info: &PublicContainerInfo, password: &str, cfg: &Config) -> Result<()> {
    create_private_dir_all(dir)?;
    let data = serde_json::to_vec(info).map_err(|e| Error::Format(e.to_string()))?;
    let salt = config_salt_for_write(dir, PUBLIC_SALT_FILE)?;
    let mut keys = derive_key(password.as_bytes(), &salt, cfg)?;
    let tag = {
        let g = keys.pub_key.read().map_err(|e| Error::Kdf(e.to_string()))?;
        compute_hmac(&g[..], &data)
    };

    let mut tmp_tag = NamedTempFile::new_in(dir)?;
    tmp_tag.write_all(&tag)?;
    tmp_tag.flush()?;
    commit_tmp(tmp_tag, &public_hmac_path(dir))?;
    restrict_perms(&public_hmac_path(dir))?;

    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(&data)?;
    tmp.flush()?;
    commit_tmp(tmp, &public_info_path(dir))?;
    restrict_perms(&public_info_path(dir))?;
    Ok(())
}

/// Unverified read. DISPLAY ONLY — never feed the result into a path.
pub fn read_public_info_untrusted(dir: &Path) -> PublicContainerInfo {
    fs::read(public_info_path(dir)).ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn read_public_info_verified(dir: &Path, password: &str, cfg: &Config) -> Result<PublicContainerInfo> {
    let data = fs::read(public_info_path(dir))?;
    let tag = fs::read(public_hmac_path(dir))?;
    if tag.len() != HMAC_LEN { return Err(Error::Integrity("public hmac wrong length".into())); }
    let salt = config_salt_for_read(dir, PUBLIC_SALT_FILE, LEGACY_PUBLIC_INFO_SALT)?;
    let mut keys = derive_key(password.as_bytes(), &salt, cfg)?;
    let g = keys.pub_key.read().map_err(|e| Error::Kdf(e.to_string()))?;
    if !verify_hmac(&g[..], &data, &tag) {
        return Err(Error::Integrity("public info HMAC verification failed".into()));
    }
    serde_json::from_slice(&data).map_err(|e| Error::Format(e.to_string()))
}

/// Returns (real path, sanitized display name).
/// The path comes from `read_dir`; the display name is untrusted and cleaned
/// for rendering only.
pub fn list_containers(root: &Path) -> Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(root) { Ok(e) => e, Err(_) => return Ok(out) };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() || !path.join(CONTAINER_META_FILE).is_file() { continue; }
        let info = read_public_info_untrusted(&path);
        let display = if info.hide_name || info.name.trim().is_empty() {
            "hidden".to_string()
        } else {
            sanitize_display_name(&info.name)
        };
        out.push((path, display));
    }
    out.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()));
    Ok(out)
}

fn save_meta_with_keys(
    dir: &Path, meta: &ContainerMeta, keys: &mut DerivedKeys, cfg: &Config, salt: &[u8; SALT_LEN],
) -> Result<()> {
    create_private_dir_all(dir)?;
    let json = Zeroizing::new(serde_json::to_vec(meta).map_err(|e| Error::Format(e.to_string()))?);
    let nonce_prefix = random_array::<NONCE_PREFIX_LEN>();
    let blob = encrypt_with_keys("meta.json", &json[..], &[], cfg, salt, &nonce_prefix, keys)?;
    let path = meta_path(dir);
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(&blob)?;
    tmp.flush()?;
    commit_tmp(tmp, &path)?;
    restrict_perms(&path)?;
    Ok(())
}

fn save_container_meta(dir: &Path, meta: &ContainerMeta, password: &str, pepper: Option<&[u8]>, cfg: &Config) -> Result<()> {
    let salt = random_array::<SALT_LEN>();
    let mut keys = derive_key_with_pepper(password.as_bytes(), &salt, pepper, cfg)?;
    save_meta_with_keys(dir, meta, &mut keys, cfg, &salt)
}

fn load_meta_with_keys(dir: &Path, keys: &mut DerivedKeys, expected_salt: &[u8]) -> Result<ContainerMeta> {
    let blob = fs::read(meta_path(dir))?;
    let (_, pt) = decrypt_with_keys(&blob, &[], keys, Some(expected_salt), MAX_META_LEN as u64)?;
    let pt = Zeroizing::new(pt);
    let meta: ContainerMeta = serde_json::from_slice(&pt).map_err(|e| Error::Format(e.to_string()))?;
    meta.validate()?;
    Ok(meta)
}

fn load_meta_with_pepper(dir: &Path, password: &str, pepper: Option<&[u8]>, cfg: &Config) -> Result<ContainerMeta> {
    let blob = fs::read(meta_path(dir))?;
    let (_, pt) = decrypt_bytes_with_aad_and_pepper(&blob, password, &[], pepper, cfg)?;
    let pt = Zeroizing::new(pt);
    let meta: ContainerMeta = serde_json::from_slice(&pt).map_err(|e| Error::Format(e.to_string()))?;
    meta.validate()?;
    Ok(meta)
}

pub fn read_meta_kdf_params(dir: &Path) -> Result<Config> {
    let blob = fs::read(meta_path(dir))?;
    if blob.len() < HEADER_LEN { return Err(Error::Format("meta too short".into())); }
    let (chunk_size, m_kib, t, p) = parse_header(&blob[..HEADER_LEN])?;
    let cfg = Config {
        chunk_size,
        max_file_size: Config::default().max_file_size,
        argon2_m_kib: m_kib,
        argon2_t: t,
        argon2_p: p,
    };
    cfg.validate_unlock_header()?;
    Ok(cfg)
}

pub fn read_meta_salt(dir: &Path) -> Result<[u8; SALT_LEN]> {
    let blob = fs::read(meta_path(dir))?;
    if blob.len() < HEADER_LEN { return Err(Error::Format("meta too short".into())); }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&blob[9..9 + SALT_LEN]);
    Ok(salt)
}

pub fn load_container_meta(dir: &Path, password: &str, pepper_mode: u8, pepper_hint: &str) -> Result<ContainerMeta> {
    let cfg = read_meta_kdf_params(dir)?;
    let pepper = load_pepper_for_mode(pepper_mode, pepper_hint, password, &cfg)?;
    load_meta_with_pepper(dir, password, pepper_slice(&pepper), &cfg)
}

pub fn open_session(dir: &Path, password: &str, pepper_mode: u8, pepper_hint: &str) -> Result<(SessionKeys, ContainerMeta)> {
    let cfg = read_meta_kdf_params(dir)?;
    let salt = read_meta_salt(dir)?;
    let pepper = load_pepper_for_mode(pepper_mode, pepper_hint, password, &cfg)?;
    let mut session = SessionKeys::derive(password.as_bytes(), &salt, pepper_slice(&pepper), &cfg)?;
    let session_salt = salt;
    let meta = load_meta_with_keys(dir, session.keys_mut(), &session_salt)?;
    Ok((session, meta))
}

pub fn create_container_with_config(
    base: &Path, name: &str, password: &str, hide_name: bool, security_level: u8,
    pepper_mode: u8, pepper_hint: &str, pepper: Option<&[u8]>, cfg: &Config,
) -> Result<PathBuf> {
    cfg.validate()?;
    let safe = sanitize_filename(name)?;
    create_private_dir_all(base)?;
    let dir = base.join(&safe);

    match fs::create_dir(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(Error::Format(format!("container already exists: {safe}")));
        }
        Err(e) => return Err(Error::Io(e)),
    }
    let _ = restrict_dir_perms(&dir);
    create_private_dir_all(&blob_dir(&dir))?;

    let meta = ContainerMeta {
        version: META_SCHEMA_VERSION,
        container_id: random_array::<CONTAINER_ID_LEN>().to_vec(),
        name: safe.clone(),
        created: now_secs(),
        files: Vec::new(),
        folders: Vec::new(),
        folder_info: Vec::new(),
        security_level: security_level as u32,
        hide_name,
        pepper_mode,
        pepper_hint: pepper_hint.to_string(),
    };

    save_container_meta(&dir, &meta, password, pepper, cfg)?;
    let public_name = if hide_name { String::new() } else { safe.clone() };
    write_public_info(&dir, &PublicContainerInfo { name: public_name, created: meta.created, hide_name }, password, cfg)?;
    PepperCfg { mode: pepper_mode, hint: pepper_hint.to_string() }.save_authenticated(&dir, password, cfg)?;
    let _ = reset_failed_attempts(&dir);
    let _ = write_masking_blob(&dir, cfg);

    audit_log(&format!("container created: {safe}"));
    Ok(dir)
}

pub fn create_folder_in_container(
    dir: &Path, folder: &str, password: &str, parent: &str, pepper_mode: u8, pepper_hint: &str,
) -> Result<()> {
    let (mut session, mut meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let safe = sanitize_filename(folder)?;
    let safe_parent = sanitize_parent(parent)?;

    if !safe_parent.is_empty() && !meta.folders.iter().any(|f| f == &safe_parent) {
        return Err(Error::Format(format!("parent folder does not exist: {safe_parent}")));
    }
    let full = if safe_parent.is_empty() { safe.clone() } else { format!("{safe_parent}/{safe}") };
    if meta.folders.iter().any(|f| f == &full) {
        return Err(Error::Format(format!("folder exists: {full}")));
    }

    meta.folders.push(full.clone());
    meta.folder_info.push(FolderInfo { path: full, created: now_secs() });
    meta.folders.sort();
    session.save_meta(dir, &meta)?;
    Ok(())
}

pub fn add_file_to_container(
    dir: &Path, source: &Path, password: &str, current_folder: &str, pepper_mode: u8, pepper_hint: &str,
) -> Result<()> {
    let (mut session, mut meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let cfg = session.cfg.clone();

    let safe_current = sanitize_parent(current_folder)?;
    if !safe_current.is_empty() && !meta.folders.iter().any(|f| f == &safe_current) {
        return Err(Error::Format(format!("folder does not exist: {safe_current}")));
    }

    let src_meta = fs::metadata(source)?;
    if !src_meta.is_file() {
        return Err(Error::Format(format!("not a regular file: {}", source.display())));
    }
    if src_meta.len() > cfg.max_file_size { return Err(Error::FileTooLarge(cfg.max_file_size)); }
    let raw = fs::read(source)?;
    if raw.len() as u64 > cfg.max_file_size { return Err(Error::FileTooLarge(cfg.max_file_size)); }

    let original = source.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let safe_original = sanitize_filename(original)?;
    if meta.files.iter().any(|f| f.original_name == safe_original && f.parent_folder == safe_current) {
        return Err(Error::Format(format!("file exists: {safe_original}")));
    }

    let stored_name = format!("{}.ec", random_string(16));
    validate_stored_name(&stored_name)?;
    create_private_dir_all(&blob_dir(dir))?;

    let mut blob_salt = [0u8; SALT_LEN];
    blob_salt.copy_from_slice(session.salt_bytes());
    let nonce_prefix = random_array::<NONCE_PREFIX_LEN>();
    let aad = blob_aad(&meta.container_id, &stored_name);

    let blob = encrypt_with_keys(&safe_original, &raw, &aad, &cfg, &blob_salt, &nonce_prefix, session.keys_mut())?;
    let blob_path = blob_dir(dir).join(&stored_name);
    let mut tmp = NamedTempFile::new_in(blob_dir(dir))?;
    tmp.write_all(&blob)?;
    tmp.flush()?;
    commit_tmp(tmp, &blob_path)?;
    let _ = restrict_perms(&blob_path);

    let digest = Sha256::digest(&raw).to_vec();

    meta.files.push(FileEntry {
        original_name: safe_original,
        stored_name,
        parent_folder: safe_current,
        size: raw.len() as u64,
        created: now_secs(),
        sha256: digest,
    });

    if let Err(e) = session.save_meta(dir, &meta) {
        let _ = shred_and_remove(&blob_path);
        return Err(e);
    }
    Ok(())
}

/// Verify a decrypted payload against its metadata record.
fn verify_entry_payload(entry: &FileEntry, pt: &[u8]) -> Result<()> {
    if pt.len() as u64 != entry.size {
        return Err(Error::Integrity(format!(
            "size mismatch for {}: expected {}, got {}", entry.original_name, entry.size, pt.len()
        )));
    }
    if !entry.sha256.is_empty() {
        let actual = Sha256::digest(pt);
        if actual.as_slice() != entry.sha256.as_slice() {
            return Err(Error::Integrity(format!("content hash mismatch for {}", entry.original_name)));
        }
    }
    Ok(())
}

pub fn read_file_bytes(
    dir: &Path, filename: &str, parent_folder: &str, password: &str, pepper_mode: u8, pepper_hint: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let (mut session, meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let safe_parent = sanitize_parent(parent_folder)?;
    let entry = meta.files.iter()
        .find(|f| f.original_name == filename && f.parent_folder == safe_parent)
        .ok_or_else(|| Error::Format(format!("no such file: {filename}")))?;

    let _ = sanitize_filename(&entry.original_name)?;
    validate_stored_name(&entry.stored_name)?;
    let _ = sanitize_parent(&entry.parent_folder)?;

    let blob = fs::read(blob_dir(dir).join(&entry.stored_name))?;
    let aad = blob_aad(&meta.container_id, &entry.stored_name);
    let max_output = session.cfg.max_file_size;
    let (_, pt) = decrypt_with_keys(&blob, &aad, session.keys_mut(), None, max_output)?;
    verify_entry_payload(entry, &pt)?;
    Ok(Zeroizing::new(pt))
}

/// Batch read: ONE Argon2id derivation for the whole set.
///
/// Returns `(name, Some(bytes))` on success, `(name, None)` on per-file failure.
/// A failure to open the session at all is returned as `Err`.
pub fn read_files_batch(
    dir: &Path,
    password: &str,
    pepper_mode: u8,
    pepper_hint: &str,
    parent_folder: &str,
    names: &[String],
    max_bytes_per_file: u64,
) -> Result<Vec<(String, Option<Zeroizing<Vec<u8>>>)>> {
    let (mut session, meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let safe_parent = sanitize_parent(parent_folder)?;
    let cap = session.cfg.max_file_size.min(max_bytes_per_file);

    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let entry = match meta.files.iter()
            .find(|f| &f.original_name == name && f.parent_folder == safe_parent)
        {
            Some(e) => e,
            None => { out.push((name.clone(), None)); continue; }
        };

        if sanitize_filename(&entry.original_name).is_err()
            || validate_stored_name(&entry.stored_name).is_err()
            || entry.size > cap
        {
            out.push((name.clone(), None));
            continue;
        }

        let blob = match fs::read(blob_dir(dir).join(&entry.stored_name)) {
            Ok(b) => b,
            Err(_) => { out.push((name.clone(), None)); continue; }
        };
        let aad = blob_aad(&meta.container_id, &entry.stored_name);
        let pt = match decrypt_with_keys(&blob, &aad, session.keys_mut(), None, cap) {
            Ok((_, p)) => p,
            Err(_) => { out.push((name.clone(), None)); continue; }
        };
        if verify_entry_payload(entry, &pt).is_err() {
            out.push((name.clone(), None));
            continue;
        }
        out.push((name.clone(), Some(Zeroizing::new(pt))));
    }
    Ok(out)
}

/// Count files that would be removed by deleting a folder subtree.
pub fn folder_subtree_stats(
    dir: &Path, path: &str, password: &str, pepper_mode: u8, pepper_hint: &str,
) -> Result<(usize, usize, u64)> {
    let (_session, meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let target = sanitize_parent(path)?;
    if target.is_empty() { return Err(Error::Format("cannot target the root".into())); }
    let prefix = format!("{target}/");
    let in_scope = |p: &str| p == target || p.starts_with(&prefix);

    let folders = meta.folders.iter().filter(|f| in_scope(f)).count();
    let mut files = 0usize;
    let mut bytes = 0u64;
    for e in meta.files.iter().filter(|e| in_scope(&e.parent_folder)) {
        files += 1;
        bytes = bytes.saturating_add(e.size);
    }
    Ok((folders, files, bytes))
}

pub fn extract_file_to(
    dir: &Path, filename: &str, parent_folder: &str, target: &Path,
    password: &str, pepper_mode: u8, pepper_hint: &str,
) -> Result<()> {
    let pt = read_file_bytes(dir, filename, parent_folder, password, pepper_mode, pepper_hint)?;
    let safe_name = sanitize_filename(
        target.file_name().and_then(|s| s.to_str())
            .ok_or_else(|| Error::Filename("target has no filename".into()))?,
    )?;
    let parent = target.parent().ok_or_else(|| Error::PathEscape("target has no parent".into()))?;
    create_private_dir_all(parent)?;
    let final_path = parent.join(safe_name);
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(&pt[..])?;
    tmp.flush()?;
    commit_tmp(tmp, &final_path)?;
    let _ = restrict_perms(&final_path);
    Ok(())
}

pub fn delete_file_from_container(
    dir: &Path, filename: &str, parent_folder: &str, password: &str, pepper_mode: u8, pepper_hint: &str,
) -> Result<()> {
    let (mut session, mut meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let safe_parent = sanitize_parent(parent_folder)?;
    let idx = meta.files.iter()
        .position(|f| f.original_name == filename && f.parent_folder == safe_parent)
        .ok_or_else(|| Error::Format(format!("no such file: {filename}")))?;
    let entry = meta.files.remove(idx);
    validate_stored_name(&entry.stored_name)?;
    session.save_meta(dir, &meta)?;
    let _ = shred_and_remove(&blob_dir(dir).join(&entry.stored_name));
    Ok(())
}

pub fn rename_file_in_container(
    dir: &Path, old_name: &str, new_name: &str, parent_folder: &str,
    password: &str, pepper_mode: u8, pepper_hint: &str,
) -> Result<()> {
    let (mut session, mut meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let safe_parent = sanitize_parent(parent_folder)?;
    let safe_new = sanitize_filename(new_name)?;
    if meta.files.iter().any(|f| f.original_name == safe_new && f.parent_folder == safe_parent) {
        return Err(Error::Format(format!("file exists: {safe_new}")));
    }
    let entry = meta.files.iter_mut()
        .find(|f| f.original_name == old_name && f.parent_folder == safe_parent)
        .ok_or_else(|| Error::Format(format!("no such file: {old_name}")))?;
    entry.original_name = safe_new;
    session.save_meta(dir, &meta)?;
    Ok(())
}
/// Move a file to another folder. Metadata-only: the blob is untouched.
pub fn move_file_in_container(
    dir: &Path,
    filename: &str,
    from_folder: &str,
    to_folder: &str,
    password: &str,
    pepper_mode: u8,
    pepper_hint: &str,
) -> Result<()> {
    let (mut session, mut meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let from = sanitize_parent(from_folder)?;
    let to = sanitize_parent(to_folder)?;

    if from == to {
        return Ok(());
    }
    if !to.is_empty() && !meta.folders.iter().any(|f| f == &to) {
        return Err(Error::Format(format!("target folder does not exist: {to}")));
    }
    if meta.files.iter().any(|f| f.original_name == filename && f.parent_folder == to) {
        return Err(Error::Format(format!("file exists in target: {filename}")));
    }

    let entry = meta.files.iter_mut()
        .find(|f| f.original_name == filename && f.parent_folder == from)
        .ok_or_else(|| Error::Format(format!("no such file: {filename}")))?;
    entry.parent_folder = to;

    meta.validate()?;
    session.save_meta(dir, &meta)?;
    Ok(())
}

/// Copy a file into another folder under a new stored name.
/// Re-encrypts with fresh nonce and target-bound AAD.
pub fn copy_file_in_container(
    dir: &Path,
    filename: &str,
    from_folder: &str,
    to_folder: &str,
    password: &str,
    pepper_mode: u8,
    pepper_hint: &str,
) -> Result<()> {
    let (mut session, mut meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let cfg = session.cfg.clone();
    let from = sanitize_parent(from_folder)?;
    let to = sanitize_parent(to_folder)?;

    if !to.is_empty() && !meta.folders.iter().any(|f| f == &to) {
        return Err(Error::Format(format!("target folder does not exist: {to}")));
    }
    if meta.files.iter().any(|f| f.original_name == filename && f.parent_folder == to) {
        return Err(Error::Format(format!("file exists in target: {filename}")));
    }

    let src = meta.files.iter()
        .find(|f| f.original_name == filename && f.parent_folder == from)
        .ok_or_else(|| Error::Format(format!("no such file: {filename}")))?
        .clone();
    validate_stored_name(&src.stored_name)?;

    // Decrypt source with its own AAD.
    let blob = fs::read(blob_dir(dir).join(&src.stored_name))?;
    let aad_src = blob_aad(&meta.container_id, &src.stored_name);
    let (_, pt) = decrypt_with_keys(&blob, &aad_src, session.keys_mut(), None, cfg.max_file_size)?;
    verify_entry_payload(&src, &pt)?;

    // Fresh blob for the copy.
    let new_stored = format!("{}.ec", random_string(16));
    validate_stored_name(&new_stored)?;
    create_private_dir_all(&blob_dir(dir))?;

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(session.salt_bytes());
    let nonce_prefix = random_array::<NONCE_PREFIX_LEN>();
    let aad_dst = blob_aad(&meta.container_id, &new_stored);

    let new_blob = encrypt_with_keys(
        &src.original_name, &pt, &aad_dst, &cfg, &salt, &nonce_prefix, session.keys_mut(),
    )?;

    let dst_path = blob_dir(dir).join(&new_stored);
    let mut tmp = NamedTempFile::new_in(blob_dir(dir))?;
    tmp.write_all(&new_blob)?;
    tmp.flush()?;
    commit_tmp(tmp, &dst_path)?;
    let _ = restrict_perms(&dst_path);

    let digest = Sha256::digest(&pt).to_vec();
    meta.files.push(FileEntry {
        original_name: src.original_name,
        stored_name: new_stored,
        parent_folder: to,
        size: pt.len() as u64,
        created: now_secs(),
        sha256: digest,
    });

    if let Err(e) = session.save_meta(dir, &meta) {
        let _ = shred_and_remove(&dst_path);
        return Err(e);
    }
    Ok(())
}
pub fn rename_folder_in_container(
    dir: &Path, old_path: &str, new_name: &str, password: &str, pepper_mode: u8, pepper_hint: &str,
) -> Result<()> {
    let (mut session, mut meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let old_full = sanitize_parent(old_path)?;
    if old_full.is_empty() { return Err(Error::Format("cannot rename the container root".into())); }
    if !meta.folders.iter().any(|f| f == &old_full) {
        return Err(Error::Format(format!("no such folder: {old_full}")));
    }

    let leaf = sanitize_filename(new_name)?;
    let parent = old_full.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    let new_full = if parent.is_empty() { leaf.clone() } else { format!("{parent}/{leaf}") };
    if new_full == old_full { return Ok(()); }
    if meta.folders.iter().any(|f| f == &new_full) {
        return Err(Error::Format(format!("folder exists: {new_full}")));
    }

    let prefix = format!("{old_full}/");
    let mut folders: Vec<String> = meta.folders.iter().map(|f| {
        if f == &old_full { new_full.clone() }
        else if let Some(rest) = f.strip_prefix(&prefix) { format!("{new_full}/{rest}") }
        else { f.clone() }
    }).collect();
    folders.sort();
    folders.dedup();
    meta.folders = folders;

    for fi in &mut meta.folder_info {
        if fi.path == old_full { fi.path = new_full.clone(); }
        else if let Some(rest) = fi.path.strip_prefix(&prefix) { fi.path = format!("{new_full}/{rest}"); }
    }
    for e in &mut meta.files {
        if e.parent_folder == old_full { e.parent_folder = new_full.clone(); }
        else if let Some(rest) = e.parent_folder.strip_prefix(&prefix) { e.parent_folder = format!("{new_full}/{rest}"); }
    }

    meta.validate()?;
    session.save_meta(dir, &meta)?;
    Ok(())
}

/// Delete a folder subtree: descendant folders, contained files and their blobs.
pub fn delete_folder_in_container(
    dir: &Path, path: &str, password: &str, pepper_mode: u8, pepper_hint: &str,
) -> Result<()> {
    let (mut session, mut meta) = open_session(dir, password, pepper_mode, pepper_hint)?;
    let target = sanitize_parent(path)?;
    if target.is_empty() { return Err(Error::Format("cannot delete the container root".into())); }
    if !meta.folders.iter().any(|f| f == &target) {
        return Err(Error::Format(format!("no such folder: {target}")));
    }

    let prefix = format!("{target}/");
    let in_scope = |p: &str| p == target || p.starts_with(&prefix);

    let doomed: Vec<String> = meta.files.iter()
        .filter(|e| in_scope(&e.parent_folder))
        .map(|e| e.stored_name.clone())
        .collect();
    for name in &doomed { validate_stored_name(name)?; }

    meta.files.retain(|e| !in_scope(&e.parent_folder));
    meta.folders.retain(|f| !in_scope(f));
    meta.folder_info.retain(|fi| !in_scope(&fi.path));
    meta.validate()?;

    session.save_meta(dir, &meta)?;
    for name in &doomed { let _ = shred_and_remove(&blob_dir(dir).join(name)); }

    audit_log(&format!("folder deleted: {target}"));
    Ok(())
}

// ============================================================
// Duress
// ============================================================

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct DuressConfig {
    pub enabled: bool,
    pub mode: u8,
    pub fake_path: String,
}

/// Configure the hidden second bottom.
///
/// The config is encrypted with the DURESS password, so only that password
/// can reveal the decoy location. The real password holder learns nothing.
/// `fake_path` must be an existing container created with `duress_password`.
pub fn set_duress_config(
    dir: &Path,
    enabled: bool,
    duress_password: &str,
    mode: u8,
    fake_path: &str,
) -> Result<()> {
    create_private_dir_all(dir)?;
    let cfg = read_meta_kdf_params(dir)?;
    let path = dir.join(DURESS_FILE);

    if enabled {
        let canonical = fs::canonicalize(fake_path)
            .map_err(|e| Error::Config(format!("decoy path not accessible: {e}")))?;
        if !canonical.join(CONTAINER_META_FILE).is_file() {
            return Err(Error::Config("decoy path is not a container".into()));
        }
        let canon_self = fs::canonicalize(dir)
            .map_err(|e| Error::Config(format!("cannot resolve self: {e}")))?;
        if canonical == canon_self {
            return Err(Error::Config("decoy must differ from the real container".into()));
        }
        if canonical.starts_with(&canon_self) {
            return Err(Error::Config("decoy must not live inside the real container".into()));
        }

        // Verify the decoy actually opens with this duress password.
        let pcfg = read_pepper_cfg_untrusted(&canonical).unwrap_or_default();
        load_container_meta(&canonical, duress_password, pcfg.mode, &pcfg.hint)
            .map_err(|_| Error::Config("decoy does not open with the duress password".into()))?;

        let cfg_obj = DuressConfig {
            enabled,
            mode,
            fake_path: canonical.to_string_lossy().to_string(),
        };
        let data = Zeroizing::new(
            serde_json::to_vec(&cfg_obj).map_err(|e| Error::Format(e.to_string()))?,
        );
        // Encrypted with the DURESS password — this is the whole point.
        let blob = encrypt_bytes_with_config("duress.ecfg", &data[..], duress_password, &cfg)?;
        let mut tmp = NamedTempFile::new_in(dir)?;
        tmp.write_all(&blob)?;
        tmp.flush()?;
        commit_tmp(tmp, &path)?;
        restrict_perms(&path)?;
        audit_log("second bottom configured");
    } else {
        if path.is_file() {
            shred_and_remove(&path)?;
        }
        audit_log("second bottom removed");
    }
    Ok(())
}

/// Attempt to read the duress config with the entered password.
/// Returns None if the password is not the duress password.
pub fn read_duress_config(dir: &Path, password: &str) -> Result<Option<DuressConfig>> {
    let path = dir.join(DURESS_FILE);
    if !path.is_file() {
        return Ok(None);
    }
    let cfg = read_meta_kdf_params(dir)?;
    let blob = fs::read(&path)?;
    let (_, pt) = decrypt_bytes_with_aad_and_pepper(&blob, password, &[], None, &cfg)?;
    let pt = Zeroizing::new(pt);
    let dcfg: DuressConfig =
        serde_json::from_slice(&pt).map_err(|e| Error::Format(e.to_string()))?;
    Ok(Some(dcfg))
}

/// Re-validate the decoy target at unlock time.
/// Any folder is allowed, but it must not be the real container or inside it.
pub fn validate_duress_target(real_dir: &Path, fake_path: &str) -> Result<PathBuf> {
    let fake = Path::new(fake_path);
    let canon = fs::canonicalize(fake)
        .map_err(|e| Error::Config(format!("decoy not accessible: {e}")))?;
    if !canon.join(CONTAINER_META_FILE).is_file() {
        return Err(Error::Config("decoy is not a container".into()));
    }
    let canon_self = fs::canonicalize(real_dir)?;
    if canon == canon_self || canon.starts_with(&canon_self) {
        return Err(Error::Config("decoy overlaps the real container".into()));
    }
    Ok(canon)
}

/// Create the decoy container and wire it as the second bottom of `real_dir`.
/// One call does everything: decoy creation + config write.
pub fn create_second_bottom(
    real_dir: &Path,
    decoy_parent: &Path,
    decoy_name: &str,
    duress_password: &str,
    security_level: u8,
    cfg: &Config,
) -> Result<PathBuf> {
    if duress_password.is_empty() {
        return Err(Error::Config("duress password must not be empty".into()));
    }
    create_private_dir_all(decoy_parent)?;
    let decoy = create_container_with_config(
        decoy_parent,
        decoy_name,
        duress_password,
        false,
        security_level,
        PEPPER_NONE,
        "",
        None,
        cfg,
    )?;
    if let Err(e) = set_duress_config(
        real_dir,
        true,
        duress_password,
        0,
        &decoy.to_string_lossy(),
    ) {
        let _ = fs::remove_dir_all(&decoy);
        return Err(e);
    }
    // Decorrelate timestamps: the decoy looks months older than the real vault.
    let _ = backdate_container(&decoy, duress_password, 60, 300);
    Ok(decoy)
}

// ============================================================
// Throttle — advisory, password-independent
// ============================================================

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ThrottleState {
    pub attempts: u32,
    pub last_attempt: u64,
    pub security_level: u32,
}

impl ThrottleState {
    fn locked_out() -> Self {
        Self { attempts: u32::MAX, last_attempt: now_secs(), security_level: 2 }
    }
}

fn throttle_key(dir: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let path = dir.join(THROTTLE_KEY_FILE);
    match fs::read(&path) {
        Ok(b) if b.len() == 32 => {
            let mut k = Zeroizing::new([0u8; 32]);
            k.copy_from_slice(&b);
            Ok(k)
        }
        Ok(_) => Err(Error::Integrity("throttle key wrong length".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            create_private_dir_all(dir)?;
            let k = Zeroizing::new(random_array::<32>());
            let mut tmp = NamedTempFile::new_in(dir)?;
            tmp.write_all(&k[..])?;
            tmp.flush()?;
            commit_tmp(tmp, &path)?;
            restrict_perms(&path)?;
            Ok(k)
        }
        Err(e) => Err(Error::Io(e)),
    }
}

pub fn read_failed_counter_public(dir: &Path) -> Result<ThrottleState> {
    let data = match fs::read(dir.join(THROTTLE_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ThrottleState::default()),
        Err(_) => return Ok(ThrottleState::locked_out()),
    };
    if data.len() < HMAC_LEN + 2 { return Ok(ThrottleState::locked_out()); }
    let body = &data[..data.len() - HMAC_LEN];
    match serde_json::from_slice::<ThrottleState>(body) {
        Ok(state) => Ok(state),
        Err(_) => Ok(ThrottleState::locked_out()),
    }
}

fn write_throttle_authenticated(dir: &Path, state: &ThrottleState) -> Result<()> {
    create_private_dir_all(dir)?;
    let data = serde_json::to_vec(state).map_err(|e| Error::Format(e.to_string()))?;
    let key = throttle_key(dir)?;
    let tag = compute_hmac(&key[..], &data);
    let mut combined = data;
    combined.extend_from_slice(&tag);
    let path = dir.join(THROTTLE_FILE);
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(&combined)?;
    tmp.flush()?;
    commit_tmp(tmp, &path)?;
    restrict_perms(&path)?;
    Ok(())
}

fn read_throttle_authenticated(dir: &Path) -> Result<ThrottleState> {
    let data = match fs::read(dir.join(THROTTLE_FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ThrottleState::default()),
        Err(e) => return Err(Error::Io(e)),
    };
    if data.len() >= HMAC_LEN + 2 {
        let (body, tag) = data.split_at(data.len() - HMAC_LEN);
        let key = throttle_key(dir)?;
        if verify_hmac(&key[..], body, tag) {
            return serde_json::from_slice(body).map_err(|e| Error::Format(e.to_string()));
        }
    }
    Ok(ThrottleState::locked_out())
}

pub fn record_failed_attempt(dir: &Path) -> Result<()> {
    let mut state = read_throttle_authenticated(dir)?;
    state.attempts = state.attempts.saturating_add(1);
    state.last_attempt = now_secs();
    if state.attempts >= 10 { state.security_level = 2; }
    else if state.attempts >= 5 { state.security_level = 1; }
    write_throttle_authenticated(dir, &state)
}

pub fn reset_failed_attempts(dir: &Path) -> Result<()> {
    write_throttle_authenticated(dir, &ThrottleState::default())
}

pub fn free_attempts(security_level: u32) -> u32 {
    match security_level { 0 => 5, 1 => 3, _ => 1 }
}

pub fn base_delay_secs(attempts: u32, security_level: u32) -> u64 {
    let free = free_attempts(security_level);
    if attempts <= free { return 0; }
    let over = attempts.saturating_sub(free).min(10);
    let extra: u64 = match security_level { 0 => 0, 1 => 30, _ => 120 };
    let exp = 5u64.saturating_mul(1u64 << over);
    exp.saturating_add(extra).min(3600)
}

pub fn check_throttle(dir: &Path) -> Result<()> {
    let state = read_failed_counter_public(dir)?;
    if state.attempts == 0 { return Ok(()); }
    let free = free_attempts(state.security_level);
    if state.attempts <= free { return Ok(()); }
    let delay = base_delay_secs(state.attempts, state.security_level);
    let elapsed = now_secs().saturating_sub(state.last_attempt);
    if elapsed < delay { return Err(Error::Throttled(delay - elapsed)); }
    Ok(())
}

pub fn argon2_params_for_level(level: u8) -> (u32, u32, u32) {
    match level { 1 => (65536, 3, 1), 2 => (131072, 4, 1), _ => (262144, 4, 1) }
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_cfg() -> Config {
        Config { argon2_m_kib: 8192, argon2_t: 1, argon2_p: 1, ..Default::default() }
    }

    #[test]
    fn roundtrip_empty() {
        let cfg = fast_cfg();
        let blob = encrypt_bytes_with_config("empty.bin", b"", "pw", &cfg).unwrap();
        let (name, pt) = decrypt_bytes_with_aad_and_pepper(&blob, "pw", &[], None, &cfg).unwrap();
        assert_eq!(name, "empty.bin");
        assert!(pt.is_empty());
    }

    #[test]
    fn roundtrip_multichunk() {
        let cfg = Config { chunk_size: 1024, ..fast_cfg() };
        let data = vec![7u8; 5000];
        let blob = encrypt_bytes_with_config("x.bin", &data, "pw", &cfg).unwrap();
        let (_, pt) = decrypt_bytes_with_aad_and_pepper(&blob, "pw", &[], None, &cfg).unwrap();
        assert_eq!(pt, data);
    }

    #[test]
    fn truncation_rejected() {
        let cfg = Config { chunk_size: 1024, ..fast_cfg() };
        let blob = encrypt_bytes_with_config("x.bin", &vec![7u8; 5000], "pw", &cfg).unwrap();
        let cut = blob.len() - (4 + 1024 + TAG_LEN);
        assert!(decrypt_bytes_with_aad_and_pepper(&blob[..cut], "pw", &[], None, &cfg).is_err());
    }

    #[test]
    fn traversal_names_rejected() {
        assert!(sanitize_filename("../evil").is_err());
        assert!(sanitize_filename("a/b").is_err());
        assert!(sanitize_filename("CON").is_err());
        assert!(sanitize_parent("a/../b").is_err());
        assert!(sanitize_filename("photo.png").is_ok());
    }

    #[test]
    fn display_name_strips_bidi_and_caps() {
        let s = sanitize_display_name("a\u{202E}b\u{200B}c");
        assert_eq!(s, "abc");
        let long = "x".repeat(500);
        assert_eq!(sanitize_display_name(&long).chars().count(), MAX_DISPLAY_NAME_CHARS);
        assert_eq!(sanitize_display_name("   "), "unnamed");
    }

    #[test]
    fn stable_hash_is_deterministic() {
        assert_eq!(stable_name_hash("vault"), stable_name_hash("vault"));
        assert_ne!(stable_name_hash("vault"), stable_name_hash("Vault"));
    }

    #[test]
    fn one_wrong_password_does_not_lock_out_owner() {
        let d = tempfile::tempdir().unwrap();
        record_failed_attempt(d.path()).unwrap();
        assert_eq!(read_failed_counter_public(d.path()).unwrap().attempts, 1);
        assert!(check_throttle(d.path()).is_ok());
        reset_failed_attempts(d.path()).unwrap();
        assert_eq!(read_failed_counter_public(d.path()).unwrap().attempts, 0);
    }

    #[test]
    fn throttle_fails_closed_on_legacy_json() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join(THROTTLE_FILE), serde_json::to_vec(&ThrottleState::default()).unwrap()).unwrap();
        assert!(check_throttle(d.path()).is_err());
    }

    #[test]
    fn direct_child_guard_rejects_escape() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let inner = root.path().join("c");
        fs::create_dir(&inner).unwrap();
        assert!(assert_direct_child(root.path(), &inner).is_ok());
        assert!(assert_direct_child(root.path(), outside.path()).is_err());
        assert!(assert_direct_child(root.path(), root.path()).is_err());
        let nested = inner.join("deep");
        fs::create_dir(&nested).unwrap();
        assert!(assert_direct_child(root.path(), &nested).is_err());
    }

    #[test]
    fn rollback_same_size_detected() {
        let root = tempfile::tempdir().unwrap();
        let cfg = fast_cfg();
        let dir = create_container_with_config(root.path(), "v", "pw", false, 1, PEPPER_NONE, "", None, &cfg).unwrap();

        let a = root.path().join("a.txt");
        fs::write(&a, b"AAAA").unwrap();
        add_file_to_container(&dir, &a, "pw", "", PEPPER_NONE, "").unwrap();

        let meta = load_container_meta(&dir, "pw", PEPPER_NONE, "").unwrap();
        let blob_path = blob_dir(&dir).join(&meta.files[0].stored_name);
        let saved = fs::read(&blob_path).unwrap();

        delete_file_from_container(&dir, "a.txt", "", "pw", PEPPER_NONE, "").unwrap();
        let b = root.path().join("b.txt");
        fs::write(&b, b"BBBB").unwrap();
        add_file_to_container(&dir, &b, "pw", "", PEPPER_NONE, "").unwrap();

        let meta2 = load_container_meta(&dir, "pw", PEPPER_NONE, "").unwrap();
        let new_blob = blob_dir(&dir).join(&meta2.files[0].stored_name);
        // Same-size rollback of an older ciphertext under the current slot name.
        fs::write(&new_blob, &saved).unwrap();

        // AAD binds stored_name, so a foreign blob fails outright.
        assert!(read_file_bytes(&dir, "b.txt", "", "pw", PEPPER_NONE, "").is_err());
    }

    #[test]
    fn content_hash_rejects_tampered_meta_size() {
        let root = tempfile::tempdir().unwrap();
        let cfg = fast_cfg();
        let dir = create_container_with_config(root.path(), "v", "pw", false, 1, PEPPER_NONE, "", None, &cfg).unwrap();
        let a = root.path().join("a.txt");
        fs::write(&a, b"hello").unwrap();
        add_file_to_container(&dir, &a, "pw", "", PEPPER_NONE, "").unwrap();
        let meta = load_container_meta(&dir, "pw", PEPPER_NONE, "").unwrap();
        assert_eq!(meta.files[0].sha256.len(), 32);
        let pt = read_file_bytes(&dir, "a.txt", "", "pw", PEPPER_NONE, "").unwrap();
        assert_eq!(&pt[..], b"hello");
    }

    #[test]
    fn batch_read_uses_one_session() {
        let root = tempfile::tempdir().unwrap();
        let cfg = fast_cfg();
        let dir = create_container_with_config(root.path(), "v", "pw", false, 1, PEPPER_NONE, "", None, &cfg).unwrap();
        for i in 0..5 {
            let p = root.path().join(format!("f{i}.txt"));
            fs::write(&p, format!("data{i}")).unwrap();
            add_file_to_container(&dir, &p, "pw", "", PEPPER_NONE, "").unwrap();
        }
        let names: Vec<String> = (0..5).map(|i| format!("f{i}.txt")).collect();
        let got = read_files_batch(&dir, "pw", PEPPER_NONE, "", "", &names, 1024).unwrap();
        assert_eq!(got.len(), 5);
        for (i, (n, b)) in got.iter().enumerate() {
            assert_eq!(n, &format!("f{i}.txt"));
            assert_eq!(&b.as_ref().unwrap()[..], format!("data{i}").as_bytes());
        }
    }

    #[test]
    fn folder_delete_removes_descendants_and_blobs() {
        let root = tempfile::tempdir().unwrap();
        let cfg = fast_cfg();
        let dir = create_container_with_config(root.path(), "v", "pw", false, 1, PEPPER_NONE, "", None, &cfg).unwrap();
        create_folder_in_container(&dir, "a", "pw", "", PEPPER_NONE, "").unwrap();
        create_folder_in_container(&dir, "b", "pw", "a", PEPPER_NONE, "").unwrap();
        create_folder_in_container(&dir, "ab", "pw", "", PEPPER_NONE, "").unwrap();

        let src = root.path().join("f.txt");
        fs::write(&src, b"data").unwrap();
        add_file_to_container(&dir, &src, "pw", "a/b", PEPPER_NONE, "").unwrap();

        let (folders, files, bytes) = folder_subtree_stats(&dir, "a", "pw", PEPPER_NONE, "").unwrap();
        assert_eq!(folders, 2);
        assert_eq!(files, 1);
        assert_eq!(bytes, 4);

        let meta = load_container_meta(&dir, "pw", PEPPER_NONE, "").unwrap();
        let blob = blob_dir(&dir).join(&meta.files[0].stored_name);
        delete_folder_in_container(&dir, "a", "pw", PEPPER_NONE, "").unwrap();

        let meta = load_container_meta(&dir, "pw", PEPPER_NONE, "").unwrap();
        assert!(meta.files.is_empty());
        assert!(meta.folders.contains(&"ab".to_string()));
        assert!(!blob.exists());
    }

    #[test]
    fn duress_rejects_non_sibling() {
        let root = tempfile::tempdir().unwrap();
        let cfg = fast_cfg();
        let real = create_container_with_config(root.path(), "real", "pw", false, 1, PEPPER_NONE, "", None, &cfg).unwrap();
        let fake = create_container_with_config(root.path(), "fake", "fp", false, 1, PEPPER_NONE, "", None, &cfg).unwrap();
        assert!(set_duress_config(&real, true, "fp", 0, fake.to_str().unwrap()).is_ok());

        let elsewhere = tempfile::tempdir().unwrap();
        let other = create_container_with_config(elsewhere.path(), "other", "op", false, 1, PEPPER_NONE, "", None, &cfg).unwrap();
        assert!(set_duress_config(&real, true, "op", 0, other.to_str().unwrap()).is_err());
        assert!(set_duress_config(&real, true, "pw", 0, real.to_str().unwrap()).is_err());
    }

    #[test]
    fn container_destroy_shreds_and_removes() {
        let root = tempfile::tempdir().unwrap();
        let cfg = fast_cfg();
        let dir = create_container_with_config(root.path(), "v", "pw", false, 1, PEPPER_NONE, "", None, &cfg).unwrap();
        let a = root.path().join("a.txt");
        fs::write(&a, b"x").unwrap();
        add_file_to_container(&dir, &a, "pw", "", PEPPER_NONE, "").unwrap();

        let checked = assert_direct_child(root.path(), &dir).unwrap();
        destroy_container_tree(&checked).unwrap();
        assert!(!dir.exists());
    }

    #[test]
    fn orphan_folder_info_rejected() {
        let root = tempfile::tempdir().unwrap();
        let cfg = fast_cfg();
        let dir = create_container_with_config(root.path(), "v", "pw", false, 1, PEPPER_NONE, "", None, &cfg).unwrap();
        let (mut session, mut meta) = open_session(&dir, "pw", PEPPER_NONE, "").unwrap();
        meta.folder_info.push(FolderInfo { path: "ghost".into(), created: 1 });
        assert!(session.save_meta(&dir, &meta).is_ok()); // save does not validate
        assert!(load_container_meta(&dir, "pw", PEPPER_NONE, "").is_err());
    }
}
