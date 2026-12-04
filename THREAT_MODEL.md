# Threat Model

This document describes the security assumptions, attacker capabilities, and known limitations of EveryCrypt. Understanding this model is essential for using the tool safely.

## 1. Assets Protected
- **File Contents**: Confidentiality of data stored inside containers.
- **Metadata**: File names, sizes, timestamps, and directory structure within containers.
- **Container Integrity**: Detection of tampering or corruption.
- **Plausible Deniability**: Existence of a hidden decoy container (Duress Mode).

## 2. Assumptions & Trust Boundaries

### Trusted Components
- **Cryptography**: XChaCha20-Poly1305 AEAD, Argon2id KDF, HKDF-SHA256 are implemented correctly by upstream Rust crates (`chacha20poly1305`, `argon2`).
- **Operating System**: The OS kernel, filesystem drivers, and hardware RNG (`OsRng`) are not compromised.
- **User Behavior**: Passwords are strong (>16 chars), unique, and never reused. Users do not store passwords in plaintext files or insecure managers.

### Untrusted / Adversarial Inputs
- **Container Files**: Treated as untrusted until HMAC verification passes. Malformed headers must not cause crashes or memory safety violations.
- **Filenames**: All user-supplied filenames are sanitized (NFKC normalization, path traversal prevention, reserved name blocking) before any filesystem operation.
- **Public Metadata**: `public.ecpub` is read *without* MAC verification for display purposes only. It must never be used to construct filesystem paths or make security decisions.

## 3. Attacker Capabilities

### Defended Against ✅
- **Offline Brute-Force**: Argon2id with configurable memory/time cost makes password guessing computationally expensive.
- **Tampering**: HMAC on header + Poly1305 tags on chunks detect any modification. Content SHA256 binds metadata to plaintext (anti-rollback).
- **Nonce Reuse**: Extended nonces (XChaCha20) + per-chunk counter prevent catastrophic key reuse even if nonces overlap.
- **Path Traversal**: Strict validation prevents `../`, null bytes, bidi characters, and reserved Windows names from escaping the container sandbox.
- **Memory Forensics**: Keys/passwords are zeroized after use; sensitive buffers locked via `memsafe`.
- **Coercion**: Duress mode provides a cryptographically indistinguishable decoy container accessible via a separate password.

### NOT Defended Against ❌
- **Compromised Host**: If the OS has malware/keyloggers/screen recorders, all bets are off. EveryCrypt cannot protect against runtime compromise.
- **Physical Access + Cold Boot**: RAM contents may be recoverable shortly after power-off despite zeroization efforts.
- **SSD Wear-Leveling**: `shred_and_remove` overwrites logical blocks but cannot guarantee physical erasure on SSDs/NVMe due to wear leveling and over-provisioning.
- **Side-Channel Attacks**: No constant-time guarantees for all operations; timing/cache attacks are theoretically possible.
- **GUI Leaks**: Slint framework may cache password input in text buffers or accessibility APIs outside our control.
- **Throttle Bypass**: Advisory throttle relies on local state files; deleting `throttle.key` resets attempt counters. Real protection comes solely from Argon2id cost.

## 4. Known Limitations

| Component | Limitation | Mitigation |
|-----------|------------|------------|
| **Windows Permissions** | ACL enforcement is best-effort; no core-dump exclusion | Use full-disk encryption as base layer |
| **Secure Delete** | Not reliable on modern flash storage | Assume deleted data persists physically |
| **Cloud Sync** | Monolithic container = poor sync efficiency | Use Cryptomator for cloud scenarios |
| **Password Recovery** | Mathematically impossible | Maintain offline backup of password |
| **Multi-User** | Single-password design | Do not share containers; use separate vaults |

## 5. Security Recommendations

1. **Layered Defense**: Always use EveryCrypt *on top of* full-disk encryption (BitLocker/LUKS/FileVault). Never rely on it as sole protection.
2. **Backup Strategy**: Maintain encrypted backups of containers + separate secure storage of passwords. Container corruption = total data loss.
3. **Update Discipline**: Keep EveryCrypt updated; crypto libraries receive critical patches regularly.
4. **Air-Gap Critical Data**: For highest sensitivity, use EveryCrypt only on isolated systems without network connectivity.
5. **Verify Builds**: Always rebuild from source or verify GPG/Cosign signatures before trusting release binaries.

## 6. Reporting Vulnerabilities

See [SECURITY.md](SECURITY.md) for responsible disclosure procedures. We treat all reports confidentially and respond within 72 hours.
