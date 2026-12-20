# EveryCrypt Reborn
<img width="4239" height="999" alt="shield_999dp_E3E3E3_FILL0_wght300_GRAD200_opsz48" src="https://github.com/user-attachments/assets/5de010f6-eecc-4b95-b21b-ac18bdb5a433" />

### Free independent open source file encryptor in the Rust language on XChaCha20-Poly1305 and Argon2id and interface on Slint.
### The application does not use the Internet. It does not connect to any servers and never transmits anything about you and cannot do this architecturally.
Feel free to copy files, distribute, fork, review the code, but always keep the code open source and do not sell it.

Fork of an earlier development in Python. Rewritten from scratch, preserving the original idea of ​​containerization.

Download for
<a href="https://github.com/evphrate/everycrypt/releases/download/v1.0.0/everycrypt-linux-v1.0.0-x86-64.elf" target="_blank" rel="noopener noreferrer">
  <button type="button">GNU/Linux</button>
</a>
<a href="https://github.com/evphrate/everycrypt/releases/download/v1.0.0/everycrypt-windows-v1.0.0-x86-64.exe" target="_blank" rel="noopener noreferrer">
  <button type="button">Windows</button>
</a>



<a href="https://commons.wikimedia.org/wiki/File:ChaCha20-Poly1305_Encryption.svg" title="Morz25, CC BY-SA 4.0, via Wikimedia Commons"><img width="600" height="456" src="https://thumb.wikimedia.org/wikipedia/commons/thumb/5/55/ChaCha20-Poly1305_Encryption.svg/960px-ChaCha20-Poly1305_Encryption.svg.png?utm_source=commons.wikimedia.org&amp;utm_campaign=index&amp;utm_content=thumbnail" srcset="https://thumb.wikimedia.org/wikipedia/commons/thumb/5/55/ChaCha20-Poly1305_Encryption.svg/330px-ChaCha20-Poly1305_Encryption.svg.png?utm_source=commons.wikimedia.org&amp;utm_campaign=index&amp;utm_content=thumbnail 330w, https://thumb.wikimedia.org/wikipedia/commons/thumb/5/55/ChaCha20-Poly1305_Encryption.svg/500px-ChaCha20-Poly1305_Encryption.svg.png?utm_source=commons.wikimedia.org&amp;utm_campaign=index&amp;utm_content=thumbnail 500w, https://thumb.wikimedia.org/wikipedia/commons/thumb/5/55/ChaCha20-Poly1305_Encryption.svg/960px-ChaCha20-Poly1305_Encryption.svg.png?utm_source=commons.wikimedia.org&amp;utm_campaign=index&amp;utm_content=thumbnail 960w, https://thumb.wikimedia.org/wikipedia/commons/thumb/5/55/ChaCha20-Poly1305_Encryption.svg/1280px-ChaCha20-Poly1305_Encryption.svg.png?utm_source=commons.wikimedia.org&amp;utm_campaign=index&amp;utm_content=thumbnail 1280w, https://thumb.wikimedia.org/wikipedia/commons/thumb/5/55/ChaCha20-Poly1305_Encryption.svg/3840px-ChaCha20-Poly1305_Encryption.svg.png?utm_source=commons.wikimedia.org&amp;utm_campaign=index&amp;utm_content=thumbnail 3840w" sizes="auto" loading="lazy" alt="ChaCha20-Poly1305 Encryption"></a>

## Libraries used:

### Cryptography
* **[argon2](https://crates.io/crates/argon2)** – Robust key derivation function (Argon2id) with configurable security levels to resist brute-force attacks.
* **[chacha20poly1305](https://crates.io/crates/chacha20poly1305)** – High-speed authenticated encryption using XChaCha20-Poly1305 with extended nonces for enhanced safety.
* **[hkdf](https://crates.io/crates/hkdf)** – HMAC-based Key Derivation Function for secure key expansion and separation.
* **[rand](https://crates.io/crates/rand)** – Cryptographically secure random number generation for salts, nonces, and unique identifiers.

### Integrity & Memory Safety
* **[zeroize](https://crates.io/crates/zeroize)** – Guarantees secure clearing of sensitive data (keys, passwords) from memory immediately after use.
* **[sha2](https://crates.io/crates/sha2)** – SHA-256 hashing for strict file content verification and rollback protection.
* **[hmac](https://crates.io/crates/hmac)** – Message authentication codes to protect internal state files (like throttle counters) from tampering.
* **[memsafe](https://crates.io/crates/memsafe)** – Additional utilities for safe memory handling and preventing data leaks.

### Interface
* **[slint](https://crates.io/crates/slint)** – A declarative GUI toolkit used to build the native, responsive user interface without web technologies.
* **[material-icons](https://crates.io/crates/material-icons)** – Integration of Material Design icons for a modern and intuitive visual experience.

### System operations
* **[rfd](https://crates.io/crates/rfd)** – Rust File Dialogs for secure, native system file picking across Windows, macOS, and Linux.
* **[tempfile](https://crates.io/crates/tempfile)** – Secure temporary file management for atomic writes and safe data processing.
* **[path-security](https://crates.io/crates/path-security)** – Specialized validation to prevent path traversal attacks and ensure filesystem safety.
* **[filetime](https://crates.io/crates/filetime)** – Precise manipulation of file timestamps for metadata consistency and duress mode decorrelation.
* **[keyring](https://crates.io/crates/keyring)** – Integrates with OS-native credential storage (Windows Credential Manager, macOS Keychain) for secure secret management.

### Others
* **[image](https://crates.io/crates/image)** – Efficient processing and thumbnail generation for image previews within the encrypted vault.
* **[chrono](https://crates.io/crates/chrono)** – Precise date and time handling for file metadata, audit logs, and session management.
* **[serde](https://crates.io/crates/serde)** & **[serde_json](https://crates.io/crates/serde_json)** – High-performance serialization framework for handling container metadata and configuration.
* **[unicode-normalization](https://crates.io/crates/unicode-normalization)** – Ensures consistent filename handling and prevents Unicode-based obfuscation attacks.
* **[thiserror](https://crates.io/crates/thiserror)** – Provides clear, typed error handling for better debugging and reliability.

## Install
Self-compilation allows you to compile a file directly on your system, regardless of releases.
# Linux 
```
curl -fsSL https://raw.githubusercontent.com/evphrate/everycrypt/main/install/linux.sh | bash
```
# Windows
```
iwr -useb https://raw.githubusercontent.com/evphrate/everycrypt/main/install/windows.ps1 | iex
```
or from releases.

## FAQ

### Is it safe to store my files here?
EveryCrypt uses XChaCha20-Poly1305 for encryption and Argon2id for key derivation, which are considered secure by modern standards. However, no software is unhackable. For maximum safety:
- Keep your OS updated and free of malware.
- Use a strong, unique password (16+ characters).
- Maintain offline backups of critical data.
- Understand that if you lose your password, data recovery is mathematically impossible.

### Can I recover my password if I forget it?
**No.** EveryCrypt does not store passwords or send them anywhere. The encryption keys are derived solely from your password using Argon2id. If the password is lost, the data is permanently inaccessible. There is no "backdoor" or "reset" mechanism.

### Can I use this with cloud storage (Dropbox, Google Drive, etc.)?
Not recommended. EveryCrypt creates a single monolithic container file. Cloud sync services may corrupt large binary files during partial uploads or fail to detect changes efficiently.

### What happens if the container gets corrupted?
The container format includes integrity checks (HMAC + Poly1305 tags) for every chunk. If corruption occurs, decryption will fail safely without exposing partial plaintext. Always keep backups; encrypted containers have zero redundancy.

### Does it support multi-user access?
No. EveryCrypt is designed as a personal vault. Sharing requires sharing the password, which compromises security. For team collaboration, use dedicated secret management or shared encrypted volumes with proper access controls.

### Why Rust instead of Python/C++?
Rust provides memory safety guarantees at compile time, preventing entire classes of vulnerabilities (buffer overflows, use-after-free) common in C/C++. Unlike Python, it has no garbage collector pauses and compiles to native code for better performance. The rewrite preserves the original design while eliminating runtime risks.

### What is the "Duress Mode"?
Duress mode allows creating a hidden decoy container accessible via a different password. When coerced, you can reveal the decoy password, which opens a plausible but less sensitive vault. The real container remains undetectable. See [THREAT_MODEL.md](/THREAT_MODEL.md) for detailed usage scenarios.


# Screenshots
<img width="1040" height="539" src="https://github.com/user-attachments/assets/dd3008c3-0c88-4fc5-a5d7-1897eb16888e" />
<img width="1239" height="860" src="https://github.com/user-attachments/assets/74a3143c-9706-431c-a1f3-f870a7d79889" />
