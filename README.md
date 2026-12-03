# EveryCrypt Reborn

Free independent open source file encryptor in the Rust language on XChaCha20-Poly1305 and Argon2id and interface on Slint.

### Encryption libraries used:

* **[argon2](https://crates.io/crates/argon2)** – Robust key derivation function (Argon2id) with configurable security levels to resist brute-force attacks.
* **[chacha20poly1305](https://crates.io/crates/chacha20poly1305)** – High-speed authenticated encryption using XChaCha20-Poly1305 with extended nonces for enhanced safety.
* **[zeroize](https://crates.io/crates/zeroize)** – Guarantees secure clearing of sensitive data (keys, passwords) from memory immediately after use.
* **[hkdf](https://crates.io/crates/hkdf)** & **[sha2](https://crates.io/crates/sha2)** – HMAC-based Key Derivation Function and SHA-256 hashing for strict data integrity verification and key expansion.
* **[hmac](https://crates.io/crates/hmac)** – Provides message authentication codes to protect internal state files (like throttle counters) from tampering.
* **[slint](https://crates.io/crates/slint)** – A declarative GUI toolkit used to build the native, responsive user interface without web technologies.
* **[rfd](https://crates.io/crates/rfd)** – Rust File Dialogs for secure, native system file picking across Windows, macOS, and Linux.
* **[keyring](https://crates.io/crates/keyring)** – Integrates with OS-native credential storage (Windows Credential Manager, macOS Keychain) for secure secret management.
