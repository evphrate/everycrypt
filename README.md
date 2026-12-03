# EveryCrypt Reborn

graph LR
    Password --> Argon2id[Argon2id<br/>Configurable Level]
    Pepper --> Argon2id
    Argon2id --> MasterKey[Master Key]
    MasterKey --> HKDF[HKDF-SHA256]
    
    HKDF --> EncKey[Encryption Key]
    HKDF --> MapKey[Metadata Key]
    HKDF --> AuthKey[HMAC Key for Throttle]
    
    EncKey --> XChaCha20[XChaCha20-Poly1305]
    FileData --> Chunking[Chunked Processing]
    Chunking --> AAD[AAD: ContainerID + StoredName]
    AAD --> XChaCha20 --> EncryptedBlob
    
    MapKey --> EncryptMeta[Encrypt Meta + SHA256 Hashes]
    FileList --> EncryptMeta --> MetaCrypt
