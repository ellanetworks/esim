---
description: System requirements for running Ella eIM.
---

# System Requirements

Ella eIM runs on any Linux distribution, on amd64 and arm64.

| Requirement | Value |
|-------------|-------|
| **Operating System** | Linux |
| **CPU** | amd64 or arm64 |

## Kubernetes

| Requirement | Value |
|-------------|-------|
| **Kubernetes** | 1.30 or later |
| **Pod Security** | `restricted` |
| **Storage** | A default StorageClass with `ReadWriteOnce` volumes |

## HSMs

Ella eIM should work with most PKCS#11 HSMs. The keys need these PKCS#11 mechanisms:

| Key | Key type | Mechanisms |
|-----|----------|------------|
| **Encryption key**, `aes-gcm` | AES-256 | `CKM_AES_GCM` |
| **Encryption key**, `rsa-oaep` | RSA, 3072 bits or more | `CKM_RSA_PKCS_OAEP` with SHA-256 |
| **eIM signing key** | EC P-256 | `CKM_ECDSA` |
