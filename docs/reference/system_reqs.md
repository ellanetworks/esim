---
description: System requirements for running Ella SM-DP+.
---

# System Requirements

Ella SM-DP+ runs on any Linux distribution, on amd64 and arm64.

| Requirement | Value |
|-------------|-------|
| **Operating System** | Linux |
| **CPU** | 2 cores, amd64 or arm64 |
| **Memory** | 4 GB RAM |
| **Disk** | 10 GB |

## Kubernetes

Ella SM-DP+ should work on most Kubernetes distributions. It has been validated on **kind**.

| Requirement | Value |
|-------------|-------|
| **Kubernetes** | 1.30 or later |
| **Pod Security** | `restricted` |
| **Storage** | A default StorageClass with `ReadWriteOnce` volumes |

## HSMs

Ella SM-DP+ should work with most PKCS#11 HSMs for the encryption key. It has been validated on:

| HSM | Mode | Encryption key | Profile binding key |
|-----|------|----------------|---------------------|
| **Thales Luna Cloud HSM** | FIPS | `aes-gcm`, `rsa-oaep` | — |
| **Thales Luna Cloud HSM** | Non-FIPS | `aes-gcm`, `rsa-oaep` | Session keys on the HSM |
| **YubiHSM 2** | — | `rsa-oaep` | — |
| **SoftHSM** | — | `aes-gcm` | Session keys in memory |

The profile binding key needs one of these sets of PKCS#11 mechanisms:

- Session keys on the HSM: `CKM_EC_KEY_PAIR_GEN`, `CKM_ECDH1_DERIVE` with `CKD_SHA256_KDF`, `CKM_AES_KEY_GEN`, `CKM_AES_ECB` key wrapping and unwrapping, `CKM_AES_CBC` and `CKM_AES_CMAC`.
- Session keys in memory: `CKM_EC_KEY_PAIR_GEN` and `CKM_ECDH1_DERIVE` with `CKD_NULL`.
