---
description: Step-by-step instructions to keep the encryption key and the signing key of Ella eIM on a hardware security module.
---

# Use an HSM

This guide keeps the [encryption key](../explanation/encryption_at_rest.md) and the eIM signing key, SK.EIM.ECDSA, on a hardware security module (HSM). It uses a Thales Luna HSM. See [HSMs](../reference/system_reqs.md#hsms).

## Prerequisites

- Ella eIM installed from the binary, with Docker or on Kubernetes, never started, and with no device onboarded.
- A Thales Luna HSM:
    - A partition labelled `ella-eim`, without FIPS restrictions.
    - The Luna client installed and configured for the partition.
    - An RSA 3072 key labelled `ella-eim` on the partition.
    - An EC P-256 key labelled `ella-eim-signing` on the partition, that can sign with `CKM_ECDSA`.

## 1. Store the HSM PIN

Store the partition's Crypto Officer password in a file that Ella eIM can read:

```shell
echo -n 'password' | sudo install -D -m 0600 /dev/stdin /etc/ella-eim/hsm.pin
```

Replace `password` with your password.

## 2. Configure Ella eIM to use the HSM

Add the `encryption` block to `eim.yaml`:

```yaml
encryption:
  key:
    type: pkcs11
    pkcs11:
      library: /usr/safenet/lunaclient/lib/libCryptoki2_64.so
      token_label: ella-eim
      pin_file: /etc/ella-eim/hsm.pin
      key_label: ella-eim
      mechanism: rsa-oaep
```

## 3. Configure the signing key

Set `signing` in `eim.yaml`:

```yaml
signing:
  type: pkcs11
  pkcs11:
    library: /usr/safenet/lunaclient/lib/libCryptoki2_64.so
    token_label: ella-eim
    pin_file: /etc/ella-eim/hsm.pin
    key_label: ella-eim-signing
```

## 4. Verify

Ella eIM logs `encryption keys unlocked`, with the HSM key in `key`, such as `ella-eim/eb17800de3a5eb9f`, then `eim started`.

Ella eIM also logs the audit event `load_key` with `eIM signing key loaded from PKCS#11 token "ella-eim", key "ella-eim-signing"`.
