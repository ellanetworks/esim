---
description: Step-by-step instructions to keep the encryption key and the profile binding key of Ella SM-DP+ on a hardware security module.
---

# Use an HSM

This guide keeps the [encryption key](../explanation/encryption_at_rest.md) and the profile binding key, SK.DPpb.ECDSA, on a hardware security module (HSM). It uses a Thales Luna HSM. See the [validated HSMs](../reference/system_reqs.md#hsms).

## Prerequisites

- Ella SM-DP+ installed from the binary, with Docker or on Kubernetes, and never started.
- A Thales Luna HSM:
    - A partition labelled `ella-esim`, without FIPS restrictions.
    - The Luna client installed and configured for the partition.
    - An RSA 3072 key labelled `ella-esim` on the partition.
    - An EC P-256 key labelled `ella-esim-dppb` on the partition, that can sign with `CKM_ECDSA`.

## 1. Store the HSM PIN

Store the partition's Crypto Officer password in a file that Ella SM-DP+ can read:

```shell
echo -n 'password' | sudo install -D -m 0600 /dev/stdin /etc/ella-esim/hsm.pin
```

Replace `password` with your password.

## 2. Configure Ella SM-DP+ to use the HSM

Add the `encryption` block to `smdpp.yaml`:

```yaml
encryption:
  key:
    type: pkcs11
    pkcs11:
      library: /usr/safenet/lunaclient/lib/libCryptoki2_64.so
      token_label: ella-esim
      pin_file: /etc/ella-esim/hsm.pin
      key_label: ella-esim
      mechanism: rsa-oaep
```

## 3. Configure the profile binding key

Export the public key of `ella-esim-dppb` with the Luna client's tools, as PEM, then have CERT.DPpb.ECDSA issued for it to `/etc/ella-esim/dppb.pem`.

Set `signing.dppb` in `smdpp.yaml`:

```yaml
signing:
  dppb:
    type: pkcs11
    pkcs11:
      library: /usr/safenet/lunaclient/lib/libCryptoki2_64.so
      token_label: ella-esim
      pin_file: /etc/ella-esim/hsm.pin
      key_label: ella-esim-dppb
    certificate: /etc/ella-esim/dppb.pem
```

## 4. Verify

Ella SM-DP+ logs `encryption keys unlocked`, with the HSM key in `key`, such as `ella-esim/eb17800de3a5eb9f`, then `smdpp started`.

Ella SM-DP+ also logs `SK.DPpb key agreement on the HSM`, with `session_keys` set to `hsm`.
