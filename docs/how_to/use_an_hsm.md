---
description: Step-by-step instructions to keep the encryption key of Ella eSIM on a hardware security module.
---

# Use an HSM

This guide keeps the [encryption key](../explanation/encryption_at_rest.md) on a hardware security module (HSM), on a new installation. It uses a YubiHSM 2.

## Prerequisites

- Ella eSIM installed from the binary, with Docker or on Kubernetes, and never started. The snap cannot load an HSM's library.
- The HSM's PKCS#11 library installed.
- An RSA 3072 key labelled `ella-esim` on the HSM.

## 1. Store the HSM PIN

Store the HSM's PIN in a file that Ella eSIM can read:

```shell
echo -n '0001password' | sudo install -D -m 0600 /dev/stdin /etc/ella-esim/hsm.pin
```

Replace `0001password` with your PIN.

## 2. Configure Ella eSIM to use the HSM

Add the `encryption` block to `esim.yaml`:

```yaml
encryption:
  key:
    type: pkcs11
    pkcs11:
      library: /usr/lib/x86_64-linux-gnu/pkcs11/yubihsm_pkcs11.so
      token_label: YubiHSM
      pin_file: /etc/ella-esim/hsm.pin
      key_label: ella-esim
      mechanism: rsa-oaep
```

## 3. Configure the HSM's library

Configure the library as its vendor documents. For a YubiHSM 2 on USB:

```shell
echo "connector = yhusb://" | sudo tee /etc/ella-esim/yubihsm_pkcs11.conf
```

Start Ella eSIM with `YUBIHSM_PKCS11_CONF=/etc/ella-esim/yubihsm_pkcs11.conf` in its environment.

## 4. Verify

Ella eSIM logs `encryption keys unlocked`, with the HSM key in `key`, such as `ella-esim/eb17800de3a5eb9f`.
