---
description: Reference of the configuration file of Ella SM-DP+.
---

# Configuration File

Ella SM-DP+ is configured using a YAML file. Start Ella SM-DP+ with the `--config` flag to specify its path. Unknown keys are rejected. Changes take effect on restart.

## Parameters

- `logging` (object, optional): The logging configuration.
    - `level` (string, optional): The log level: `debug`, `info`, `warn`, or `error`. Default `info`.
- `db` (object): The database configuration.
    - `path` (string): The path to the SQLite database file. Created if absent.
- `api` (object, optional): The HTTP API and UI.
    - `address` (string, optional): The IP address to listen on. Default `0.0.0.0`.
    - `port` (int, optional): The TCP port to listen on. Default `5040`.
    - `tls` (object, optional): Serve over HTTPS. Default: plain HTTP.
        - `cert` (string): The path to the PEM certificate chain, the server's certificate first.
        - `key` (string): The path to the PEM private key.
- `encryption` (object, optional): The encryption of secrets in the database.
    - `key` (object, optional): The root key.
        - `type` (string, optional): The kind of root key: `file`, or `pkcs11` for a key on an HSM. Default `file`.
        - `file` (object, optional): The root key file.
            - `path` (string, optional): The path to the key file: one line of base64, of at least 32 bytes. Created when absent. Default `encryption.key` in the database's directory.
        - `pkcs11` (object): With `type: pkcs11`. The key is on an HSM. Not available on the snap.
            - `library` (string): The absolute path to the HSM's PKCS#11 library.
            - `token_label` (string): The label of the token. Either `token_label` or `slot` must be set.
            - `slot` (int): The slot number. Either `token_label` or `slot` must be set.
            - `pin_file` (string): The path to a file holding the user PIN.
            - `key_label` (string): The label of the key.
            - `mechanism` (string): `aes-gcm`, for an AES-256 key with a check value, or `rsa-oaep`, for an RSA key of 3072 bits or more, with SHA-256. See the [validated HSMs](system_reqs.md#hsms).
    - `previous_key` (object, optional): The key being replaced, while [changing the encryption key](../how_to/change_the_encryption_key.md), or the key of a backup to restore. Same fields as `key`.
- `smdp` (object, optional): The SM-DP+ identity. Needed to create download orders.
    - `address` (string): The SM-DP+ fully qualified domain name, with an optional port.
    - `ci_certificates` (list of strings): The paths to the PEM or DER certificates of the trusted certificate issuers (CI).
    - `crl_files` (list of strings, optional): The paths to CRL files. Default: CRLs are downloaded.
- `signing` (object, optional): The SM-DP+ signing credentials. Needed by `es9plus`.
    - `dpauth` (object): The authentication credential, CERT.DPauth.ECDSA and SK.DPauth.ECDSA.
        - `type` (string, optional): The kind of private key: `file`. Default `file`.
        - `file` (object): The private key file.
            - `path` (string): The path to the PEM private key.
        - `certificate` (string): The path to the PEM or DER certificate.
    - `dppb` (object): The profile binding credential, CERT.DPpb.ECDSA and SK.DPpb.ECDSA.
        - `type` (string, optional): The kind of private key: `file`, or `pkcs11` for a key on an HSM. Default `file`.
        - `file` (object): With `type: file`. The private key file.
            - `path` (string): The path to the PEM private key.
        - `pkcs11` (object): With `type: pkcs11`. The EC P-256 key is on an HSM. Not available on the snap. Same fields as `encryption.key.pkcs11`, without `mechanism`.
        - `certificate` (string): The path to the PEM or DER certificate.
- `es9plus` (object, optional): The ES9+ interface that LPAs connect to.
    - `address` (string, optional): The IP address to listen on. Default `0.0.0.0`.
    - `port` (int, optional): The TCP port to listen on. Default `443`.
    - `tls` (object): CERT.DP.TLS.
        - `cert` (string): The path to the PEM certificate chain.
        - `key` (string): The path to the PEM private key.
- `es2plus` (object, optional): The [ES2+](es2plus.md) interface that operators connect to. Needs `es9plus`.
    - `address` (string, optional): The IP address to listen on. Default `0.0.0.0`.
    - `port` (int, optional): The TCP port to listen on. Default `5041`.
    - `tls` (object): The TLS certificate of the interface, with a NIST P-256 key and both the `serverAuth` and `clientAuth` extended key usages.
        - `cert` (string): The path to the PEM certificate chain.
        - `key` (string): The path to the PEM private key.
- `telemetry` (object, optional): The [traces](observability.md#3-traces).
    - `enabled` (boolean, optional): Export traces. Default `false`.
    - `otlp_endpoint` (string): The `host:port` of an OTLP/gRPC collector, over plain gRPC. Required when `enabled` is `true`.

## Example

```yaml
logging:
  level: info
db:
  path: esim.db
api:
  address: 0.0.0.0
  port: 5040
  tls:
    cert: /path/to/cert.pem
    key: /path/to/key.pem
encryption:
  key:
    type: file
    file:
      path: /var/lib/esim/encryption.key
smdp:
  address: smdp.example.com
  ci_certificates:
    - /etc/esim/ci.pem
  crl_files:
    - /etc/esim/ci.crl
signing:
  dpauth:
    type: file
    file:
      path: /etc/esim/dpauth.key
    certificate: /etc/esim/dpauth.pem
  dppb:
    type: file
    file:
      path: /etc/esim/dppb.key
    certificate: /etc/esim/dppb.pem
es9plus:
  address: 0.0.0.0
  port: 443
  tls:
    cert: /etc/esim/dptls.pem
    key: /etc/esim/dptls.key
es2plus:
  address: 0.0.0.0
  port: 5041
  tls:
    cert: /etc/esim/es2plus.pem
    key: /etc/esim/es2plus.key
telemetry:
  enabled: true
  otlp_endpoint: localhost:4317
```
