# Configuration File

Ella eIM is configured using a YAML file. Start Ella eIM with the `-config` flag to specify its path. Unknown keys are rejected. Changes take effect on restart.

## Parameters

- `logging` (object, optional): The logging configuration.

  - `level` (string, optional): The log level: `debug`, `info`, `warn`, or `error`. Default `info`.
- `db` (object): The database configuration.

  - `path` (string): The path to the SQLite database file. Created if absent.
- `api` (object, optional): The HTTP API and UI.

  - `address` (string, optional): The IP address to listen on. Default `0.0.0.0`.
  - `port` (int, optional): The TCP port to listen on. Default `5050`.
  - `tls` (object, optional): Serve over HTTPS. Default: plain HTTP.

    - `cert` (string): The path to the PEM certificate chain, the server's certificate first.
    - `key` (string): The path to the PEM private key.
- `encryption` (object, optional): The encryption of secrets in the database.

  - `key` (object, optional): The root key.

    - `type` (string, optional): The kind of root key: `file`, or `pkcs11` for a key on an HSM. Default `file`.
    - `file` (object, optional): The root key file.

      - `path` (string, optional): The path to the key file: one line of base64, of at least 32 bytes. Created when absent. Default `encryption.key` in the database's directory.
    - `pkcs11` (object): With `type: pkcs11`. The key is on an HSM.

      - `library` (string): The absolute path to the HSM's PKCS\#11 library.
      - `token_label` (string): The label of the token. Either `token_label` or `slot` must be set.
      - `slot` (int): The slot number. Either `token_label` or `slot` must be set.
      - `pin_file` (string): The path to a file holding the user PIN.
      - `key_label` (string): The label of the key.
      - `mechanism` (string): `aes-gcm`, for an AES-256 key with a check value, or `rsa-oaep`, for an RSA key of 3072 bits or more, with SHA-256. See the [validated HSMs](<https://docs.ellanetworks.com/esim/eim/reference/system_reqs/index.md#hsms>).
  - `previous_key` (object, optional): The key being replaced, while [changing the encryption key](<https://docs.ellanetworks.com/esim/eim/how_to/change_the_encryption_key/index.md>), or the key of a backup to restore. Same fields as `key`.
- `eim` (object): The eIM identity, as written in the eIM Configuration Data.

  - `id` (string): The eIM identifier, `eimId`, of 1 to 128 bytes.
  - `id_type` (string, optional): `fqdn`, `oid` or `proprietary`. Default `fqdn`.
  - `fqdn` (string): The fully qualified domain name the IPA reaches the ESipa interface at, with an optional port. Required when `id_type` is `oid` or `proprietary`, and not set when it is `fqdn`: `id` is then the FQDN. With `id_type: oid`, `id` is an OID in dotted decimal.
- `esipa` (object): The [ESipa](<https://docs.ellanetworks.com/esim/eim/reference/esipa/index.md>) interface that IPAs connect to.

  - `address` (string, optional): The IP address to listen on. Default `0.0.0.0`.
  - `port` (int, optional): The TCP port to listen on. Default `5051`. Not the port of `api`.
  - `tls` (object): CERT.EIM.TLS. Its key must be a NIST P-256 key: Ella eIM refuses to start with any other.

    - `cert` (string): The path to the PEM certificate chain.
    - `key` (string): The path to the PEM private key.
  - `disable_tls13` (boolean, optional): Serve TLS 1.2 only. Default `false`.
- `signing` (object): The eIM signing key, SK.EIM.ECDSA, a NIST P-256 key.

  - `type` (string, optional): The kind of private key: `file`, or `pkcs11` for a key on an HSM. Default `file`.
  - `file` (object): With `type: file`. The private key file.

    - `path` (string): The path to the PEM private key, readable only by its owner. See [`eim keys generate`](<https://docs.ellanetworks.com/esim/eim/reference/cli/index.md#eim-keys-generate>).
  - `pkcs11` (object): With `type: pkcs11`. The key is on an HSM. Same fields as `encryption.key.pkcs11`, without `mechanism`.
- `trust` (object): The certificate issuers (CI) the eIM trusts.

  - `ci_certificates` (list of strings): The paths to the PEM or DER certificates of the CIs. They verify the certificates of eUICCs and the TLS certificates of SM-DP+s.
  - `crl_files` (list of strings, optional): The paths to CRL files. Default: CRLs are downloaded.
- `telemetry` (object, optional): The [traces](<https://docs.ellanetworks.com/esim/eim/reference/observability/index.md#3-traces>).

  - `enabled` (boolean, optional): Export traces. Default `false`.
  - `otlp_endpoint` (string): The `host:port` of an OTLP/gRPC collector, over plain gRPC. Required when `enabled` is `true`.

## Example

```
logging:
  level: info
db:
  path: eim.db
api:
  address: 0.0.0.0
  port: 5050
  tls:
    cert: /etc/eim/api.pem
    key: /etc/eim/api.key
encryption:
  key:
    type: file
    file:
      path: /var/lib/eim/encryption.key
eim:
  id: eim.example.com
  id_type: fqdn
esipa:
  address: 0.0.0.0
  port: 5051
  tls:
    cert: /etc/eim/esipa.pem
    key: /etc/eim/esipa.key
signing:
  type: file
  file:
    path: /etc/eim/eim.key
trust:
  ci_certificates:
    - /etc/eim/ci.pem
  crl_files:
    - /etc/eim/ci.crl
telemetry:
  enabled: true
  otlp_endpoint: localhost:4317
```
