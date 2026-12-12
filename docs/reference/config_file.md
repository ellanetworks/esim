---
description: Reference of the configuration file of Ella eSIM.
---

# Configuration File

Ella eSIM is configured using a YAML file. Start Ella eSIM with the `--config` flag to specify its path. Unknown keys are rejected. Changes take effect on restart.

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
        - `type` (string, optional): The kind of root key: `file`. Default `file`.
        - `file` (object, optional): The root key file.
            - `path` (string, optional): The path to the root key file. Created on first start. Default `encryption.key` in the directory of `db.path`. One line: at least 32 bytes, base64-encoded.
- `smdp` (object, optional): The SM-DP+ identity. Needed to create download orders.
    - `address` (string): The SM-DP+ address, a fully qualified domain name with an optional port. The port, if set, is not `443`.
    - `ci_certificates` (list of strings): The paths to the PEM or DER certificates of the trusted certificate issuers (CI).
- `signing` (object, optional): The SM-DP+ signing credentials. Needed by `es9plus`.
    - `dpauth` (object): The authentication credential, CERT.DPauth.ECDSA and SK.DPauth.ECDSA.
        - `type` (string, optional): The kind of private key: `file`. Default `file`.
        - `file` (object): The private key file.
            - `path` (string): The path to the PEM private key.
        - `certificate` (string): The path to the PEM or DER certificate.
    - `dppb` (object): The profile binding credential, CERT.DPpb.ECDSA and SK.DPpb.ECDSA. Same fields as `dpauth`.
- `es9plus` (object, optional): The ES9+ interface that LPAs connect to.
    - `address` (string, optional): The IP address to listen on. Default `0.0.0.0`.
    - `port` (int, optional): The TCP port to listen on. Default `443`.
    - `tls` (object): The TLS credential, CERT.DP.TLS.
        - `cert` (string): The path to the PEM certificate chain, CERT.DP.TLS.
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
telemetry:
  enabled: true
  otlp_endpoint: localhost:4317
```
