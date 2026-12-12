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
```
