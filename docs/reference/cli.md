---
description: Reference of the commands and flags of the esim binary.
---

# CLI

The commands of the `esim` binary. The snap installs it as `ella-esim.esim`.

## `esim`

Runs Ella eSIM.

- `--config` (string, optional): The path to the [configuration file](config_file.md). Default `esim.yaml`.

## `esim lab-certs`

Issues CERT.DPauth, CERT.DPpb, CERT.DP.TLS and an empty CRL under a test CI. Lab certificates work with test eUICCs only.

- `-fqdn` (string): The SM-DP+ domain name.
- `-ci-cert` (string): The path to the CI certificate, PEM or DER.
- `-ci-key` (string): The path to the CI private key, PEM.
- `-out` (string, optional): The output directory. Default `.`.
- `-days` (int, optional): The validity in days. Default `365`.
- `-organization` (string, optional): The organization in the certificate subjects. Default `Ella Networks`.
- `-oid` (string, optional): The SM-DP+ OID. Default `2.999.10`.
- `-crl-url` (string, optional, repeatable): A URL set in the `cRLDistributionPoints` of the certificates and in the CRL. Default: the HTTP `cRLDistributionPoints` of the CI certificate; for the SGP.26 test CI, the CRL also lists `http://ci.test.example.com/CRL-B.crl`, the distribution point of SGP.26 v1.5 EUM certificates.
- `-force` (bool, optional): Overwrite existing files. Default `false`.
- `-dppb-public-key` (string, optional): The path to the public key, PEM or DER, of an SK.DPpb.ECDSA on an [HSM](../how_to/use_an_hsm.md). No `dppb.key` is written.

### Output

`esim lab-certs` writes these files to `-out`.

| File | Description |
|------|-------------|
| `dpauth.pem`, `dpauth.key` | CERT.DPauth.ECDSA and its private key. |
| `dppb.pem`, `dppb.key` | CERT.DPpb.ECDSA and its private key. |
| `dptls.pem`, `dptls.key` | CERT.DP.TLS and its private key. |
| `ci.crl` | A CRL signed by the CI that lists no certificate, expires with the certificates, and has a non-critical authority key identifier extension. |

Private keys are readable only by their owner.
