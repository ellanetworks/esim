# CLI

The commands of the `smdpp` binary. The snap installs it as `ella-esim.smdpp`.

## `smdpp`

Runs Ella SM-DP+.

- `--config` (string, optional): The path to the [configuration file](<https://docs.ellanetworks.com/esim/reference/config_file/index.md>). Default `smdpp.yaml`.

## `smdpp lab-certs`

Issues CERT.DPauth, CERT.DPpb, CERT.DP.TLS and an empty CRL under a test CI. Lab certificates work with test eUICCs only.

- `-fqdn` (string): The SM-DP+ domain name.
- `-ci-cert` (string): The path to the CI certificate, PEM or DER.
- `-ci-key` (string): The path to the CI private key, PEM.
- `-out` (string, optional): The output directory. Default `.`.
- `-days` (int, optional): The validity in days. Default `365`.
- `-organization` (string, optional): The organization in the certificate subjects. Default `Ella Networks`.
- `-oid` (string, optional): The SM-DP+ OID. Default `2.999.10`.
- `-crl-url` (string, optional, repeatable): A URL set in the `cRLDistributionPoints` of the certificates and in the CRL. Default: the HTTP `cRLDistributionPoints` of the CI certificate, plus `http://ci.test.example.com/CRL-B.crl` under the SGP.26 test CI.
- `-force` (bool, optional): Overwrite existing files. Default `false`.
- `-dppb-public-key` (string, optional): The path to the public key, PEM or DER, of an SK.DPpb.ECDSA on an [HSM](<https://docs.ellanetworks.com/esim/how_to/use_an_hsm/index.md>). No `dppb.key` is written.

### Output

`smdpp lab-certs` writes these files to `-out`.

| File | Description |
| --- | --- |
| `dpauth.pem`, `dpauth.key` | CERT.DPauth.ECDSA and its private key. |
| `dppb.pem`, `dppb.key` | CERT.DPpb.ECDSA and its private key. |
| `dptls.pem`, `dptls.key` | CERT.DP.TLS and its private key. |
| `ci.crl` | A CRL signed by the CI that lists no certificate, expires with the certificates, and has a non-critical authority key identifier extension. |

Private keys are readable only by their owner.
