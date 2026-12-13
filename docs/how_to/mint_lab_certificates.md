---
description: Issue lab SM-DP+ certificates under a test certificate issuer.
---

# Mint Lab Certificates

Issue lab certificates for test eUICCs.

1. Get the certificate and private key of a test certificate issuer (CI), such as the SGP.26 test CI of variant O, NIST P-256 (`CERT_CI_SIG_NIST.pem` and `SK_CI_SIG_NIST.pem`).
2. Issue CERT.DPauth, CERT.DPpb, CERT.DP.TLS and an empty CRL for the SM-DP+ domain name:

    ```sh
    ./esim lab-certs \
      -fqdn smdp.example.com \
      -ci-cert CERT_CI_SIG_NIST.pem \
      -ci-key SK_CI_SIG_NIST.pem \
      -out /etc/esim
    ```

    The command writes `dpauth`, `dppb` and `dptls`, each as a `.pem` certificate and a `.key` private key, and `ci.crl`.

3. Copy the CI certificate to `/etc/esim`, then set the files in the [configuration file](../reference/config_file.md):

    ```yaml
    smdp:
      address: smdp.example.com
      ci_certificates:
        - /etc/esim/CERT_CI_SIG_NIST.pem
      crl_files:
        - /etc/esim/ci.crl
    signing:
      dpauth:
        file:
          path: /etc/esim/dpauth.key
        certificate: /etc/esim/dpauth.pem
      dppb:
        file:
          path: /etc/esim/dppb.key
        certificate: /etc/esim/dppb.pem
    es9plus:
      port: 443
      tls:
        cert: /etc/esim/dptls.pem
        key: /etc/esim/dptls.key
    ```

4. Restart Ella eSIM.
