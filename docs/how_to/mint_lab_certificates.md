---
description: Issue lab SM-DP+ certificates under a test certificate issuer.
---

# Mint Lab Certificates

Issue lab certificates for test eUICCs.

1. Get the certificate and private key of a test certificate issuer (CI), such as the SGP.26 test CI of variant O, NIST P-256 (`CERT_CI_SIG_NIST.pem` and `SK_CI_SIG_NIST.pem`), and copy them to `/var/snap/ella-esim/common/certs`.
2. Issue CERT.DPauth, CERT.DPpb, CERT.DP.TLS and an empty CRL for the SM-DP+ domain name:

    ```sh
    sudo ella-esim.smdpp lab-certs \
      -fqdn smdp.example.com \
      -ci-cert /var/snap/ella-esim/common/certs/CERT_CI_SIG_NIST.pem \
      -ci-key /var/snap/ella-esim/common/certs/SK_CI_SIG_NIST.pem \
      -out /var/snap/ella-esim/common/certs
    ```

    The command writes `dpauth`, `dppb` and `dptls`, each as a `.pem` certificate and a `.key` private key, and `ci.crl`.

3. Set the files in the [configuration file](../reference/config_file.md), `/var/snap/ella-esim/common/smdpp.yaml`:

    ```yaml
    smdp:
      address: smdp.example.com
      ci_certificates:
        - /var/snap/ella-esim/common/certs/CERT_CI_SIG_NIST.pem
      crl_files:
        - /var/snap/ella-esim/common/certs/ci.crl
    signing:
      dpauth:
        file:
          path: /var/snap/ella-esim/common/certs/dpauth.key
        certificate: /var/snap/ella-esim/common/certs/dpauth.pem
      dppb:
        file:
          path: /var/snap/ella-esim/common/certs/dppb.key
        certificate: /var/snap/ella-esim/common/certs/dppb.pem
    es9plus:
      port: 443
      tls:
        cert: /var/snap/ella-esim/common/certs/dptls.pem
        key: /var/snap/ella-esim/common/certs/dptls.key
    ```

4. Restart Ella SM-DP+:

    ```sh
    sudo snap restart ella-esim.smdppd
    ```
