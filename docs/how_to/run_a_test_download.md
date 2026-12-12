---
description: Download a profile to a test eUICC with the pySim ES9+ client.
---

# Run a Test Download

This guide uses the `contrib/es9p_client.py` tool of [pySim](https://gitea.osmocom.org/sim-card/pysim), and the SGP.26 test certificates of variant O, NIST P-256: the CI certificate, the EUM certificate, the eUICC certificate and the eUICC private key, in a directory named `sgp26`.

1. [Mint lab certificates](mint_lab_certificates.md) under the SGP.26 test CI, and configure `smdp`, `signing` and `es9plus`.
2. Make the SM-DP+ domain name resolve to the Ella eSIM host on the test machine.
3. Start Ella eSIM.
4. Create a profile type and a profile, then create its download order:

    ```sh
    curl -X POST https://<host>:5040/api/v1/profiles/<iccid>/order \
      -H "Authorization: Bearer <token>" \
      -H "Content-Type: application/json" \
      -d '{}'
    ```

    Note the `matching_id` of the response.

5. Run the download:

    ```sh
    python3 contrib/es9p_client.py \
      --url https://smdp.example.com \
      --server-ca-cert sgp26/CERT_CI_SIG_NIST.pem \
      --certificate-path sgp26 \
      --euicc-certificate CERT_EUICC_SIG_NIST.der \
      --euicc-private-key SK_EUICC_SIG_NIST.pem \
      --eum-certificate CERT_EUM_SIG_NIST.der \
      --ci-certificate CERT_CI_SIG_NIST.der \
      download --matchingId <matching_id> --output-path out
    ```

    The profile package is written to `out/<iccid>.upp.der`. The profile state is `downloaded`.

6. Report the installation, with the `transactionId` printed by the download:

    ```sh
    python3 contrib/es9p_client.py \
      --url https://smdp.example.com \
      --server-ca-cert sgp26/CERT_CI_SIG_NIST.pem \
      --certificate-path sgp26 \
      --euicc-certificate CERT_EUICC_SIG_NIST.der \
      --euicc-private-key SK_EUICC_SIG_NIST.pem \
      --eum-certificate CERT_EUM_SIG_NIST.der \
      --ci-certificate CERT_CI_SIG_NIST.der \
      notification-install --sequence-nr 1 --transaction-id <transaction_id> \
      --iccid <iccid> --smdpp-oid 2.999.10 \
      --isdp-aid A0000005591010FFFFFFFF8900001000 --sima-response 3003800100
    ```

    The profile state is `installed`.
