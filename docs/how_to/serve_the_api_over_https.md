---
description: Serve the Ella eSIM API and UI over HTTPS.
---

# Serve the API over HTTPS

1. Copy the PEM certificate chain and private key to the host.
2. Set `api.tls` in the [configuration file](../reference/config_file.md):

    ```yaml
    api:
      address: 0.0.0.0
      port: 5040
      tls:
        cert: /path/to/cert.pem
        key: /path/to/key.pem
    ```

3. Restart Ella eSIM.
4. Open `https://<host>:5040` in a browser.

With the Helm chart, create a `kubernetes.io/tls` Secret and set `api.tls.secretName` to its name.
