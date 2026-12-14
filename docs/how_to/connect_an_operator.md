---
description: Let an operator order profiles over ES2+.
---

# Connect an Operator

This guide connects an operator system to the ES2+ interface of Ella eSIM.

1. Add the `es2plus` block to the [configuration file](../reference/config_file.md), with a TLS certificate that has the `serverAuth` and `clientAuth` extended key usages:

    ```yaml
    es2plus:
      port: 5041
      tls:
        cert: /etc/esim/es2plus.pem
        key: /etc/esim/es2plus.key
    ```

2. Restart Ella eSIM.
3. Open port `5041` to the operator system.
4. Get from the operator:
    - the PEM certificate that issues its TLS certificates;
    - its `functionRequesterIdentifier`;
    - the `https://` URL that receives download progress notifications, if any.
5. In the UI, go to **ES2+ Clients** and select **Create**. Enter the name, the function requester identifier, the trust anchor and the notification URL.
6. Give the operator:
    - the address `https://<host>:5041`;
    - the issuer of the Ella eSIM ES2+ TLS certificate.
7. Ask the operator to call DownloadOrder for a profile, then ConfirmOrder.
8. In the UI, open the profile. The **Download Order** card shows the ES2+ client.
