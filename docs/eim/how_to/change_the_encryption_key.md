---
description: Step-by-step instructions to replace the encryption key of a running Ella eIM deployment.
---

# Change the Encryption Key

This guide replaces the [encryption key](../explanation/encryption_at_rest.md) of a running Ella eIM deployment.

=== "Snap"

    ## 1. Switch to the new key

    1. Keep the current key as the previous key, and create a new one:

        ```shell
        sudo mv /var/snap/ella-esim/common/eim/encryption.key /var/snap/ella-esim/common/eim/encryption-previous.key
        openssl rand -base64 32 | sudo install -m 0600 /dev/stdin /var/snap/ella-esim/common/eim/encryption.key
        ```

    2. Add to `/var/snap/ella-esim/common/eim.yaml`:

        ```yaml
        encryption:
          previous_key:
            file:
              path: /var/snap/ella-esim/common/eim/encryption-previous.key
        ```

    3. Restart Ella eIM:

        ```shell
        sudo snap restart ella-esim.eimd
        ```

    ## 2. Verify

    Ella eIM logs the audit event `retire_encryption_key`:

    ```shell
    sudo snap logs -n all ella-esim.eimd | grep retire_encryption_key
    ```

    ## 3. Remove the previous key

    1. Remove the `encryption` block from `eim.yaml`.
    2. Restart Ella eIM:

        ```shell
        sudo snap restart ella-esim.eimd
        ```

    3. Move `encryption-previous.key` off the host. Keep it as long as you keep backups taken before the change.

=== "Kubernetes"

    To restart Ella eIM:

    ```shell
    kubectl -n ella delete pod ella-eim-0
    kubectl -n ella wait --for=condition=Ready pod/ella-eim-0 --timeout=10m
    ```

    ## 1. Keep the current key as the previous key

    ```shell
    kubectl -n ella get secret ella-eim-encryption -o jsonpath='{.data.key}' | base64 -d > encryption-previous.key
    kubectl -n ella create secret generic ella-eim-encryption-previous --from-file=key=encryption-previous.key
    helm upgrade ella-eim oci://ghcr.io/ellanetworks/charts/ella-eim --version <current-version> --namespace ella --reuse-values \
      --set encryption.previousSecretName=ella-eim-encryption-previous
    ```

    Restart Ella eIM.

    ## 2. Replace the key

    ```shell
    kubectl -n ella create secret generic ella-eim-encryption --from-literal=key="$(openssl rand -base64 32)" \
      --dry-run=client -o yaml | kubectl apply -f -
    ```

    Restart Ella eIM.

    ## 3. Verify

    Ella eIM logs the audit event `retire_encryption_key`:

    ```shell
    kubectl -n ella logs ella-eim-0 | grep retire_encryption_key
    ```

    ## 4. Remove the previous key

    ```shell
    helm upgrade ella-eim oci://ghcr.io/ellanetworks/charts/ella-eim --version <current-version> --namespace ella --reuse-values \
      --set encryption.previousSecretName=
    ```

    Restart Ella eIM.

    Delete the Secret:

    ```shell
    kubectl -n ella delete secret ella-eim-encryption-previous
    ```

    Keep `encryption-previous.key` as long as you keep backups taken before the change.
