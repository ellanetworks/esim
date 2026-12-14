---
description: Step-by-step instructions to backup and restore Ella eSIM.
---

# Backup and Restore

Ella eSIM stores all persistent data in an embedded database. You can create backups of this database to protect your data and restore it in case of data loss.

The backup holds user accounts and the single sign-on client secret. Store and transfer it encrypted.

## Back up the encryption key

=== "Snap"

    Copy the key file:

    ```shell
    sudo cp /var/snap/ella-esim/common/encryption.key encryption.key
    ```

=== "Binary"

    Copy `encryption.key`, next to the database.

=== "Docker"

    Copy the key file from the container:

    ```shell
    docker cp ella-esim:/data/encryption.key encryption.key
    ```

=== "Kubernetes"

    Save the `ella-esim-encryption` Secret:

    ```shell
    kubectl -n ella get secret ella-esim-encryption -o jsonpath='{.data.key}' | base64 -d > encryption.key
    ```

## Backup

1. Create an API token for an admin user.
2. Download a backup:

    ```shell
    curl -OJ -X POST http://<host>:5040/api/v1/backup -H "Authorization: Bearer ellaesim_..."
    ```

3. Store and transfer the backup file encrypted.

!!! note
    See the [backup API documentation](../reference/api/backup.md) for more information.

## Restore on same instance

Restoring will overwrite all existing data in your Ella eSIM installation. A backup taken before a [change of encryption key](change_the_encryption_key.md) needs the old key as `encryption.previous_key`.

1. Log in as an admin user, and keep the access token:

    ```shell
    TOKEN=$(curl -s http://<host>:5040/api/v1/auth/login -H "Content-Type: application/json" \
      -d '{"email": "admin@example.com", "password": "..."}' | jq -r .result.token)
    ```

2. Restore the backup:

    ```shell
    curl http://<host>:5040/api/v1/restore -H "Authorization: Bearer $TOKEN" \
      -H "Content-Type: application/gzip" --data-binary @esim-backup-<time>.tar.gz
    ```

!!! note
    See the [restore API documentation](../reference/api/restore.md) for more information.
