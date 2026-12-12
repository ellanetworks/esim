---
description: Step-by-step instructions to back up and restore Ella eSIM.
---

# Back Up and Restore

Keep the copy of the encryption key apart from the backups. Store and transfer backups encrypted.

## Back up

=== "Snap"

    1. Stop Ella eSIM:

        ```shell
        sudo snap stop ella-esim.esimd
        ```

    2. Copy the database and the encryption key:

        ```shell
        sudo cp /var/snap/ella-esim/common/esim.db esim.db
        sudo cp /var/snap/ella-esim/common/encryption.key encryption.key
        ```

    3. Start Ella eSIM:

        ```shell
        sudo snap start ella-esim.esimd
        ```

=== "Docker"

    1. Stop the container:

        ```shell
        docker stop ella-esim
        ```

    2. Copy the database and the encryption key:

        ```shell
        docker cp ella-esim:/data/esim.db esim.db
        docker cp ella-esim:/data/encryption.key encryption.key
        ```

    3. Start the container:

        ```shell
        docker start ella-esim
        ```

=== "Binary"

    1. Stop Ella eSIM.
    2. Copy the file at `db.path`, and the file at `encryption.key.file.path`, by default `encryption.key` next to the database.
    3. Start Ella eSIM.

## Restore

=== "Snap"

    1. Stop Ella eSIM:

        ```shell
        sudo snap stop ella-esim.esimd
        ```

    2. Replace the database, and install the encryption key it was backed up with:

        ```shell
        sudo rm -f /var/snap/ella-esim/common/esim.db-wal /var/snap/ella-esim/common/esim.db-shm
        sudo install -m 0600 esim.db /var/snap/ella-esim/common/esim.db
        sudo install -m 0600 encryption.key /var/snap/ella-esim/common/encryption.key
        ```

    3. Start Ella eSIM:

        ```shell
        sudo snap start ella-esim.esimd
        ```

=== "Docker"

    1. Stop the container:

        ```shell
        docker stop ella-esim
        ```

    2. Replace the database, and install the encryption key it was backed up with:

        ```shell
        docker run --rm -v ella-esim-data:/data -v "$PWD:/backup:ro" busybox sh -c \
          'rm -f /data/esim.db-wal /data/esim.db-shm &&
           cp /backup/esim.db /backup/encryption.key /data/ &&
           chown 65532:0 /data/esim.db /data/encryption.key &&
           chmod 0600 /data/esim.db /data/encryption.key'
        ```

    3. Start the container:

        ```shell
        docker start ella-esim
        ```

=== "Binary"

    1. Stop Ella eSIM.
    2. Delete the `-wal` and `-shm` files next to the database, if any.
    3. Copy the backed up database to `db.path`, and its encryption key to `encryption.key.file.path`, both with mode `0600`.
    4. Start Ella eSIM.
