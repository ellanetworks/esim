# Backup and Restore

Ella SM-DP+ stores all persistent data in an embedded database. You can create backups of this database to protect your data and restore it in case of data loss.

## Back up the encryption key

Copy the key file:

```
sudo cp /var/snap/ella-esim/common/encryption.key encryption.key
```

Copy `encryption.key`, next to the database.

Copy the key file from the container:

```
docker cp ella-esim:/data/encryption.key encryption.key
```

Save the `ella-smdpp-encryption` Secret:

```
kubectl -n ella get secret ella-smdpp-encryption -o jsonpath='{.data.key}' | base64 -d > encryption.key
```

## Backup

1. Create an API token for an admin user.
2. Download a backup:

   ```
   curl -OJ -X POST http://<host>:5040/api/v1/backup -H "Authorization: Bearer ellaesim_..."
   ```
3. Store and transfer the backup file encrypted.

> [!NOTE]
>
> See the [backup API documentation](<https://docs.ellanetworks.com/esim/reference/api/backup/index.md>) for more information.

## Restore on same instance

Restoring will overwrite all existing data in your Ella SM-DP+ installation. A backup taken before a [change of encryption key](<https://docs.ellanetworks.com/esim/how_to/change_the_encryption_key/index.md>) needs the old key as `encryption.previous_key`.

1. Log in as an admin user, and keep the access token:

   ```
   TOKEN=$(curl -s http://<host>:5040/api/v1/auth/login -H "Content-Type: application/json" \
     -d '{"email": "admin@example.com", "password": "..."}' | jq -r .result.token)
   ```
2. Restore the backup:

   ```
   curl http://<host>:5040/api/v1/restore -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/gzip" --data-binary @esim-backup-<time>.tar.gz
   ```

> [!NOTE]
>
> See the [restore API documentation](<https://docs.ellanetworks.com/esim/reference/api/restore/index.md>) for more information.
