# Backup and Restore

Ella eIM stores all persistent data in an embedded database. You can create backups of this database to protect your data and restore it in case of data loss.

## Back up the encryption key

Copy the key file:

```
sudo cp /var/snap/ella-esim/common/eim/encryption.key encryption.key
```

Copy `encryption.key`, next to the database.

Copy the key file from the container:

```
docker cp ella-eim:/data/encryption.key encryption.key
```

Save the `ella-eim-encryption` Secret:

```
kubectl -n ella get secret ella-eim-encryption -o jsonpath='{.data.key}' | base64 -d > encryption.key
```

## Back up the signing key

Backups do not hold the eIM signing key.

Copy the key file:

```
sudo cp /var/snap/ella-esim/common/eim/eim.key eim.key
```

Copy the file at `signing.file.path` in the [configuration file](<https://docs.ellanetworks.com/esim/eim/reference/config_file/index.md>).

Copy `eim/eim.key`.

Save the `ella-eim-signing` Secret:

```
kubectl -n ella get secret ella-eim-signing -o jsonpath='{.data.key}' | base64 -d > eim.key
```

With `signing.type: pkcs11`, back up the key with the tools of the HSM.

## Backup

1. Create an API token for an admin user.
2. Download a backup:

   ```
   curl -OJ -X POST http://<host>:5050/api/v1/backup -H "Authorization: Bearer ellaesim_..."
   ```
3. Store and transfer the backup file encrypted.

> [!NOTE]
>
> See the [backup API documentation](<https://docs.ellanetworks.com/esim/eim/reference/api/backup/index.md>) for more information.

## Restore on same instance

Restoring will overwrite all existing data in your Ella eIM installation. A backup taken before a [change of encryption key](<https://docs.ellanetworks.com/esim/eim/how_to/change_the_encryption_key/index.md>) needs the old key as `encryption.previous_key`.

1. Log in as an admin user, and keep the access token:

   ```
   TOKEN=$(curl -s http://<host>:5050/api/v1/auth/login -H "Content-Type: application/json" \
     -d '{"email": "admin@example.com", "password": "..."}' | jq -r .result.token)
   ```
2. Restore the backup:

   ```
   curl http://<host>:5050/api/v1/restore -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/gzip" --data-binary @eim-backup-<time>.tar.gz
   ```

> [!NOTE]
>
> See the [restore API documentation](<https://docs.ellanetworks.com/esim/eim/reference/api/restore/index.md>) for more information.

## Re-register the eUICCs

After a restore, re-register each eUICC that received packages after the backup:

1. In the UI, go to **eUICCs**, open the eUICC, and note its **Counter value**.
2. Select **Delete**, then **Delete**.
3. In **eUICCs**, select **Register**, enter the **EID**, and set **Counter value** to the noted value plus the number of packages the eUICC received after the backup, or more, such as plus `1000`.
4. Select **Register**.
