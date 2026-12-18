---
description: RESTful API reference for managing database backups.
---

# Backup

A backup is an archive of the Ella SM-DP+ database.

## Create a Backup

This path creates a backup of the Ella SM-DP+ database.

| Method | Path             |
| ------ | ---------------- |
| POST   | `/api/v1/backup` |

### Parameters

None

### Sample Response

The response is the backup file, such as `esim-backup-20261104T120000Z.tar.gz`, as an attachment.
