---
description: RESTful API reference for managing database backups.
---

# Backup

A backup is an archive of the Ella eIM database.

## Create a Backup

This path creates a backup of the Ella eIM database.

| Method | Path             |
| ------ | ---------------- |
| POST   | `/api/v1/backup` |

### Parameters

None

### Sample Response

The response is the backup file, such as `eim-backup-20261104T120000Z.tar.gz`, as an attachment.
