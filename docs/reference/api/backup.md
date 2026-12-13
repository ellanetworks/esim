---
description: RESTful API reference for managing database backups.
---

# Backup

The backup archive holds the secrets encrypted, but not the encryption key. Store and transfer it encrypted.

## Create a Backup

This path creates a backup of the Ella eSIM database.

| Method | Path             |
| ------ | ---------------- |
| POST   | `/api/v1/backup` |

### Parameters

None

### Sample Response

The response contains the backup file as a downloadable attachment.
