---
description: What Ella eSIM encrypts on disk, where its encryption key lives, and what that protects against.
---

# Encryption at Rest

Ella eSIM encrypts profile secrets and its own secrets before writing them to disk. Encryption is always on, and needs no action.

## What is encrypted

- Profile Ki and OPc values
- Profile PIN, PUK and ADM codes, and profile packages
- The matching IDs, confirmation code hashes and bound profile packages of download orders
- The key that signs logins

## The encryption key

One key protects everything. It lives in one of two places:

- **A key file.** On a snap, binary or Docker install, Ella eSIM creates it next to the database. On Kubernetes, it comes from a Secret that the chart generates, or that you create.
- **An HSM.** The key never leaves the device. See [Use an HSM](../how_to/use_an_hsm.md).

## Backups

Secrets in a backup are encrypted, and the backup never holds the key. Without the key, a backup cannot be restored: keep a copy of it, apart from the backups. See [Back Up and Restore](../how_to/back_up_and_restore.md).

## Locked state

When Ella eSIM cannot use the key when it starts, because its HSM is unplugged or its key file is wrong, it is locked. It refuses logins, and cannot create profiles or serve profile downloads. It unlocks on its own once its key file is back, or after a restart once its HSM is back.

## Rotating and changing the key

Ella eSIM encrypts secrets with data keys that it creates and stores in its database, locked by the encryption key.

- [Rotating](../reference/api/encryption.md) replaces the data keys. The encryption key stays the same. Older values are re-encrypted in the background, then the old data keys are deleted.
- [Changing the key](../how_to/change_the_encryption_key.md) replaces the encryption key, for example after a host is compromised. It takes one restart, and also rotates the data keys.
