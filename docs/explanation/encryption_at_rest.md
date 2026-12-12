---
description: What Ella eSIM encrypts in its database, and with which key.
---

# Encryption at Rest

Ella eSIM encrypts subscriber keys (Ki, OPc), PIN, PUK and ADM codes, profile packages, matching IDs and confirmation codes before writing them to the database.

One root key protects them, the file at `encryption.key.file.path`. A database is unreadable without its key, so back up the key, and store it apart from the database. See [Back Up and Restore](../how_to/back_up_and_restore.md).
