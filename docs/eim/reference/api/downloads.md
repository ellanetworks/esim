---
description: RESTful API reference for the profile downloads of Ella eIM.
---

# Downloads

A download is a [package](packages.md) of kind `download` that triggers a profile download on an eUICC.

## Queue a Download

This path queues a profile download trigger for an eUICC.

| Method | Path                            |
| ------ | ------------------------------- |
| POST   | `/api/v1/euiccs/{eid}/downloads` |

### Parameters

- `activation_code` (string, optional): The activation code.
- `smdp_address` (string, optional): The SM-DP+ address.
- `matching_id` (string, optional): The matching ID. Default: empty.

### Sample Request

```json
{
    "activation_code": "1$smdp.example.com$04386-AGYFT-A74Y8-3F815"
}
```

### Sample Response

The response is the queued [package](packages.md#package-fields), with status `201`.

```json
{
    "result": {
        "id": 2,
        "eid": "89049032123451234512345678901235",
        "kind": "download",
        "state": "queued",
        "transaction_id": "316CD671B557783616A1CEB938A80383",
        "deliveries": 0,
        "created_by": "admin@example.com",
        "created_at": "2026-12-17T21:09:34.269Z",
        "updated_at": "2026-12-17T21:09:34.269Z"
    }
}
```

## List Downloads

This path is [List Packages](packages.md#list-packages) with `kind=download`.

## Cancel a Download

This path is [Cancel a Package](packages.md#cancel-a-package).

## Download Results

The [result](packages.md#result-fields) of a download has an outcome with these fields.

| Field            | Description |
| ---------------- | ----------- |
| `status`         | `installed`, `download_failed` or `unverified`. |
| `error_code`     | Error code of the profile installation result. |
| `mode`           | `direct`, from the SM-DP+, or `indirect`, through Ella eIM. |
| `iccid`          | ICCID of the installed profile. |
| `transaction_id` | RSP session `transactionId`, in hexadecimal. |
| `smdp_address`   | SM-DP+ address. |
| `detail`         | Details of a failure. |
