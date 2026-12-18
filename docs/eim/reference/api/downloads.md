---
description: RESTful API reference for the profile downloads of Ella eIM.
---

# Downloads

A download is a [package](packages.md) of kind `download` that triggers a profile download on the device. The IPA downloads the profile directly from the SM-DP+, or indirectly, through Ella eIM.

## Queue a Download

This path queues a profile download trigger for the eUICC.

| Method | Path                            |
| ------ | ------------------------------- |
| POST   | `/api/v1/euiccs/{eid}/downloads` |

### Parameters

Either `activation_code`, or `smdp_address` with an optional `matching_id`.

- `activation_code` (string, optional): The activation code, with or without the `LPA:` prefix, of at most 255 characters.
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

[List the packages](packages.md#list-packages) with `kind=download`.

## Cancel a Download

[Cancel the package](packages.md#cancel-a-package).

## Download Results

The [result](packages.md#result-fields) of a download has an outcome with:

| Field            | Description |
| ---------------- | ----------- |
| `status`         | `installed`, `download_failed`, or `unverified` while the signature of the eUICC cannot be verified. |
| `error_code`     | Error code of the profile installation result. |
| `mode`           | `direct`: the IPA downloaded from the SM-DP+. `indirect`: Ella eIM relayed the download. |
| `iccid`          | ICCID of the installed profile. |
| `transaction_id` | RSP session `transactionId`, in hexadecimal. |
| `smdp_address`   | SM-DP+ address. |
| `detail`         | Details of a failure. |
