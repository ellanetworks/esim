# CLI

The commands of the `eim` binary. The snap installs it as `ella-esim.eim`.

## `eim start`

Runs Ella eIM.

- `-config` (string, optional): The path to the [configuration file](<https://docs.ellanetworks.com/esim/eim/reference/config_file/index.md>). Default `eim.yaml`.

## `eim keys generate`

Writes a new NIST P-256 eIM signing key, SK.EIM.ECDSA, in PEM. The file is readable only by its owner.

- `-out` (string): The path of the key file.
- `-force` (bool, optional): Overwrite an existing file. Default `false`.

## `eim config-data export`

Writes the eIM Configuration Data to load on an eUICC, with the eIM identity of the configuration file and the public key of the signing key. The eIM supports `eimRetrieveHttps`, and allows indirect profile download (`indirectProfileDownload`).

- `-config` (string, optional): The path to the [configuration file](<https://docs.ellanetworks.com/esim/eim/reference/config_file/index.md>). Default `eim.yaml`.
- `-format` (string, optional): `der` or `hex`, in upper case. Default `hex`.
- `-out` (string, optional): The output file. Default: standard output.
- `-counter-value` (int, optional): The initial `counterValue` of the eIM on the eUICC, from `0` to `8388607`. Default `0`.
- `-association-token` (bool, optional): Ask the eUICC to generate an association token. Default `false`.
- `-trusted-tls-certificate` (string, optional): The path to the PEM or DER certificate the IPA trusts for the ESipa TLS server. Default: none, the IPA uses its own trust anchors.
- `-euicc-ci-pkid` (string, optional): The SubjectKeyIdentifier of the CI the eUICC uses for this eIM, in hexadecimal. Default: none.
- `-add-initial-eim-request` (bool, optional): Wrap the configuration in an `AddInitialEimRequest`. Default `false`.

## `eim ipa-sim`

Simulates an IoT device, a test eUICC and its IPAd, for labs. The simulator works with the GSMA SGP.26 test certificates only: it refuses a CI certificate without `TESTCERT` as an organizational unit, and an eUICC certificate that does not chain to the CI. Its state is a JSON file, readable only by its owner.

### `eim ipa-sim init`

Creates the simulated eUICC from a test eUICC certificate and private key.

- `-euicc-cert` (string): The path to the test eUICC certificate, PEM or DER.
- `-euicc-key` (string): The path to the test eUICC private key, PEM.
- `-eum-cert` (string): The path to the test EUM certificate, PEM or DER.
- `-ci-cert` (string): The path to the test CI certificate, PEM or DER.
- `-state` (string, optional): The path to the state file. Default `ipa-sim.json`.
- `-force` (bool, optional): Overwrite an existing state file. Default `false`.

### `eim ipa-sim add-eim`

Loads eIM Configuration Data on the simulated eUICC, with the ES10b AddInitialEim function. Accepted once, on an eUICC with no eIM.

- `-config-data` (string): The path to the output of [`eim config-data export`](<#eim-config-data-export>): hex or DER, with or without `-add-initial-eim-request`.
- `-state` (string, optional): The path to the state file. Default `ipa-sim.json`.

### `eim ipa-sim poll`

Retrieves eIM Packages from the eIM over ESipa, with the ASN.1 binding, until the eIM has none left, and runs them: eUICC Packages, IPA eUICC data requests and profile downloads. The IPA trusts the ESipa TLS certificate in the eIM Configuration Data, or else the system trust anchors, and the CI certificate for the SM-DP+ TLS certificate.

- `-eim` (string, optional): The ESipa URL of the eIM, such as `https://eim.example.com:5051`. Default: `https://` and the eIM FQDN of the eIM Configuration Data.
- `-direct` (bool, optional): Download profiles from the SM-DP+ directly. Default `false`: profiles are downloaded through the eIM.
- `-state` (string, optional): The path to the state file. Default `ipa-sim.json`.

### `eim ipa-sim profiles`

Lists the profiles on the simulated eUICC: ICCID, state, class and name.

- `-state` (string, optional): The path to the state file. Default `ipa-sim.json`.

### Output

`eim ipa-sim poll` writes one line for each eIM Package.

| Line | Description |
| --- | --- |
| `sent the eUICC data to the eIM` | The IPA answered an IPA eUICC data request. |
| `ran an eUICC Package: <results>` | The eUICC ran an eUICC Package. Each result is the name of the PSMO or eCO, then `ok` or `error` and its code. |
| `refused an eUICC Package: error <code>` | The eUICC refused an eUICC Package. |
| `downloaded and installed the profile <ICCID>` | The profile download succeeded. |
| `profile download failed: <reason>` | The profile download failed. |
| `cancelled the profile download: reason <code>` | The IPA cancelled the profile download. |
| `no eIM Package left` | The eIM had no eIM Package. The command exits. |
