---
description: Install Ella eSIM, set up the SM-DP+ and the eIM, and download and enable a profile on a simulated IoT eUICC through the eIM.
---

# Provision Your First IoT eSIM (with a Simulated eUICC)

In this tutorial, we will install Ella eSIM, set up its SM-DP+ and its eIM, and use the eIM to download a profile to a simulated IoT device and enable it. By the end, the profile will be enabled on the simulated eUICC.

No eUICC or IoT device is required.

You can expect to spend about 30 minutes completing this tutorial.

## Pre-requisites

To complete this tutorial, you will need the following:

- A Linux machine running Ubuntu 26.04 LTS. In this tutorial, it has the address `10.0.0.10`.
- The GSMA test certificate files, `SGP.26_v3.0.1-Certificates_06_06_2024.zip`, downloaded from the [GSMA SGP.26 page](https://www.gsma.com/solutions-and-impact/technologies/esim/gsma_resources/sgp-26-v3-0-1/) to your home directory.

## 1. Install Ella eSIM

Install the Ella eSIM snap:

```shell
sudo snap install ella-esim
```

## 2. Copy the test certificates

Extract the GSMA test certificate files:

```shell
sudo apt install -y unzip
unzip SGP.26_v3.0.1-Certificates_06_06_2024.zip
```

Copy the test certificate issuer (CI), and the test eUICC's certificates and key, to Ella eSIM:

```shell
sudo mkdir /var/snap/ella-esim/common/certs
sudo cp SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/CI/CERT_CI_SIG_NIST.pem \
  SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/CI/SK_CI_SIG_NIST.pem \
  SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/eUICC/CERT_EUICC_SIG_NIST.der \
  SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/eUICC/SK_EUICC_SIG_NIST.pem \
  SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/EUM/CERT_EUM_SIG_NIST.der \
  /var/snap/ella-esim/common/certs/
```

## 3. Set up the SM-DP+

Issue the SM-DP+ certificates for the domain name `smdp.example.com`:

```shell
sudo ella-esim.smdpp lab-certs \
  -fqdn smdp.example.com \
  -ci-cert /var/snap/ella-esim/common/certs/CERT_CI_SIG_NIST.pem \
  -ci-key /var/snap/ella-esim/common/certs/SK_CI_SIG_NIST.pem \
  -out /var/snap/ella-esim/common/certs
```

You should see the following output:

```
wrote /var/snap/ella-esim/common/certs/dpauth.pem and /var/snap/ella-esim/common/certs/dpauth.key
wrote /var/snap/ella-esim/common/certs/dppb.pem and /var/snap/ella-esim/common/certs/dppb.key
wrote /var/snap/ella-esim/common/certs/dptls.pem and /var/snap/ella-esim/common/certs/dptls.key
wrote /var/snap/ella-esim/common/certs/ci.crl
```

Edit the SM-DP+ configuration file:

```shell
sudo vim /var/snap/ella-esim/common/smdpp.yaml
```

Add the following to the end of the file:

```yaml title="/var/snap/ella-esim/common/smdpp.yaml"
smdp:
  address: smdp.example.com
  ci_certificates:
    - /var/snap/ella-esim/common/certs/CERT_CI_SIG_NIST.pem
  crl_files:
    - /var/snap/ella-esim/common/certs/ci.crl
signing:
  dpauth:
    file:
      path: /var/snap/ella-esim/common/certs/dpauth.key
    certificate: /var/snap/ella-esim/common/certs/dpauth.pem
  dppb:
    file:
      path: /var/snap/ella-esim/common/certs/dppb.key
    certificate: /var/snap/ella-esim/common/certs/dppb.pem
es9plus:
  port: 443
  tls:
    cert: /var/snap/ella-esim/common/certs/dptls.pem
    key: /var/snap/ella-esim/common/certs/dptls.key
```

Make `smdp.example.com` and `eim.example.com` resolve to this machine:

```shell
echo "127.0.0.1 smdp.example.com eim.example.com" | sudo tee -a /etc/hosts
```

Start the SM-DP+:

```shell
sudo snap start --enable ella-esim.smdppd
```

## 4. Set up the eIM

Create the eIM's ESipa TLS certificate for the domain name `eim.example.com`:

```shell
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
  -subj "/CN=eim.example.com" -addext "subjectAltName=DNS:eim.example.com" \
  -keyout /var/snap/ella-esim/common/eim/esipa.key \
  -out /var/snap/ella-esim/common/eim/esipa.pem
```

Edit the eIM configuration file:

```shell
sudo vim /var/snap/ella-esim/common/eim.yaml
```

Replace the `trust` section at the end of the file with the following:

```yaml title="/var/snap/ella-esim/common/eim.yaml"
trust:
  ci_certificates:
    - /var/snap/ella-esim/common/certs/CERT_CI_SIG_NIST.pem
  crl_files:
    - /var/snap/ella-esim/common/certs/ci.crl
```

Start the eIM:

```shell
sudo snap start --enable ella-esim.eimd
```

## 5. Create a profile on the SM-DP+

Open your browser and navigate to `http://10.0.0.10:5040/`. The **Initialize Ella eSIM** page opens. Enter an email and a password, and click **Create**.

Go to the **Profile Types** page, and click **Create**. Create a profile type with the following values:

- Name: `private-5g`
- SMSC address: `15550100`

Keep the default values of the other fields, and click **Create**.

Go to the **Profiles** page, and click **Create**. Create a profile with the following values:

- ICCID: `8900010100000000017`
- IMSI: `001019756139935`
- MNC length: `2`
- Profile type: `private-5g`
- Ki: `0eefb0893e6f1c2855a3a244c6db1277`
- OPc: `98da19bbc55e2a5b53857d10557b1d26`

Click **Create**. The profile shows in the list, in the **Available** state.

Click the profile, then click **Create** in the **Download Order** card. Keep the fields empty, and click **Create**.

The **Download Order** card shows the activation code, `LPA:1$smdp.example.com$<matching ID>`. Copy it.

## 6. Initialize the eIM

Open a new browser tab and navigate to `http://10.0.0.10:5050/`. The **Initialize Ella eIM** page opens.

Enter an email and a password, and click **Create**. You should see the **eUICCs** page, with no eUICC.

## 7. Create the simulated IoT device

Create the simulated eUICC from the test eUICC's certificates and key:

```shell
sudo mkdir /var/snap/ella-esim/common/ipa-sim
sudo ella-esim.eim ipa-sim init \
  -state /var/snap/ella-esim/common/ipa-sim/euicc.json \
  -euicc-cert /var/snap/ella-esim/common/certs/CERT_EUICC_SIG_NIST.der \
  -euicc-key /var/snap/ella-esim/common/certs/SK_EUICC_SIG_NIST.pem \
  -eum-cert /var/snap/ella-esim/common/certs/CERT_EUM_SIG_NIST.der \
  -ci-cert /var/snap/ella-esim/common/certs/CERT_CI_SIG_NIST.pem
```

You should see the following output, with the EID of the eUICC:

```
created the eUICC 89049032123451234512345678901235
```

Export the eIM Configuration Data, with the ESipa TLS certificate:

```shell
sudo ella-esim.eim config-data export \
  -config /var/snap/ella-esim/common/eim.yaml \
  -trusted-tls-certificate /var/snap/ella-esim/common/eim/esipa.pem \
  -out /var/snap/ella-esim/common/ipa-sim/eim.hex
```

Load it on the simulated eUICC:

```shell
sudo ella-esim.eim ipa-sim add-eim \
  -state /var/snap/ella-esim/common/ipa-sim/euicc.json \
  -config-data /var/snap/ella-esim/common/ipa-sim/eim.hex
```

You should see the following output:

```
added the eIM eim.example.com
```

## 8. Register the eUICC

In the eIM, on the **eUICCs** page, click **Register**. Set **EID** to `89049032123451234512345678901235`, and click **Register**.

The eUICC shows in the list.

Make the simulated IoT device poll the eIM:

```shell
sudo ella-esim.eim ipa-sim poll \
  -state /var/snap/ella-esim/common/ipa-sim/euicc.json \
  -eim https://eim.example.com:5051
```

You should see the following output:

```
sent the eUICC data to the eIM
no eIM Package left
```

Refresh the **eUICCs** page. The **Last seen** column of the eUICC shows the time of the poll.

## 9. Download the profile

Click the eUICC, then click **Download a Profile**. Keep **Activation code** selected, paste the activation code of step 5 in **Activation code**, and click **Queue**.

The **Downloads** section shows the download, in the **Queued** state.

Make the simulated IoT device poll the eIM:

```shell
sudo ella-esim.eim ipa-sim poll \
  -state /var/snap/ella-esim/common/ipa-sim/euicc.json \
  -eim https://eim.example.com:5051
```

You should see the following output:

```
downloaded and installed the profile 8900010100000000017
no eIM Package left
```

Refresh the page of the eUICC. The download is in the **Done** state.

In the SM-DP+, go to the **Profiles** page. The profile is in the **Installed** state.

## 10. List the profiles of the eUICC

In the eIM, on the page of the eUICC, click **Queue PSMO**. Keep **List profiles** as the **Operation**, and click **Queue**.

Make the simulated IoT device poll the eIM:

```shell
sudo ella-esim.eim ipa-sim poll \
  -state /var/snap/ella-esim/common/ipa-sim/euicc.json \
  -eim https://eim.example.com:5051
```

You should see the following output:

```
ran an eUICC Package: listProfileInfo ok
no eIM Package left
```

Refresh the page of the eUICC. The **Profiles** section shows the profile `8900010100000000017`, named `private-5g`, in the **Disabled** state.

## 11. Enable the profile

Click **Queue PSMO**. Set **Operation** to **Enable profile** and **ICCID** to `8900010100000000017`, and click **Queue**.

Click **Queue PSMO** again. Keep **List profiles** as the **Operation**, and click **Queue**.

Make the simulated IoT device poll the eIM:

```shell
sudo ella-esim.eim ipa-sim poll \
  -state /var/snap/ella-esim/common/ipa-sim/euicc.json \
  -eim https://eim.example.com:5051
```

You should see the following output:

```
ran an eUICC Package: enable ok
ran an eUICC Package: listProfileInfo ok
no eIM Package left
```

Refresh the page of the eUICC. The **Profiles** section shows the profile in the **Enabled** state.

!!! success

    Congratulations! You have provisioned your first IoT eSIM with Ella eSIM.
