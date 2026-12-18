---
description: Install Ella SM-DP+, create an eSIM profile, and download it to a simulated eUICC.
---

# Provision Your First eSIM (with a Simulated eUICC)

In this tutorial, we will install Ella SM-DP+, create an eSIM profile, and download it to a simulated eUICC. By the end, the profile will be installed on the simulated eUICC.

No eUICC or phone is required.

You can expect to spend about 20 minutes completing this tutorial.

## Pre-requisites

To complete this tutorial, you will need the following:

- A Linux machine running Ubuntu 26.04 LTS. In this tutorial, it has the address `10.0.0.10`.
- The GSMA test certificate files, `SGP.26_v3.0.1-Certificates_06_06_2024.zip`, downloaded from the [GSMA SGP.26 page](https://www.gsma.com/solutions-and-impact/technologies/esim/gsma_resources/sgp-26-v3-0-1/) to your home directory.

## 1. Install Ella eSIM

Install the Ella eSIM snap:

```shell
sudo snap install ella-esim
```

## 2. Create the SM-DP+ certificates

Extract the GSMA test certificate files:

```shell
sudo apt install -y unzip
unzip SGP.26_v3.0.1-Certificates_06_06_2024.zip
```

Copy the test certificate issuer (CI) to Ella SM-DP+:

```shell
sudo mkdir /var/snap/ella-esim/common/certs
sudo cp SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/CI/CERT_CI_SIG_NIST.pem \
  SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/CI/SK_CI_SIG_NIST.pem \
  /var/snap/ella-esim/common/certs/
```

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

## 3. Configure and start Ella SM-DP+

Edit the configuration file:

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

Make `smdp.example.com` resolve to this machine:

```shell
echo "127.0.0.1 smdp.example.com" | sudo tee -a /etc/hosts
```

Start Ella SM-DP+:

```shell
sudo snap start --enable ella-esim.smdppd
```

## 4. Initialize Ella SM-DP+

Open your browser and navigate to `http://10.0.0.10:5040/`. The **Initialize Ella SM-DP+** page opens.

Enter an email and a password, and click **Create**. You should see the **Dashboard**, with the SM-DP+ address `smdp.example.com`.

## 5. Create a profile type

Go to the **Profile Types** page, and click **Create**. Create a profile type with the following values:

- Name: `private-5g`
- SMSC address: `15550100`

Keep the default values of the other fields, and click **Create**.

## 6. Create a profile

Go to the **Profiles** page, and click **Create**. Create a profile with the following values:

- ICCID: `8900010100000000017`
- IMSI: `001019756139935`
- MNC length: `2`
- Profile type: `private-5g`
- Ki: `0eefb0893e6f1c2855a3a244c6db1277`
- OPc: `98da19bbc55e2a5b53857d10557b1d26`

Click **Create**. The profile shows in the list, in the **Available** state.

## 7. Create a download order

Click the profile, then click **Create** in the **Download Order** card. Keep the fields empty, and click **Create**.

The **Download Order** card shows the activation code, `LPA:1$smdp.example.com$<matching ID>`, and its QR code. Note the matching ID.

## 8. Download the profile

Install pySim, which simulates an eUICC and its LPA:

```shell
sudo apt install -y git python3-venv swig libpcsclite-dev gcc python3-dev
git clone https://gitea.osmocom.org/sim-card/pysim.git
python3 -m venv pysim-venv
pysim-venv/bin/pip install "./pysim[smdpp]"
```

Copy the test eUICC's certificates and key:

```shell
mkdir euicc
cp SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/CI/CERT_CI_SIG_NIST.* \
  SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/eUICC/CERT_EUICC_SIG_NIST.der \
  SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/eUICC/SK_EUICC_SIG_NIST.pem \
  SGP.26_v3.0.1-2024_Files_v6/Valid\ Test\ Cases/Variant\ O/EUM/CERT_EUM_SIG_NIST.der \
  euicc/
```

Download the profile, with the matching ID of step 7:

```shell
pysim-venv/bin/python pysim/contrib/es9p_client.py \
  --url https://smdp.example.com \
  --server-ca-cert euicc/CERT_CI_SIG_NIST.pem \
  --certificate-path euicc \
  --euicc-certificate CERT_EUICC_SIG_NIST.der \
  --euicc-private-key SK_EUICC_SIG_NIST.pem \
  --eum-certificate CERT_EUM_SIG_NIST.der \
  --ci-certificate CERT_CI_SIG_NIST.der \
  download --matchingId <matching ID> | tee download.log
```

The last line of the output should be:

```
SUCCESS: Storing files as ./8900010100000000017f.*.der
```

In Ella SM-DP+, the profile is in the **Downloaded** state.

## 9. Install the profile

Report the installation to Ella SM-DP+, as an eUICC does once it has installed a profile:

```shell
pysim-venv/bin/python pysim/contrib/es9p_client.py \
  --url https://smdp.example.com \
  --server-ca-cert euicc/CERT_CI_SIG_NIST.pem \
  --certificate-path euicc \
  --euicc-certificate CERT_EUICC_SIG_NIST.der \
  --euicc-private-key SK_EUICC_SIG_NIST.pem \
  --eum-certificate CERT_EUM_SIG_NIST.der \
  --ci-certificate CERT_CI_SIG_NIST.der \
  notification-install --sequence-nr 1 \
  --transaction-id $(grep -oP "'transactionId': '\K[0-9A-F]+" download.log | tail -1) \
  --iccid 8900010100000000017f --smdpp-oid 2.999.10 \
  --isdp-aid A0000005591010FFFFFFFF8900001000 --sima-response 3003800100
```

In Ella SM-DP+, go to the **Profiles** page. The profile is in the **Installed** state.

!!! success

    Congratulations! You have provisioned your first eSIM with Ella SM-DP+.
