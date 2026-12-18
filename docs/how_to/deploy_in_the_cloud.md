---
description: Step-by-step instructions to deploy Ella SM-DP+ on Google Cloud, AWS or Azure, with LPAs connecting over the internet.
---

# Deploy in the Cloud

Run Ella SM-DP+ on a cloud instance. LPAs reach ES9+ over the internet, and you reach the UI through a tunnel.

## Prerequisites

- A domain name for the SM-DP+, e.g. `smdp.example.com`.
- The SM-DP+ certificates for that domain name, in a `certs` directory: the CI certificate `ci.pem` and its CRL `ci.crl`, and CERT.DPauth, CERT.DPpb and CERT.DP.TLS with their keys, as `dpauth.pem`, `dpauth.key`, `dppb.pem`, `dppb.key`, `dptls.pem` and `dptls.key`. For test eUICCs, see [Mint Lab Certificates](mint_lab_certificates.md).

=== "Google Cloud"

    - A Google Cloud project and the `gcloud` CLI.

    The examples use `10.10.0.0/24` for the subnet in `us-central1`.

=== "AWS"

    - An AWS account and the `aws` CLI, with the Session Manager plugin.

    The examples use `10.10.0.0/24` for the subnet in `us-east-1`.

=== "Azure"

    - An Azure subscription and the `az` CLI, with the `bastion` and `ssh` extensions.
    - An SSH key at `~/.ssh/id_ed25519`.

    The examples use `10.10.0.0/16` for the virtual network in `eastus`.

## 1. Prepare the project

=== "Google Cloud"

    Set the project and region:

    ```shell
    gcloud config set project <project>
    R="--region us-central1"
    ```

    Create the network:

    ```shell
    gcloud compute networks create ella-esim --subnet-mode custom
    gcloud compute networks subnets create ella-esim --network ella-esim --range 10.10.0.0/24 $R
    ```

    Allow LPAs to reach ES9+:

    ```shell
    gcloud compute firewall-rules create ella-esim-allow-es9 --network ella-esim \
      --allow tcp:443 --source-ranges 0.0.0.0/0
    ```

    Allow Identity-Aware Proxy (IAP) to reach SSH and the UI:

    ```shell
    gcloud compute firewall-rules create ella-esim-allow-iap --network ella-esim \
      --allow tcp:22,tcp:5040 --source-ranges 35.235.240.0/20
    ```

    Reserve a fixed address:

    ```shell
    gcloud compute addresses create ella-esim-ip $R
    IP=$(gcloud compute addresses describe ella-esim-ip $R --format='value(address)')
    echo $IP
    ```

    The output is Ella SM-DP+'s address towards the LPAs, e.g. `198.51.100.20`.

=== "AWS"

    Set the region:

    ```shell
    export AWS_REGION=us-east-1
    N='Tags=[{Key=Name,Value=ella-esim}]'
    ```

    Create the network:

    ```shell
    VPC=$(aws ec2 create-vpc --cidr-block 10.10.0.0/24 --tag-specifications "ResourceType=vpc,$N" --query Vpc.VpcId --output text)
    SUBNET=$(aws ec2 create-subnet --vpc-id $VPC --cidr-block 10.10.0.0/24 --availability-zone us-east-1a \
      --tag-specifications "ResourceType=subnet,$N" --query Subnet.SubnetId --output text)
    IGW=$(aws ec2 create-internet-gateway --tag-specifications "ResourceType=internet-gateway,$N" --query InternetGateway.InternetGatewayId --output text)
    aws ec2 attach-internet-gateway --internet-gateway-id $IGW --vpc-id $VPC
    RT=$(aws ec2 describe-route-tables --filters Name=vpc-id,Values=$VPC --query 'RouteTables[0].RouteTableId' --output text)
    aws ec2 create-route --route-table-id $RT --destination-cidr-block 0.0.0.0/0 --gateway-id $IGW
    ```

    Allow LPAs to reach ES9+:

    ```shell
    SG=$(aws ec2 create-security-group --group-name ella-esim --description "Ella eSIM" --vpc-id $VPC \
      --tag-specifications "ResourceType=security-group,$N" --query GroupId --output text)
    aws ec2 authorize-security-group-ingress --group-id $SG --protocol tcp --port 443 --cidr 0.0.0.0/0
    ```

    Allow Session Manager to reach SSH and the UI:

    ```shell
    aws iam create-role --role-name ella-esim-ssm --assume-role-policy-document \
      '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
    aws iam attach-role-policy --role-name ella-esim-ssm --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
    aws iam create-instance-profile --instance-profile-name ella-esim-ssm
    aws iam add-role-to-instance-profile --instance-profile-name ella-esim-ssm --role-name ella-esim-ssm
    aws ec2 create-key-pair --key-name ella-esim --query KeyMaterial --output text > ella-esim.pem
    chmod 600 ella-esim.pem
    ```

    Reserve a fixed address:

    ```shell
    read EIP IP <<< "$(aws ec2 allocate-address --tag-specifications "ResourceType=elastic-ip,$N" --query '[AllocationId,PublicIp]' --output text)"
    echo $IP
    ```

    The output is Ella SM-DP+'s address towards the LPAs, e.g. `198.51.100.20`.

=== "Azure"

    Create the resource group:

    ```shell
    az group create -n ella-esim -l eastus
    G="-g ella-esim"
    ```

    Create the virtual network, with subnets for Ella SM-DP+ and Bastion:

    ```shell
    az network vnet create $G -n ella-esim --address-prefixes 10.10.0.0/16 --subnet-name ella-esim --subnet-prefixes 10.10.1.0/24
    az network vnet subnet create $G --vnet-name ella-esim -n AzureBastionSubnet --address-prefixes 10.10.254.0/26
    ```

    Allow LPAs to reach ES9+:

    ```shell
    az network nsg create $G -n ella-esim
    az network nsg rule create $G --nsg-name ella-esim -n ella-esim-allow-es9 --priority 100 \
      --access Allow --protocol Tcp --destination-port-ranges 443 --source-address-prefixes Internet
    az network vnet subnet update $G --vnet-name ella-esim -n ella-esim --network-security-group ella-esim
    ```

    Create a Bastion host to reach SSH and the UI:

    ```shell
    az network public-ip create $G -n ella-esim-bastion-ip --sku Standard
    az network bastion create $G -n ella-esim-bastion --vnet-name ella-esim --public-ip-address ella-esim-bastion-ip \
      --sku Standard --enable-tunneling
    ```

    Reserve a fixed address:

    ```shell
    az network public-ip create $G -n ella-esim-ip --sku Standard --allocation-method Static
    az network public-ip show $G -n ella-esim-ip --query ipAddress -o tsv
    ```

    The output is Ella SM-DP+'s address towards the LPAs, e.g. `198.51.100.20`.

Create a DNS `A` record from the SM-DP+ domain name to this address.

## 2. Create the instance

=== "Google Cloud"

    ```shell
    gcloud compute instances create ella-esim --zone us-central1-b \
      --machine-type e2-standard-2 --subnet ella-esim --address $IP \
      --image-family ubuntu-2604-lts-amd64 --image-project ubuntu-os-cloud \
      --boot-disk-size 20GB
    ```

=== "AWS"

    ```shell
    AMI=$(aws ssm get-parameter --name /aws/service/canonical/ubuntu/server/26.04/stable/current/amd64/hvm/ebs-gp3/ami-id --query Parameter.Value --output text)
    ID=$(aws ec2 run-instances --image-id $AMI --instance-type t3.medium --subnet-id $SUBNET --security-group-ids $SG \
      --iam-instance-profile Name=ella-esim-ssm --key-name ella-esim \
      --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=20,VolumeType=gp3}' \
      --tag-specifications "ResourceType=instance,$N" --query 'Instances[0].InstanceId' --output text)
    aws ec2 wait instance-running --instance-ids $ID
    aws ec2 associate-address --allocation-id $EIP --instance-id $ID
    ```

=== "Azure"

    ```shell
    az vm create $G -n ella-esim --size Standard_D2as_v7 \
      --image Canonical:ubuntu-26_04-lts:server:latest \
      --vnet-name ella-esim --subnet ella-esim --public-ip-address ella-esim-ip --nsg "" \
      --admin-username azureuser --ssh-key-values ~/.ssh/id_ed25519.pub
    VM=$(az vm show $G -n ella-esim --query id -o tsv)
    ```

## 3. Install Ella SM-DP+

Copy the certificates to the instance, and connect to it:

=== "Google Cloud"

    ```shell
    gcloud compute scp --recurse certs ella-esim: --zone us-central1-b --tunnel-through-iap
    gcloud compute ssh ella-esim --zone us-central1-b --tunnel-through-iap
    ```

=== "AWS"

    ```shell
    P='ProxyCommand=aws ssm start-session --target %h --document-name AWS-StartSSHSession --parameters portNumber=%p'
    scp -r -i ella-esim.pem -o "$P" certs ubuntu@$ID:
    ssh -i ella-esim.pem -o "$P" ubuntu@$ID
    ```

=== "Azure"

    In another terminal, forward SSH:

    ```shell
    az network bastion tunnel -g ella-esim -n ella-esim-bastion \
      --target-resource-id $(az vm show -g ella-esim -n ella-esim --query id -o tsv) --resource-port 22 --port 2222
    ```

    Copy the certificates, and connect:

    ```shell
    scp -r -P 2222 certs azureuser@localhost:
    ssh -p 2222 azureuser@localhost
    ```

Install Ella eSIM:

```shell
sudo snap install ella-esim
```

Copy the certificates to Ella SM-DP+:

```shell
sudo cp -r certs /var/snap/ella-esim/common/
sudo chmod 600 /var/snap/ella-esim/common/certs/*.key
```

Configure Ella SM-DP+:

```shell
sudo tee /var/snap/ella-esim/common/smdpp.yaml <<'EOF'
logging:
  level: info
db:
  path: /var/snap/ella-esim/common/esim.db
api:
  address: 0.0.0.0
  port: 5040
smdp:
  address: smdp.example.com
  ci_certificates:
    - /var/snap/ella-esim/common/certs/ci.pem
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
EOF
```

Start Ella SM-DP+:

```shell
sudo snap start --enable ella-esim.smdppd
```

## 4. Open the UI

On your machine, forward the UI:

=== "Google Cloud"

    ```shell
    gcloud compute start-iap-tunnel ella-esim 5040 --local-host-port=localhost:5040 --zone us-central1-b
    ```

=== "AWS"

    ```shell
    aws ssm start-session --target $ID --document-name AWS-StartPortForwardingSession --parameters portNumber=5040,localPortNumber=5040
    ```

=== "Azure"

    ```shell
    az network bastion tunnel $G -n ella-esim-bastion --target-resource-id $VM --resource-port 5040 --port 5040
    ```

Open `http://localhost:5040` and create the first user.

## 5. Verify

On your machine, check that ES9+ answers over TLS:

```shell
curl --cacert certs/ci.pem -s -o /dev/null -w '%{http_code}\n' -X POST \
  https://smdp.example.com/gsma/rsp2/es9plus/initiateAuthentication \
  -H 'Content-Type: application/json' -H 'X-Admin-Protocol: gsma/rsp/v2.5.0' -d '{}'
```

The output is `200`.

In the UI, the **Dashboard** shows the SM-DP+ address `smdp.example.com`.
