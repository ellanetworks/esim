---
description: Install Ella SM-DP+ with snap, Docker, Kubernetes, or a binary.
---

# Install

Choose one of the installation methods below.

=== "Snap"

    Install the snap:

    ```sh
    sudo snap install ella-esim
    ```

    Start the service:

    ```sh
    sudo snap start --enable ella-esim.smdppd
    ```

    Edit the configuration file at `/var/snap/ella-esim/common/smdpp.yaml`, then restart the service:

    ```sh
    sudo snap restart ella-esim.smdppd
    ```

=== "Docker"

    Write a [configuration file](../reference/config_file.md) to `smdpp.yaml`, with `db.path` set to `/data/esim.db`.

    Start the container:

    ```sh
    docker run -d --name ella-esim \
      -p 5040:5040 \
      -v "$PWD/smdpp.yaml:/smdpp.yaml:ro" \
      -v ella-esim-data:/data \
      ghcr.io/ellanetworks/ella-smdpp:v0.0.1
    ```

=== "Kubernetes"

    Create the namespace:

    ```sh
    kubectl create namespace ella
    kubectl label namespace ella pod-security.kubernetes.io/enforce=restricted
    ```

    Create Secrets with the CI certificate, its CRL and the SM-DP+ certificates. For test eUICCs, see [Mint Lab Certificates](mint_lab_certificates.md).

    ```sh
    kubectl -n ella create secret generic ella-smdpp-ci --from-file=ci.pem --from-file=ci.crl
    kubectl -n ella create secret tls ella-smdpp-dpauth --cert=dpauth.pem --key=dpauth.key
    kubectl -n ella create secret tls ella-smdpp-dppb --cert=dppb.pem --key=dppb.key
    kubectl -n ella create secret tls ella-smdpp-dptls --cert=dptls.pem --key=dptls.key
    ```

    Write `values.yaml`:

    ```yaml
    smdp:
      address: smdp.example.com
      ci:
        secretName: ella-smdpp-ci
        crlFiles:
          - ci.crl
    signing:
      dpauth:
        secretName: ella-smdpp-dpauth
      dppb:
        secretName: ella-smdpp-dppb
    es9plus:
      enabled: true
      tls:
        secretName: ella-smdpp-dptls
    ```

    Install the chart:

    ```sh
    helm install ella-smdpp oci://ghcr.io/ellanetworks/charts/ella-smdpp --namespace ella -f values.yaml
    ```

    Point `smdp.example.com` at the address of the `ella-smdpp-es9plus` Service:

    ```sh
    kubectl -n ella get service ella-smdpp-es9plus
    ```

=== "Binary"

    Download and extract the release tarball for your architecture:

    ```sh
    curl -fsSLO https://github.com/ellanetworks/esim/releases/download/v0.0.1/ella-smdpp-linux-amd64.tar.gz
    tar -xzf ella-smdpp-linux-amd64.tar.gz
    cd ella-smdpp-linux-amd64
    ```

    Start Ella SM-DP+:

    ```sh
    ./smdpp --config smdpp.yaml
    ```

Open `http://<host>:5040` in a browser and create the first user.
