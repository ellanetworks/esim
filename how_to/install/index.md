# Install

Choose one of the installation methods below.

Install the snap:

```
sudo snap install ella-esim
```

Start the service:

```
sudo snap start --enable ella-esim.smdppd
```

Edit the configuration file at `/var/snap/ella-esim/common/smdpp.yaml`, then restart the service:

```
sudo snap restart ella-esim.smdppd
```

Write a [configuration file](<https://docs.ellanetworks.com/esim/reference/config_file/index.md>) to `smdpp.yaml`, with `db.path` set to `/data/esim.db`.

Start the container:

```
docker run -d --name ella-esim \
  -p 5040:5040 \
  -v "$PWD/smdpp.yaml:/smdpp.yaml:ro" \
  -v ella-esim-data:/data \
  ghcr.io/ellanetworks/ella-smdpp:v0.0.1
```

Create the namespace:

```
kubectl create namespace ella
kubectl label namespace ella pod-security.kubernetes.io/enforce=restricted
```

Create Secrets with the CI certificate, its CRL and the SM-DP+ certificates. For test eUICCs, see [Mint Lab Certificates](<https://docs.ellanetworks.com/esim/how_to/mint_lab_certificates/index.md>).

```
kubectl -n ella create secret generic ella-smdpp-ci --from-file=ci.pem --from-file=ci.crl
kubectl -n ella create secret tls ella-smdpp-dpauth --cert=dpauth.pem --key=dpauth.key
kubectl -n ella create secret tls ella-smdpp-dppb --cert=dppb.pem --key=dppb.key
kubectl -n ella create secret tls ella-smdpp-dptls --cert=dptls.pem --key=dptls.key
```

Write `values.yaml`:

```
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

```
helm install ella-smdpp oci://ghcr.io/ellanetworks/charts/ella-smdpp --namespace ella -f values.yaml
```

Point `smdp.example.com` at the address of the `ella-smdpp-es9plus` Service:

```
kubectl -n ella get service ella-smdpp-es9plus
```

Download and extract the release tarball for your architecture:

```
curl -fsSLO https://github.com/ellanetworks/esim/releases/download/v0.0.1/ella-smdpp-linux-amd64.tar.gz
tar -xzf ella-smdpp-linux-amd64.tar.gz
cd ella-smdpp-linux-amd64
```

Start Ella SM-DP+:

```
./smdpp --config smdpp.yaml
```

Open `http://<host>:5040` in a browser and create the first user.
