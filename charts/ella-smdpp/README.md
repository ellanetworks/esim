# Ella eSIM Helm Chart

[Ella eSIM](https://docs.ellanetworks.com/esim/) is an SM-DP+ for remote eSIM provisioning. This chart deploys Ella eSIM as a standalone node.

## Install

```bash
kubectl create namespace ella
kubectl label namespace ella pod-security.kubernetes.io/enforce=restricted
helm install ella-smdpp oci://ghcr.io/ellanetworks/charts/ella-smdpp --namespace ella
```

ES9+ for profile downloads, with the SM-DP+ certificates in Secrets:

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

See [Install](https://docs.ellanetworks.com/esim/how_to/install/).

## Upgrade from the ella-esim chart

Keep the resource names, and so the data volume, of a release installed from the `ella-esim` chart:

```bash
helm upgrade ella-esim oci://ghcr.io/ellanetworks/charts/ella-smdpp --namespace ella --reset-then-reuse-values --set nameOverride=ella-esim
```

## Values

| Key | Default | Description |
|-----|---------|-------------|
| `config` | logging at `info` | [Configuration file](https://docs.ellanetworks.com/esim/reference/config_file/) content, merged over the database, API, encryption, SM-DP+, signing, ES9+ and ES2+ settings that the chart sets. |
| `service.type` | `ClusterIP` | Type of the `<release>` Service, for the API on port `5040`. |
| `service.externalTrafficPolicy` | | External traffic policy, when `service.type` is `NodePort` or `LoadBalancer`. |
| `service.annotations` | `{}` | Annotations of the `<release>` Service. |
| `api.tls.secretName` | | `kubernetes.io/tls` Secret for HTTPS served by the pod itself. The probes and `helm test` then use HTTPS. With an Ingress, set the controller's annotation for HTTPS to the backend. |
| `smdp.address` | | SM-DP+ fully qualified domain name, with an optional port. Sets `smdp` in the configuration file. |
| `smdp.ci.secretName` | | Secret that holds the certificate issuer (CI) certificates and CRL files. Required with `smdp.address`. |
| `smdp.ci.certificates` | `[ci.pem]` | Keys of `smdp.ci.secretName` that hold a CI certificate, in PEM or DER. |
| `smdp.ci.crlFiles` | `[]` | Keys of `smdp.ci.secretName` that hold a CRL file. Empty downloads the CRLs. |
| `signing.dpauth.secretName` | | `kubernetes.io/tls` Secret with CERT.DPauth.ECDSA and its private key. Required with `es9plus.enabled`. |
| `signing.dppb.secretName` | | `kubernetes.io/tls` Secret with CERT.DPpb.ECDSA and its private key. Required with `es9plus.enabled`. |
| `es9plus.enabled` | `false` | Listen for ES9+ on container port `5043`, exposed on port `443` by the `<release>-es9plus` Service. |
| `es9plus.tls.secretName` | | `kubernetes.io/tls` Secret with CERT.DP.TLS and its private key. Required with `es9plus.enabled`. |
| `es9plus.service.type` | `LoadBalancer` | Type of the `<release>-es9plus` Service. |
| `es9plus.service.externalTrafficPolicy` | `Local` | External traffic policy, when `es9plus.service.type` is `NodePort` or `LoadBalancer`. `Local` keeps the LPA address for the [ES9+ limits](https://docs.ellanetworks.com/esim/reference/connectivity/#load-balancers). |
| `es9plus.service.annotations` | `{}` | Annotations of the `<release>-es9plus` Service. |
| `es2plus.enabled` | `false` | Listen for ES2+ on port `5041`, exposed by the `<release>-es2plus` Service. Needs `es9plus.enabled`. |
| `es2plus.tls.secretName` | | `kubernetes.io/tls` Secret with the ES2+ certificate, with a NIST P-256 key and both the `serverAuth` and `clientAuth` extended key usages. Required with `es2plus.enabled`. |
| `es2plus.service.type` | `ClusterIP` | Type of the `<release>-es2plus` Service. |
| `es2plus.service.externalTrafficPolicy` | | External traffic policy, when `es2plus.service.type` is `NodePort` or `LoadBalancer`. |
| `es2plus.service.annotations` | `{}` | Annotations of the `<release>-es2plus` Service. |
| `encryption.secretName` | | Secret that holds the encryption key in its `key` key. Without it, the chart generates the key in the `<release>-encryption` Secret, which uninstalling the release keeps. Required with `helm template` and tools that render with it, such as Argo CD, which generate a new key on every render. Unused when `config.encryption.key` is set. |
| `encryption.previousSecretName` | | Secret that holds the previous encryption key in its `key` key, while changing the encryption key. |
| `ingress.enabled` | `false` | Create an Ingress that exposes the API and UI. |
| `ingress.className` | | IngressClass name. Empty uses the cluster default. |
| `ingress.host` | | Host name of the API and UI. Required when the Ingress is enabled. |
| `ingress.annotations` | `{}` | Ingress annotations, e.g. for cert-manager. |
| `ingress.tls` | `[]` | Ingress TLS entries, each with `secretName` and `hosts`. |
| `networkPolicy.enabled` | `true` | Create a NetworkPolicy that admits the API, ES9+ and ES2+ from the peers in their `from` lists, or from anywhere when a list is empty. |
| `networkPolicy.api.from` | `[]` | NetworkPolicyPeers admitted to the API port `5040`. Empty admits any source. `helm test` and Prometheus scrapes reach this port. |
| `networkPolicy.es9plus.from` | `[]` | NetworkPolicyPeers admitted to the ES9+ port `5043`, when `es9plus.enabled` is `true`. Empty admits any source. `helm test` reaches this port. |
| `networkPolicy.es2plus.from` | `[]` | NetworkPolicyPeers admitted to the ES2+ port `5041`, when `es2plus.enabled` is `true`. Empty admits any source. |
| `serviceMonitor.enabled` | `false` | Create a Prometheus Operator ServiceMonitor for `/api/v1/metrics` on the `<release>` Service. |
| `serviceMonitor.interval` | `30s` | Scrape interval. |
| `serviceMonitor.labels` | `{}` | Extra ServiceMonitor labels. |
| `persistence.size` | `10Gi` | Size of the data volume. |
| `persistence.storageClassName` | default StorageClass | StorageClass of the data volume. |
| `resources` | 500m CPU, 256 MiB requested; 2 CPU, 512 MiB limit | Container resources. |
| `image.repository` | `ghcr.io/ellanetworks/ella-smdpp` | Image repository. |
| `image.tag` | chart `appVersion` | Image tag. |
| `image.tagSuffix` | | Suffix appended to the image tag. `-ubi` selects the image based on the Red Hat Universal Base Image. |
| `image.digest` | | Image digest. Takes precedence over `image.tag`. |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy. |
| `imagePullSecrets` | `[]` | Image pull secrets. |
| `serviceAccount.create` | `true` | Create a service account. |
| `serviceAccount.name` | `<release>` | Service account name. |
| `serviceAccount.annotations` | `{}` | Service account annotations. |
| `nodeSelector` | `{}` | Node selector. |
| `tolerations` | `[]` | Tolerations. |
| `affinity` | `{}` | Affinity. |
| `priorityClassName` | | Priority class. |
| `podAnnotations` | `{}` | Extra pod annotations. |
| `podLabels` | `{}` | Extra pod labels. |
| `nameOverride` | | Overrides the chart name. |
| `fullnameOverride` | | Overrides the resource name prefix. |
| `tests.image.repository` | `registry.access.redhat.com/ubi10/ubi-minimal` | Image of the `helm test` pod. |
| `tests.image.tag` | `10.2` | Tag of the `helm test` image. |
