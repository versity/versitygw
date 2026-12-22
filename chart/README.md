# versitygw Helm Chart

Versity is an S3-compatible storage gateway that proxies S3 API requests to a variety of backend storage systems.

> **Note**: the chart is currently in development state and breaking changes (with regards to the Helm values structure or the chart behavior) may occur until we reach a 1.0 release of the Helm chart.

## Overview

[versitygw](https://github.com/versity/versitygw) is an S3-compatible gateway that fronts POSIX filesystems, ScoutFS, S3, Azure Blob Storage, or custom plugin backends. This chart deploys versitygw on Kubernetes as a Deployment and Service, with optional support for TLS termination, Ingress, HTTPRoutes, certificate provisioning (via `cert-manager` CRDs), IAM, an Admin API, a browser-based WebUI, persistent storage, and NetworkPolicy.

## Prerequisites

- Kubernetes **1.19+**
- Helm **3.8+** (OCI registry support)
- optional: [cert-manager](https://cert-manager.io/) (required when any of `certificate.create`, `iam.standalone.certificate.create`, or `iamServer.private.certificate.create` is enabled)

## Installation

Basic installation (single user mode) with [posix backend](https://github.com/versity/versitygw/wiki/POSIX-Backend):

```bash
helm install my-versitygw oci://ghcr.io/versity/versitygw/charts/versitygw \
  --set auth.accessKey=myaccesskey \
  --set auth.secretKey=mysecretkey \
  --set gateway.backend.type=posix \
  --set persistence.enabled=true
```

> **Production note:** Passing credentials via `--set` stores them in Helm's release history. For production deployments, create a Kubernetes Secret in advance and reference it with `auth.existingSecret=<secret-name>`. The Secret must contain the keys `rootAccessKeyId` and `rootSecretAccessKey`.

## Upgrading

The versioning of this Helm chart and of `versitygw` itself are currently not coupled to each other.

By default, the Helm chart uses the `latest` tag for the versitygw container image.
For production and multi-replica deployment, it is strongly recommended to always pin a specific version, like so:

```yaml
# values.yaml

image:
  repository: ghcr.io/versity/versitygw
  tag: "v1.2.0"
```

To upgrade the `versitygw` version, only the `image.tag` value needs to be adjusted and the Helm charts needs to be re-deployed (with the same values), e.g.:

```sh
helm upgrade my-versitygw oci://ghcr.io/versity/versitygw/charts/versitygw \
  --reuse-values \
  --set image.tag=v1.3.1
```

To upgrade only the Helm chart, use the following command:

```sh
helm upgrade my-versitygw oci://ghcr.io/versity/versitygw/charts/versitygw \
  --reuse-values \
  --version 0.2.0
```

You can find the list of available Helm chart versions in the [GitHub packages page](https://github.com/versity/versitygw/pkgs/container/versitygw%2Fcharts%2Fversitygw/versions?filters%5Bversion_type%5D=tagged).

## Backend Storage

The `gateway.backend.type` value selects the storage backend. Use `gateway.backend.args` to pass backend-specific arguments. For the POSIX sidecar metadata store and POSIX/ScoutFS object versioning, prefer `gateway.backend.sidecarDir` and `gateway.backend.versioningDir`; the chart mounts those directories from persistent storage and wires the corresponding backend environment variables automatically.

| Backend | Description | Example `gateway.backend.args` |
|---------|-------------|--------------------------------|
| [posix](https://github.com/versity/versitygw/wiki/POSIX-Backend) | POSIX-compatible local or network filesystem (default) | `/mnt/data` |
| [scoutfs](https://github.com/versity/versitygw/wiki/ScoutFS-Backend) | [ScoutFS](https://scoutfs.org/) high-performance filesystem | `/mnt/scoutfs` |
| [s3](https://github.com/versity/versitygw/wiki/S3-Backend) | Proxy to an existing S3-compatible object store | `--access KEY --secret SECRET --endpoint https://s3.example.com` |
| [azure](https://github.com/versity/versitygw/wiki/AzureBlob-Backend) | Azure Blob Storage | `--account myaccount --access-key mykey` |
| [plugin](https://github.com/versity/versitygw/wiki/Plugin-Backend) | Custom backend via shared library plugin | `/path/to/plugin.so` |

Example for POSIX with sidecar metadata:

```yaml
gateway:
  backend:
    type: posix
    args: /mnt/data
    sidecarDir: /mnt/metadata
```

Example for POSIX or ScoutFS with object versioning enabled:

```yaml
gateway:
  backend:
    type: posix
    args: /mnt/data
    versioningDir: /mnt/versioning
```

Example for POSIX on a ZFS dataset mounted with `snapdir=visible`, where the `.zfs` control directory has to stay out of the listings:

```yaml
gateway:
  backend:
    type: posix
    args: "--exclude-dirs .zfs /mnt/data"
```

### Azure meta container

The azure backend stores each bucket's ACL, policy, CORS, website and tagging configuration in the bucket's container metadata, which Azure limits to 8KB in total. A large bucket policy, for example one with many prefix-scoped statements, then fails with `MetadataTooLarge`. Set `gateway.backend.metaContainer` to store these settings as blobs in a dedicated container instead:

```yaml
gateway:
  backend:
    type: azure
    args: "--account myaccount --access-key mykey"
    metaContainer: vgw-meta
```

- The gateway creates the container at startup if it does not exist. The Azure credentials need to read, write and delete blobs in it, and to create it unless you create it beforehand. The container is hidden from bucket listings and cannot be accessed through the gateway.
- Choose a name that is not an existing bucket. The bucket's owner could have stored objects named like the settings of other buckets, so the gateway refuses to start with a bucket as its meta container.
- Existing buckets keep working: a setting is read from the container metadata until it is next written, and then moves to the meta container.
- Keep the value on every upgrade. Clearing or renaming it hides the settings already stored there, so buckets lose their owners and policies until it is restored. `helm upgrade` without `--reuse-values` or your values file resets it.
- During a `RollingUpdate`, old and new pods serve requests side by side, even with one replica. A setting written through a new pod moves out of the container metadata, so old pods stop seeing it, and a write through an old pod after that is ignored by the new ones. Use `strategy.type=Recreate` for the upgrade that turns the meta container on, or make no bucket setting changes until the rollout completes.
- All state stays in Azure, so the deployment remains stateless and can run several replicas.
- It needs a versitygw image newer than v1.10.0. Older images ignore it and keep using the container metadata.

### Server-side encryption

The posix and scoutfs backends can encrypt object data at rest. Set `gateway.backend.sseKeys` to turn it on, and `gateway.backend.sseKmsKeys` to add KMS keys of your own:

```yaml
gateway:
  backend:
    type: posix
    args: /mnt/data
    sseKeys:
      existingSecret: sse-keys
    sseKmsKeys:
      existingSecret: sse-kms-keys
```

Each Secret holds a key file: `sse.keys` has one key per line, 32 random bytes in base64, and `sse-kms.keys` has a key ID of your choice, a space and such a key per line. The chart takes no literal key value, since Helm release history would keep it:

```bash
kubectl create secret generic sse-keys \
  --from-file=sse.keys=<(openssl rand -base64 32)
kubectl create secret generic sse-kms-keys \
  --from-file=sse-kms.keys=<(echo "my-key $(openssl rand -base64 32)")
```

One Secret can hold both files, and `volumeName` mounts a volume from `extraVolumes` instead of a Secret.

- **What it does**: the gateway encrypts the data of every new object with AES-256-GCM, as S3 does by default, and serves the bucket encryption configuration, SSE-S3, SSE-KMS (`aws:kms` and `aws:kms:dsse`) and SSE-C. Objects stored before stay unencrypted and readable. Object names, metadata and tags are not encrypted. At startup the gateway logs `Server side encryption enabled with keys:` and the IDs of the keys.
- **Keep a copy of the keys outside the cluster.** Without the keys the encrypted objects cannot be read. Keeping the keys and the data volume on the same storage protects nothing, since whoever has both reads the objects.
- **Keep the values on every upgrade.** With `sseKeys` cleared the gateway serves no encrypted object and stores new ones unencrypted. `helm upgrade` without `--reuse-values` or your values file resets it.
- **KMS keys**: `sseKmsKeys` is optional and needs `sseKeys`. Requests and bucket encryption configurations name a key by its ID. Without the file, SSE-KMS uses the first key of `sseKeys`, which is reported as `alias/aws/s3`. A key has no permissions of its own: everyone who may read an object can read it.
- **SSE-C needs HTTPS**: an SSE-C request carries its key in the headers, so the gateway takes it over HTTPS only, which `tls.enabled=true` provides. Behind an ingress or gateway that terminates TLS the request reaches the pod over plain HTTP and is refused. Set `gateway.sseCAllowHttp=true` to accept it there: the key then travels unencrypted between the proxy and the pod.
- **Replacing a key**: the first key in `sse.keys` encrypts and every key decrypts. Add the new key below the first and reload, then move it to the top and reload again, so that every pod has the key before any of them encrypts with it. To reload, restart the Deployment or signal the gateway with SIGHUP from a sidecar (`shareProcessNamespace`): it logs `sse keys reloaded:` and the IDs, and keeps the keys it had if a file is not valid. Keep the old key in the file for as long as there are objects encrypted with it. A KMS key is replaced the same way, by a line with the same ID and the new key in front of the old one.
- **Metadata storage**: the backend needs extended attributes on the data volume, or `gateway.backend.sidecarDir`. The gateway refuses to start with the keys and `--nometa`.
- **Other backends**: the chart fails to render with these values and the s3, azure or plugin backend, which would ignore the keys and store the objects unencrypted.
- It needs a versitygw image newer than v1.12.0. Older images ignore the keys and store the objects unencrypted, without the startup log line above.

## Optional Features

| Feature | Key values |
|---------|------------|
| **TLS** | `tls.enabled=true` — serve HTTPS; supply a TLS Secret via `certificate.secretName`, let cert-manager provision one, or mount certificates from a volume in `extraVolumes` via `certificate.volumeName`. `tls.bodyBufferSize` sets the size in bytes of the buffer each object download over TLS is copied through (default 1 MiB); every download in progress holds one, so lower it when the pod memory limit is tight |
| **TLS policy** | `tls.minVersion` (`"1.2"` or `"1.3"`) and `tls.groups` (a list, e.g. `[X25519MLKEM768, secp256r1]`) restrict all gateway HTTPS listeners. Defaults are TLS 1.2 minimum and Go's default groups. Setting the policy does not enable TLS on a plaintext listener |
| **cert-manager** | `certificate.create=true`, `certificate.issuerRef`, `certificate.dnsNames` |
| **Ingress** | `ingress.enabled=true`, `ingress.className`, `ingress.hosts`, `ingress.tls` |
| **HTTPRoute** | `httpRoute.enabled=true` — Gateway API successor to Ingress for S3 API; also `admin.httpRoute.enabled=true` and `webui.httpRoute.enabled=true` to expose the admin API and/or WebUI |
| **Admin API** | `admin.enabled=true` — exposes a separate management API on `admin.port` (default `7071`); `admin.pathPrefix` (e.g. `/admin`) serves it under a path prefix, on the S3 port when `admin.enabled=false` — see [Serving Under One Hostname](#serving-under-one-hostname) |
| **WebUI** | `webui.enabled=true` — browser-based management UI on `webui.port` (default `8080`); set `webui.apiGateways` and `webui.adminGateways` to your externally reachable endpoints, and `webui.iamGateways` when `iam.type=standalone` so the login page offers the IAM service (the WebUI then ignores the admin API entirely — the IAM service manages users, and buckets are managed over the S3 API). `webui.pathPrefix` serves it under a path on `webui.port`; `webui.s3Prefix` also serves it on the S3 port. `webui.oidc.*` adds single sign-on — see [WebUI Single Sign-On](#webui-single-sign-on) |
| **Website Hosting** | `website.enabled=true` — static website hosting endpoint on `website.port` (default `8090`); optionally set `website.domain` for virtual-host routing (e.g. `example.com`), or omit it for catch-all mode where the full hostname is the bucket name |
| **IAM** | `iam.enabled=true` — identity and access management. `iam.type=internal` (default) stores accounts in a flat file under `iam.dir`, alongside backend data or on its own PVC with `iam.persistence.enabled=true`; `iam.type=standalone` delegates to a separate standalone IAM API service — see [Standalone IAM Service](#standalone-iam-service) below; `iam.type=azure` stores accounts in a `users.json` blob of an existing Azure Blob Storage container (`iam.azure.container`), shared by every replica, with credentials from `iam.azure.credentials.existingSecret` or the Azure default credential chain (e.g. AKS workload identity). Other IAM backends (S3, LDAP, Vault, FreeIPA) can be configured through `extraEnv` |
| **Server-side encryption** | `gateway.backend.sseKeys.existingSecret` — encrypts object data at rest on the posix and scoutfs backends with keys from a Secret you create, and enables the bucket encryption configuration, SSE-S3, SSE-KMS and SSE-C; `gateway.backend.sseKmsKeys.existingSecret` adds KMS keys of your own, and `gateway.sseCAllowHttp=true` accepts SSE-C behind a proxy that terminates TLS — see [Server-side encryption](#server-side-encryption) |
| **Internal IAM encryption** | `iam.encryption.existingSecret` — encrypts the `iam.type=internal` account file at rest with keys from a Secret you create, or from a volume in `extraVolumes` via `iam.encryption.volumeName`; `iam.encryption.migrate=true` encrypts an account file that already exists — see [Internal IAM Encryption](#internal-iam-encryption) |
| **Persistence** | `persistence.enabled=true` — provisions a PVC for backend data and IAM storage (unless `iam.persistence.enabled=true`); defaults to `10Gi`, or uses a hostPath volume specified by `persistence.hostPath` |
| **NetworkPolicy** | `networkPolicy.enabled=true` — restricts ingress to selected pods/namespaces; allows all egress |
| **Any signing region** | `gateway.allowAnyRegion=true` — accept requests signed for any region, not only `gateway.region`, and CreateBucket requests with any location constraint; `gateway.region` is still the region returned to clients |
| **Shared bucket listing** | `gateway.listBucketsScope` — `owned` (default) lists only a user's own buckets, as in AWS; `accessible` also lists buckets shared with the user through an ACL or bucket policy (public grants don't count); `all` lists every bucket. Root and admin users always list every bucket. Applies to IAM backends without identity policies; must be `owned` with `iam.type=standalone` |
| **Debug logging** | `gateway.logLevel` — `silent` (default), `debug` (request/response logging, secrets masked), or `unsafe` (unmasked, local troubleshooting only) |
| **Pod extension hooks** | `initContainers`, `extraContainers`, `extraVolumes`, `extraVolumeMounts`, `command`, and `shareProcessNamespace` (and the same under `iamServer`) — add sidecars such as a certificate rotator (e.g. spiffe-helper) that signals the gateway with SIGHUP, or an OIDC discovery provider next to the IAM server |
| **Scheduling** | `nodeSelector`, `affinity`, `tolerations`, and `topologySpreadConstraints` — control pod placement and spread replicas across nodes/zones for high availability |
| **Extra objects** | `extraObjects` — additional manifests deployed with the release, for objects the chart does not template itself (e.g. a PersistentVolume for an existing share, a cert-manager CA Issuer for the standalone IAM mTLS certificates, or a Gateway API ListenerSet); entries may be maps or strings and are rendered through `tpl` |

## Serving Under One Hostname

The WebUI and admin API can share the S3 API's hostname under path prefixes instead of needing hostnames of their own. The simplest setup serves all three on the S3 port, so the existing S3 `ingress` or `httpRoute` covers them:

```yaml
admin:
  pathPrefix: /admin       # admin API on the S3 port under /admin
webui:
  s3Prefix: /ui            # WebUI on the S3 port under /ui
  apiGateways:
    - https://s3.example.com
  # adminGateways defaults to apiGateways plus admin.pathPrefix
```

With `admin.enabled=true` and `webui.enabled=true`, set `admin.pathPrefix` and `webui.pathPrefix` instead, and route those paths to the admin and WebUI ports: `servicePort: admin` / `servicePort: webui` on `ingress.hosts[].paths[]`, or `backendPort` set to `admin.port` / `webui.port` (e.g. `7071` / `8080`) on `httpRoute.rules[]`. Set `webui.adminGateways` to the prefixed URL, e.g. `https://s3.example.com/admin`.

Admin requests are signed over the full path, so the proxy must forward the prefix unchanged. If it strips or rewrites the prefix, admin requests fail. A bucket whose name matches a prefix served outside the S3 API (`webui.s3Prefix`, or a path routed to the admin or WebUI port) is unreachable on that hostname.

## Internal IAM Encryption

With `iam.type=internal` the accounts live in `users.json` on the IAM volume, and by default whoever can read that volume, a snapshot of it or a backup of it reads every access key and secret key. `iam.encryption` encrypts the file and its backup as a whole with XAES-256-GCM, so the secret keys, and the names and roles of the accounts, are readable only with the key, and a file that was changed without the key is refused instead of read.

```yaml
iam:
  enabled: true
  type: internal
  encryption:
    existingSecret: iam-encryption-keys
```

The Secret holds the key file under the key `iam-encryption.keys`: one key per line, 32 random bytes in base64. The chart takes no literal key value, since Helm release history would keep it:

```bash
kubectl create secret generic iam-encryption-keys \
  --from-file=iam-encryption.keys=<(openssl rand -base64 32)
```

Key points:

- **Keep a copy of the key outside the cluster.** Without the key the accounts cannot be read, and the gateway does not start. Keeping the key and the IAM volume on the same storage protects nothing, since whoever has both reads every secret.
- **Internal IAM only**: the chart fails to render with `iam.encryption` and any other `iam.type`, and the gateway refuses to start with the keys and any other IAM backend.
- **Existing accounts**: a gateway given the keys refuses to start on a `users.json` that is not encrypted. Set `iam.encryption.migrate=true` for the one upgrade that turns encryption on: the gateway encrypts the file and its backup at startup and logs it. Then set it back to `false`. While it is on, whoever can write the IAM volume can have a `users.json` of their own read at the next start. If the gateway cannot write the backup it does not start, and the next start finishes the backup, with `migrate` on or off. A new installation does not need it. Snapshots and backups taken before still hold the unencrypted file, so change the secret keys of the accounts if those copies are not trusted.
- **Replacing a key**: the first key in the file encrypts and every key decrypts. Put the new key first with the old one below it, then restart the Deployment, or signal the gateway with SIGHUP from a sidecar (`shareProcessNamespace`). The gateway encrypts the data with the new key and logs `users.json is encrypted with key <id>`. Then remove the old key and reload again. A key file without the key in use stops the gateway from starting, and is refused on SIGHUP while the keys already loaded stay in use.
- **Turning it off**: decrypt the accounts file with the gateway stopped, then upgrade with `iam.encryption` removed. See [Converting the accounts file offline](#converting-the-accounts-file-offline).
- **Accounts on `emptyDir`**: with `iam.persistence.enabled=false` and `persistence.enabled=false` the accounts are on the pod's `emptyDir`, which is deleted with the pod, so every step that replaces the pod deletes them: the upgrade that sets or removes `iam.encryption`, with `migrate` or without it, a restart to load new keys (send SIGHUP instead), and the offline conversion below. Before such an upgrade, keep the access and secret keys of the accounts, for example by copying `users.json` out of the pod with `kubectl cp` and decrypting it with `versitygw utils decrypt-iam` if it is encrypted, and create the accounts again after it with `versitygw admin create-user`.
- **What it does not cover**: accounts are decrypted in the gateway's memory, the root credentials stay in their own Secret, and an older copy of the encrypted file put back in place is read like the current one.

### Converting the accounts file offline

`versitygw utils decrypt-iam` replaces the encrypted `users.json` and its backup with their JSON, and `versitygw utils encrypt-iam` does the reverse. Do not run them in a gateway pod while the gateway serves: a gateway that changes an account during the conversion writes back the file as it read it, encrypted or not, and the next pod then does not start. Stop the gateway first, and run the conversion in a one-off pod that mounts the IAM volume and the key Secret. Below, `<fullname>` is the release name, followed by `-versitygw` unless the release name already contains it.

This needs the accounts on storage that outlives the pod: an IAM PVC (`iam.persistence.enabled=true`), the data PVC, or `persistence.hostPath`. With the accounts on the pod's `emptyDir`, stopping the gateway in step 1 deletes them, so do not follow these steps; see **Accounts on `emptyDir`** above.

1. Stop the gateway, and wait until none of its pods is left, terminating ones included. With `persistence.hostPath`, note the node in the `NODE` column first:

   ```bash
   kubectl get pods -l app.kubernetes.io/instance=<release> -o wide
   kubectl scale deploy/<fullname> --replicas=0
   kubectl get pods -l app.kubernetes.io/instance=<release>
   ```

2. Run the conversion with the gateway's image, as the user the gateway runs as (the chart's default `securityContext` below). With `iam.persistence.enabled=true` the IAM volume is the PVC `iam.persistence.claimName`, or `<fullname>-gateway-iam` when that is not set. Otherwise it is the `iam` directory of the data volume: the PVC `persistence.claimName`, or `<fullname>-data` when that is not set, or the `persistence.hostPath` directory. A hostPath is a directory on one node, so run the pod on the node noted in step 1, unless the path is the same shared storage on every node:

   ```yaml
   apiVersion: v1
   kind: Pod
   metadata:
     name: versitygw-decrypt-iam
   spec:
     restartPolicy: Never
     # nodeName: <node>   # with persistence.hostPath, the node from step 1
     securityContext:
       seccompProfile:
         type: RuntimeDefault
     containers:
       - name: decrypt-iam
         image: ghcr.io/versity/versitygw:<tag>   # the gateway's image
         securityContext:
           allowPrivilegeEscalation: false
           capabilities:
             drop: ["ALL"]
           readOnlyRootFilesystem: true
           runAsNonRoot: true
           runAsUser: 1000
           runAsGroup: 1000
         args:
           - utils
           - decrypt-iam
           - --iam-dir=/mnt/iam
           - --iam-encryption-keys=/iam-encryption-keys/iam-encryption.keys
         volumeMounts:
           - name: iam
             mountPath: /mnt/iam
             # subPath: iam   # with the accounts on the data volume
           - name: keys
             mountPath: /iam-encryption-keys
             readOnly: true
     volumes:
       - name: iam
         persistentVolumeClaim:
           claimName: <fullname>-gateway-iam   # or the data PVC
         # hostPath:                           # with persistence.hostPath, instead
         #   path: <persistence.hostPath>      # of persistentVolumeClaim
       - name: keys
         secret:
           secretName: iam-encryption-keys   # iam.encryption.existingSecret
   ```

   ```bash
   kubectl apply -f decrypt-iam.yaml
   kubectl get pod versitygw-decrypt-iam    # until STATUS is Completed, or Error
   kubectl logs pod/versitygw-decrypt-iam
   kubectl delete pod/versitygw-decrypt-iam
   ```

   The log names each file it decrypted. If the pod ends in `Error`, the log says why: once that is fixed, running the pod again finishes what the first run left undone.

3. Upgrade the release with `iam.encryption` removed, and scale the Deployment back to the replicas it had, if the upgrade has not.

To encrypt a volume offline instead of with `iam.encryption.migrate`, run `encrypt-iam` the same way, and upgrade with `iam.encryption` set.

## Standalone IAM Service

In addition to `iam.type=internal` (flat-file IAM stored inside the gateway pod), the chart can deploy the standalone IAM API server — an AWS-compatible IAM Query API — as its own Deployment with separate public and private Services, and configure one or more gateways to use it via `iam.type=standalone`.

```yaml
iam:
  enabled: true
  type: standalone
  standalone:
    # Left empty here: auto-targets the in-chart private IAM Service below.
    certificate:
      create: true
      issuerRef:
        kind: ClusterIssuer
        name: internal-ca

iamServer:
  enabled: true
  storage:
    type: internal   # or vault
  private:
    certificate:
      create: true
      issuerRef:
        kind: ClusterIssuer
        name: internal-ca
```

Key points:

- **Independent scaling**: `iamServer` is a separate Deployment (`iamServer.replicaCount`), so it can be centralized and scaled independently of the gateway. Manage users/roles/policies against its public control-plane API (`iamServer.port`, default `7070`) using the AWS CLI/SDK. It reuses the gateway root Secret by default; set `iamServer.auth.existingSecret` to separate the control-plane identity, and point `iam.standalone.credentials.existingSecret` at the corresponding client identity.
- **Storage**: `iamServer.storage.type` is `internal` (file-backed, needs `iamServer.persistence`, is limited to one replica, and always uses a `Recreate` rollout) or `vault` (`iamServer.storage.vault.*`, centralized and required if `iamServer.replicaCount > 1`).
- **Separate Services**: `iamServer.service.type` applies only to the public control-plane Service. The private listener is exposed by a separate, always-`ClusterIP` Service, so selecting `NodePort` or `LoadBalancer` does not publish the private port. Enable `iamServer.tls` before exposing the public API outside a trusted network.
- **Private mTLS endpoint**: gateways reach the standalone IAM service over a private endpoint (`iamServer.private.port`, default `7443`) that always requires mutual TLS on TCP. Provide certificates either via `existingSecret` (bring your own `tls.crt`/`tls.key`/`ca.crt`), `certificate.create=true` to auto-provision via cert-manager, or `certificate.volumeName` to mount a volume from `extraVolumes`/`iamServer.extraVolumes` that another container keeps populated (e.g. SPIFFE X509-SVIDs written by spiffe-helper).
- **IAM TLS policy**: `iamServer.tls.minVersion` and `iamServer.tls.groups` restrict IAM's HTTPS listeners. They apply to the private mTLS endpoint even when `iamServer.tls.enabled` is `false` and the public API serves HTTP.
- **Shared CA requirement**: when using cert-manager auto-provisioning, `iamServer.private.certificate.issuerRef` and `iam.standalone.certificate.issuerRef` **must reference the same CA-type issuer** (an `Issuer`/`ClusterIssuer` of kind `CA`, or a Vault issuer) — one that populates `ca.crt` in the resulting Secret. Both sides verify their peer using their own certificate's `ca.crt`, which only works when both certificates share the same issuing CA.
- **External IAM service**: to point a gateway at a standalone IAM service deployed outside this chart (or by a separate chart release), set `iam.standalone.endpoint` to its `host:port` and provide the mTLS material via `iam.standalone.certificate.existingSecret`.
- **OIDC identity providers**: `AssumeRoleWithWebIdentity` only trusts an OIDC provider reachable over verified https at a publicly routable address on the implicit `:443`. An in-cluster provider satisfies none of that, so `iamServer.oidc.allowPrivateEndpoints` permits private/loopback addresses and an explicit port (a SPIRE OIDC discovery provider on a ClusterIP `Service`), and `iamServer.oidc.allowInsecureTransport` additionally permits plaintext `http://` providers and drops TLS verification (the same provider bound to `127.0.0.1` as a sidecar). Each relaxes real protections — see the comments in `values.yaml` — so enable only the one your topology needs. `iamServer.oidc.discoveryUrls` is the narrower alternative for a provider that is public but reachable in-cluster: it moves only one provider's discovery fetch to an address you name (private addresses included, without `allowPrivateEndpoints`), while tokens keep naming their public issuer.
- **Stateless STS sessions**: by default each session that `AssumeRole` and `AssumeRoleWithWebIdentity` issue is a record in the IAM store, limited to 1000 per role. `iamServer.sessionTokenKeys.existingSecret` names a Secret you create that holds the session token key file under `session-token.keys` (one key per line, 32 random bytes in base64), or `iamServer.sessionTokenKeys.volumeName` a volume from `iamServer.extraVolumes` that provides that file. With the keys the IAM server accepts sessions sealed into their session token, and `iamServer.statelessSessions=true` makes it issue them, so issuing a session writes nothing to storage and the per-role limit does not apply. Only the IAM server pods mount the keys; gateways never hold them. With more than one replica, roll the keys out first and set `statelessSessions` in a later upgrade, so that no replica is handed a token it has no key for. Whoever holds a key can forge a session of any role, so the chart takes no literal key value — see the comments in `values.yaml` for creating the Secret and rotating a key.
- **WebUI access**: to manage IAM users from the WebUI, set `webui.iamGateways` to the URL a browser can reach `iamServer` on, and `iamServer.corsAllowOrigin` to the WebUI's own origin. Every WebUI call to the IAM API is cross-origin, so without `corsAllowOrigin` the browser blocks it and the WebUI's IAM navigation silently never appears.
- **Secret rotation**: both processes re-read their TLS certificates and CA bundles, the private mTLS material on both sides included, on SIGHUP, so a certificate rotator sidecar sharing the process namespace (`shareProcessNamespace`) can rotate them in place. The IAM server re-reads its session token key file on SIGHUP as well, and a gateway its IAM encryption key file (`iam.encryption`) and its server-side encryption key files (`gateway.backend.sseKeys` and `sseKmsKeys`). Environment-based credentials are read only at startup: after a referenced Secret rotates, restart both Deployments or configure a Secret-reloader controller through `deploymentAnnotations` and `iamServer.deploymentAnnotations`.

## WebUI Single Sign-On

`webui.oidc` adds a "Sign in with SSO" button to the WebUI login page. The browser signs in at an OpenID Connect provider (Keycloak, authentik, Okta, Entra ID, ...) with the authorization code flow and PKCE, then exchanges the ID token for temporary credentials with `AssumeRoleWithWebIdentity` on the standalone IAM service. The access-key form stays available.

```yaml
iam:
  enabled: true
  type: standalone
iamServer:
  enabled: true
  corsAllowOrigin: https://s3.example.com      # the WebUI's origin
webui:
  s3Prefix: /ui
  apiGateways:
    - https://s3.example.com
  iamGateways:
    - https://iam.example.com
  oidc:
    issuer: https://auth.example.com/realms/main
    clientId: versitygw-webui
    roleArn: arn:aws:iam::000000000000:role/webui-users
```

- **At the provider**: register a public client (no client secret) with the authorization code flow and PKCE S256. Its redirect URI is the login page URL, here `https://s3.example.com/ui/`, unless `webui.oidc.redirectUri` overrides it; register the same URL as a post-logout redirect URI. Allow the WebUI origin for CORS (Keycloak "Web origins"), since the browser calls the token endpoint directly.
- **On the IAM service**: register the provider with `CreateOpenIDConnectProvider`, using the same issuer URL and the client ID in its client ID list, and create the role with a trust policy that federates that provider (typically conditioned on `<issuer>:aud` and claims such as `groups`).
- **Roles**: role permission policies do not see token claims, so per-group permissions need one role per group. Set `webui.oidc.roleClaim` to a claim the provider fills with the user's role ARNs; with several, the user picks one at sign-in. `webui.oidc.roleArn` is the role used otherwise.
- **Session renewal**: with a refresh token the WebUI renews credentials in the background; without one it warns before the session ends and sends the user back through the provider. Some providers only issue refresh tokens when `webui.oidc.scopes` includes `offline_access`.
- **Bucket CORS**: SSO requests carry `X-Amz-Security-Token`. A bucket with its own CORS configuration must list it in `AllowedHeaders` (or allow `*`).

## Scaling and Persistence

By default, this chart enables persistence via a `PersistentVolumeClaim` (PVC) to ensure data consistency and prevent data loss. 

Alternatively, you may use [hostPath volume](https://kubernetes.io/docs/concepts/storage/volumes/#hostpath) by setting the `persistence.hostPath` value.
As a general rule, this setup should only be used if all nodes in the cluster have access to the same data (e.g. NFS share is mounted on all nodes) or for single-node use cases.
Special care must be taken particularly when using multiple replicas with such a setup, since Versity does not perform internal data replication ("clustering").

### Horizontal Scaling (replicas > 1)

When scaling `versitygw` horizontally by setting `replicaCount` greater than 1, special care must be taken regarding the storage backend:

- **POSIX**: This backend stores state on the filesystem.
    - Using **ReadWriteOnce (RWO)**: All replicas must be scheduled on the **same Kubernetes node** to share the same volume. This is useful for process-level concurrency (e.g., when using high-performance local block storage) but limits high availability across nodes.
    - Using **ReadWriteMany (RWX)**: Replicas can be distributed across **multiple nodes** in the cluster. This is the recommended approach for true horizontal scaling and high availability. When using RWX, it is also recommended to use pod anti-affinity (via `affinity` in `values.yaml`) or topology spread constraints (via `topologySpreadConstraints` in `values.yaml`) to ensure pods are distributed across nodes/zones.
- **IAM**: `iam.type=internal` is limited to a single gateway replica because its file store does not coordinate concurrent writers. Use standalone IAM with Vault storage, LDAP, Vault-direct, Azure Blob Storage, or another external IAM backend before scaling the gateway above one replica. Each replica caches accounts for `iam.cacheTtl` seconds, so a deleted account or a changed secret can keep working on the other replicas for up to that long.
- **Stateless Backends (S3, Azure)**: If you are using a stateless storage backend (e.g. proxying to another S3 store) **and** you are either not using IAM or using an external IAM provider (e.g. LDAP, Vault), persistence can be safely disabled by setting `persistence.enabled=false`. With `iam.type=internal`, set `iam.persistence.enabled=true` to keep the IAM data on its own smaller PVC.

### Deployment Strategy

By default, the `RollingUpdate` [strategy](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#strategy) is used.
If **ReadWriteOnce (RWO)** volumes are used and pods may be scheduled onto different nodes, rollouts may become 
stuck because the replacement pod cannot start. Consider setting `strategy.type=Recreate` in this case.

## Configuration

See [`values.yaml`](./values.yaml) for the full list of parameters and their defaults.
