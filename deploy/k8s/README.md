# Running burrow on Kubernetes

Yes, with one caveat worth stating before the steps: Kubernetes schedules
burrow's daemons, not its sandboxes. A burrow sandbox is a firecracker microVM
that `burrowd` places, snapshots and restores itself, and the orchestrator does
its own placement across nodes. So the cluster's job here is narrow: run the
control plane's replicas and their database, run one node daemon per
KVM-capable machine, and keep them addressable. Nothing about a sandbox is a pod, and `kubectl` cannot see one.

That makes the mapping straightforward:

| Burrow | Kubernetes | Why |
| --- | --- | --- |
| orchestrator | Deployment, 2 replicas + Service + PodDisruptionBudget | Stateless over PostgreSQL; any replica serves, one leads background work |
| PostgreSQL | Your own, or CloudNativePG (`05-postgres.yaml`) | Where every replica's state meets; its failover is the control plane's |
| node (`burrowd`) | DaemonSet, `hostNetwork`, privileged | Owns a machine's `/dev/kvm`, taps, nftables and local sandbox state |
| sandbox | *nothing* | A microVM `burrowd` manages directly |

## What the cluster has to give you

- **Machines with `/dev/kvm`.** Bare metal, or instances with nested
  virtualization (GCP with a nested-virt licence, AWS `*.metal`, Azure `Dv3`).
  A node pod on a machine without KVM starts and then fails every create.
- **Permission to run privileged pods.** A burrow node is a hypervisor host: it
  needs `/dev/kvm`, `/dev/net/tun`, `NET_ADMIN` for taps and nftables, and a
  writable cgroup2 tree. Putting it in a pod does not change that. The
  namespace is labelled `pod-security.kubernetes.io/enforce: privileged` for
  clusters that enforce Pod Security Admission.
- **Host networking on those machines.** Peers dial each other's WireGuard mesh
  endpoint directly, and a sandbox's gateway is a host address rather than a pod
  one.

## Images

Tagging a release publishes both images to GHCR for `linux/amd64` and
`linux/arm64` (see [`.github/workflows/release.yml`](../../.github/workflows/release.yml)):

```
ghcr.io/pixec/burrow-orchestrator:<version>
ghcr.io/pixec/burrow-node:<version>
```

The images are defined at [`deploy/node.Dockerfile`](../node.Dockerfile) and
[`deploy/orchestrator.Dockerfile`](../orchestrator.Dockerfile), not under this
directory: nothing about them is Kubernetes-specific. The node file carries two
stages. `dev` is what the compose harness builds and bind-mounts binaries into;
`release` bakes them in for publishing. One file, so the firecracker and
tooling versions cannot drift between what you test on and what you ship.

To build one yourself, stage the binaries where `release` expects them,
the Windows agent included: the node image ships it, and the manifest's
`--guest-binary-windows` names it, so a node built without it does not start.

```sh
cargo zigbuild --release --target x86_64-unknown-linux-musl \
  -p burrow-orchestrator -p burrow-daemon -p burrow-cli -p burrow-guest
cargo zigbuild --release --target x86_64-pc-windows-gnullvm -p burrow-guest
mkdir -p dist/amd64
cp target/x86_64-unknown-linux-musl/release/{burrow-orchestrator,burrowd,burrow-guest} dist/amd64/
cp target/x86_64-pc-windows-gnullvm/release/burrow-guest.exe dist/amd64/

docker buildx build --platform linux/amd64 --load \
  -f deploy/orchestrator.Dockerfile -t <registry>/burrow-orchestrator:latest .
docker buildx build --platform linux/amd64 --load --target release \
  -f deploy/node.Dockerfile -t <registry>/burrow-node:latest .
```

Use `buildx`, not the legacy builder: the Dockerfiles pick the binary and the
firecracker release off `TARGETARCH`, which only BuildKit sets. The legacy
builder leaves it empty, which the images now fail on with a message saying so
rather than a confusing missing-file error. `--build-arg TARGETARCH=amd64` is
the escape hatch if you are stuck on it.

## Deploy

The tokens are not in the manifests, on purpose. Create the namespace and the
Secret first; without them both workloads stay Pending on a Secret that does
not exist, rather than running on a token published in this repository.

```sh
kubectl create namespace burrow
kubectl -n burrow create secret generic burrow-tokens \
  --from-literal=api-key="$(openssl rand -hex 32)" \
  --from-literal=node-token="$(openssl rand -hex 32)" \
  --from-literal=database-url="postgres://burrow:...@burrow-postgres-rw:5432/burrow"
head -c 32 /dev/urandom > secrets.key
openssl genpkey -algorithm ed25519 -out access.key
kubectl -n burrow create secret generic burrow-keys \
  --from-file=secrets.key --from-file=access.key
rm secrets.key access.key
kubectl -n burrow create secret generic burrow-orchestrator-object-store \
  --from-literal=access-key-id=... \
  --from-literal=secret-access-key=...
# One key per machine, named after it: the access key id on the first line,
# the secret on the second.
kubectl -n burrow create secret generic burrow-object-store \
  --from-file=<machine>=<machine>.key
```

Each node writes only under `nodes/<machine>/` in the bucket and reads
`shared/`, with a key limited to that: `burrow-object-store` holds one per
machine. `burrow-orchestrator-object-store` holds the orchestrator's key,
which reads the whole bucket and writes only `shared/`. Set the bucket,
endpoint and region in `10-orchestrator.yaml` and `20-node.yaml`.

`database-url` is the orchestrator's PostgreSQL; with `05-postgres.yaml`, take
the URI from the `burrow-postgres-app` secret CloudNativePG creates and set it
once the cluster is up. `burrow-keys` holds `secrets.key`, which seals stored
secrets, and `access.key`, which signs the Access tokens nodes accept for
direct exec and file calls. Every replica must share both, so they are made
once rather than per pod; keep a copy of `secrets.key`, because losing it makes
every stored secret unreadable.

Keep the two distinct: `api-key` is what tenants present, `node-token` is what
a node presents to register, and registration decides where exec and logs get
routed. A leaked tenant key must not be able to enrol a node.

Then label the machines and apply. `00-namespace.yaml` is still applied: it
carries the Pod Security label the node DaemonSet needs, and is a no-op against
the namespace you just created.

```sh
kubectl label node <machine> burrow.pixec.net/kvm=true
kubectl apply -f deploy/k8s/00-namespace.yaml
kubectl apply -f deploy/k8s/05-postgres.yaml   # or skip, with a managed Postgres
kubectl apply -f deploy/k8s/10-orchestrator.yaml
kubectl apply -f deploy/k8s/20-node.yaml
kubectl apply -f deploy/k8s/30-observability.yaml   # optional
```

`30-observability.yaml` runs single-node VictoriaLogs, VictoriaMetrics and
VictoriaTraces. Both workloads send their logs, metrics and traces to them over
OTLP/HTTP, through the `OTEL_EXPORTER_OTLP_*_ENDPOINT` variables in their
manifests. To use stores you already run, point those variables at them and
skip the file. Without any store the exports are dropped, and nothing else is
affected.

Both manifests pin `ghcr.io/pixec/...:0.4.0`. Change that to the release you
want before applying; they are deliberately not `:latest`, so a redeploy is
never a silent upgrade of the control plane or a fleet-wide hypervisor bump.
Before changing the pin to a later release, run `burrow upgrade check` and
change it only once the check reports ready.

Both workloads serve `/livez` and `/readyz` over plain HTTP on
`--health-listen`: port 7078 on the orchestrator's pod address, and port 7079
on the machine's address for nodes, which run on the host network. The
responses carry check names and failure reasons, and no tenant data. A node is
ready once it is registered, has recovered every sandbox it held, can use KVM
and its hypervisor binaries, can write its data directory, can reach the object
store and has its CPU baseline; until then it keeps its sandboxes and is given
no new one. The node's startup probe allows 30 minutes, since recovery takes
longer the more sandboxes a machine held.

Templates are built from OCI images, which carry a userland and no kernel, so
the node supplies one. The node image ships two, pinned by version and
checksum: Burrow's own build (`burrow-linux`), which templates under both
hypervisors boot by default and which has KVM, virtio-mem, nf_tables, the
iptables tables Docker uses and the display drivers built in, and the
Firecracker CI kernel (`firecracker-ci`), which earlier templates name.
`burrow nodes kernels`
lists what each node has and what each kernel has built in. To offer a kernel
of your own, mount it and pass `--kernel NAME=PATH` (see `20-node.yaml`); a
template takes it with `burrow pull --kernel NAME`.

Then import a template; nodes hold templates on local disk, and a fleet with
none can create nothing:

```sh
burrow pull alpine:latest
```

Then point the CLI at the orchestrator:

```sh
kubectl -n burrow port-forward svc/orchestrator 7070:7070
export BURROW_ORCHESTRATOR=http://127.0.0.1:7070
export BURROW_API_KEY=<the api-key from the secret>
burrow health
burrow nodes ls
```

## Things that will bite you

- **Port 53.** `burrowd` binds `0.0.0.0:53` for the guest resolver, because it
  has to answer on every sandbox's gateway address. Under `hostNetwork` that
  collides with anything already on the machine's port 53, and
  `systemd-resolved` bound to `0.0.0.0` is the usual culprit. Move that, or set
  `--dns-listen`.
- **Edge domains are per node.** An edge serves only the sandboxes its own node
  holds and 404s the rest, so each machine needs its own wildcard record
  (`*.<node-name>.sandbox.example.com`) pointing at that machine. A node with no
  edge still works; its published ports are reachable at the node address alone.
- **Node identity is the machine.** `--node-id` is the Kubernetes node name, so
  a restarted pod re-registers as itself and keeps its sandboxes. Draining a
  machine in Kubernetes does not drain it in burrow: use
  `burrow nodes drain` first, or the sandboxes
  on it are lost rather than suspended.
- **`hostPath` state.** `/var/lib/burrow` follows the machine, not the pod.
  Template builds come back from the object store, as do durable sandboxes,
  snapshots and volumes; anything else on the machine goes with it.
- **Placement labels are per DaemonSet.** The downward API cannot read a
  machine's labels, so `--label` is set in the manifest. For pools that differ,
  run one DaemonSet per pool with its own `nodeSelector` and `--label` flags,
  and constrain creates with
  `burrow create --node-label`.
