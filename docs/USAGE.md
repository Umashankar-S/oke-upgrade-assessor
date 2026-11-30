# Run modes and CLI reference

All commands below run from the repository root. Supported source/target minors are 1.33 through 1.37. Control-plane downgrades are rejected.

## Live collection

```bash
python3.12 oke_upgrade_check.py --context YOUR_CONTEXT --target-version 1.37.1 --out runs/live-01
```

Live mode requires `--context`; its output directory must not already exist. Standard OKE kubeconfig exec arguments are used to discover OCI cluster identity, region and profile. Override as needed:

```bash
python3.12 oke_upgrade_check.py \
  --context YOUR_CONTEXT \
  --cluster-id YOUR_CLUSTER_OCID \
  --region us-ashburn-1 \
  --profile YOUR_OCI_PROFILE \
  --target-version 1.37.1 \
  --out runs/live-02
```

An explicit cluster OCID conflicting with the kubeconfig-discovered OCID is rejected.

## Kubernetes-only collection

```bash
python3.12 oke_upgrade_check.py --context YOUR_CONTEXT --target-version 1.37.1 --skip-oci --out runs/kubectl-01
```

OCI-specific checks cannot be fully validated. `--skip-image-lookup` is a narrower option: keep OCI discovery but omit compute-image lookups.

## Offline reassessment

```bash
python3.12 oke_upgrade_check.py --snapshot runs/live-01 --target-version 1.37.1 --out runs/offline-01
```

`--snapshot` is a directory containing `inventory.json`, not the JSON filename. No collection commands run. Existing output directories are permitted and files may be overwritten. Prefer a different output directory to preserve an earlier report.

There is no `--summarize-only` mode. Offline reassessment is its equivalent. It uses the current embedded catalog unless `--catalog` is supplied; it does not automatically load a catalog next to the snapshot.

```bash
python3.12 oke_upgrade_check.py --snapshot runs/live-01 --target-version 1.37.1 \
  --catalog runs/live-01/compatibility-catalog.json --out runs/offline-pinned
```

## Hypothetical source scenario

```bash
python3.12 oke_upgrade_check.py --snapshot runs/live-01 \
  --source-version 1.33.10 --target-version 1.34.10 --out runs/scenario
```

Only the planning baseline changes. Actual inventory, current component versions and collection timestamp remain unchanged. Missing exact target add-on catalogs remain unverified. Historical examples do not establish current OKE support.

## Sequential minor upgrades

```bash
python3.12 oke_upgrade_check.py --snapshot runs/live-01 \
  --source-version 1.33.10 --target-version 1.37.1 \
  --step-version 1.34=1.34.10 \
  --step-version 1.35=1.35.2 \
  --step-version 1.36=1.36.4 \
  --out runs/multi-round
```

The script plans one control-plane minor per round. Intermediate patches default to the highest collected OKE offering for each minor; unresolved patches remain minor-only. A minor-only target such as `1.37` follows the same resolution. Pin exact patches for reproducible planning.

Each round assesses the same collected component versions. The script does not simulate component changes or recollect between rounds. The grouped CRD owner assessment uses the final target rather than certifying every intermediate operator migration.

## All options

| Option | Meaning |
|---|---|
| `--target-version`, `--target` | Required target minor or exact patch |
| `--out` | Required output directory |
| `--context` | Required in live mode; Kubernetes context |
| `--snapshot` | Directory containing a prior schema-v3 inventory; selects offline mode |
| `--source-version` | Planning baseline override |
| `--step-version` | Repeatable intermediate patch selection, e.g. `1.34=1.34.10` |
| `--catalog` | Replacement compatibility JSON; otherwise embedded catalog |
| `--skip-oci` | Kubernetes-only live collection |
| `--skip-image-lookup` | Omit OCI compute-image metadata lookups |
| `--cluster-id` | OKE cluster OCID |
| `--compartment-id` | Override compartment used for node pool discovery |
| `--region` | OCI region override |
| `--profile` | OCI CLI profile override |
| `--timeout` | Per-process timeout in seconds, default 90; separate API timeouts still apply |
| `-h`, `--help` | Display usage |
| `--as-of` | Hidden testing option, `YYYY-MM-DD`, for catalog/lifecycle evaluation; does not refresh inventory |

## Workload rollout interpretation

The detailed table identifies replicas, PDB budgets, active Pods, placement and storage concerns. For example, a PDB with expectedPods=1, currentHealthy=1 and disruptionsAllowed=0 blocks eviction of a selected healthy pod during drain. Cordon itself is not blocked.

First restore unhealthy replicas. For a stateless service supporting horizontal scaling, two healthy replicas on separate nodes with an application-appropriate budget can improve availability. Scaling alone may not resolve minAvailable=100% or maxUnavailable=0. Never apply generic replica/PDB changes to quorum-based StatefulSets without checking application requirements.

PDBs constrain eviction, not Deployment/StatefulSet controller-driven rollout. PVC reattachment, target-node capacity, topology, storage access modes and application recovery require rehearsal. Old snapshots lacking these fields show UNVERIFIED.

## Data handling

Only projected fields are saved, but inventory can contain internal image paths, names, OCIDs and network metadata. Generated JSON/HTML/XLSX belongs in local `runs/`, not in a public repository. Read-only commands still need authorized access. No application Secret payloads or kubeconfig files are included in this export.
