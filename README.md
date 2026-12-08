# OKE Upgrade Assessor

Read-only Kubernetes and Oracle Kubernetes Engine (OKE) upgrade assessment for source/target versions **1.33–1.37**. Collect inventory, evaluate sequential upgrade rounds, and generate one Excel workbook plus a searchable HTML report.

## Features

- OKE managed add-on compatibility against the collected regional target-version catalog.
- Current image versions and documented target-compatible releases for 24 open-source projects.
- Node pool version skew, image/OS checks and replacement planning.
- CRD assessment, admission webhook health and deprecated API evidence.
- Workload rollout review: replica readiness, PDB allowance, placement and persistent-storage concerns.
- Other Opensource Guide covering installed and not-detected components.
- Offline reassessment from a saved inventory; hypothetical source-version planning.

The tool does not upgrade, drain, scale, patch or delete cluster resources. PASS describes a particular collected/version check, not approval to execute an upgrade or proof of application availability.

## Requirements

- Python **3.12**. The script uses only the Python standard library; no pip installation is needed for the assessor.
- `kubectl` configured for the intended context, with read access to the assessed resources.
- OCI CLI configured with read access to the cluster, node pools, add-ons and optional compute-image metadata. Use `--skip-oci` for Kubernetes-only collection.
- `/metrics` read access is useful for deprecated-API evidence. Missing permissions may produce UNVERIFIED results.

Authentication uses your existing kubeconfig and OCI CLI configuration. This script does not configure credentials or select instance/resource-principal authentication for you.

## Quick start

From the repository root:

```bash
python3.12 oke_upgrade_check.py --help

# Live read-only collection. Choose a NEW output directory.
python3.12 oke_upgrade_check.py \
  --context YOUR_CONTEXT \
  --target-version 1.37.1 \
  --out runs/assessment-01

# Rebuild offline without contacting the cluster or OCI.
python3.12 oke_upgrade_check.py \
  --snapshot runs/assessment-01 \
  --target-version 1.37.1 \
  --out runs/reassessed-01
```

Use an exact target patch offered for your cluster. Examples are syntax illustrations, not a statement that a version is currently supported or available in your region.

## Output

| File | Purpose |
|---|---|
| `upgrade-assessment.xlsx` | Assessment, inventory, workload rollout and compatibility worksheets |
| `upgrade-assessment.html` | Browser report with filters and blue section headings |
| `inventory.json` | Projected cluster evidence for offline reuse |
| `report-data.json` | Machine-readable results and per-round gates |
| `compatibility-catalog.json` | Compatibility metadata used for the run |
| `upgrade-notes.json` | Curated reference notes exported separately |

The added CRD details, Webhook details, Upgrade notes and Critical checks tables are intentionally omitted. The original CRD/readiness sections, manual checklist, Workload rollout and Other Opensource Guide remain.

## Run modes and options

See [Usage](docs/USAGE.md) for all options, OCI overrides, source scenarios and multi-minor planning.

## Interpreting results

- **PASS:** the individual documented/collected check passed.
- **FAIL:** a blocker or violation of the script's reviewed compatibility policy was found. A tested-range violation does not itself prove runtime incompatibility.
- **UNVERIFIED:** evidence is missing, incomplete, stale or requires manual review.
- **MANUAL:** perform and record the stated acceptance test yourself.

Round gates are BLOCKED, REVIEW or READY. They are advisory. Manual checks and actual application rehearsal remain required. Detailed workload rows do not add a separate aggregate gate; original readiness checks still apply.

**Exit code 0 is not an upgrade-ready signal.** A BLOCKED report can exit 0. Read `stages[].Gate` in `report-data.json`. Exit 2 is used for handled input/output errors or coverage entries marked UNVERIFIED; other unexpected errors can use other nonzero codes.

## Compatibility metadata

### Deprecated API evidence

The deprecated-API check reads one API-server metrics snapshot. An observed API with a known removal release at or before the target is **FAIL** pending remediation verification. Missing metrics, an empty snapshot, or observations with no known removal by the target are **UNVERIFIED**, not PASS. These findings remain visible in the readiness report and require review.

The metric resets when an API-server process restarts. One scrape does not prove coverage of every HA instance or jobs that run infrequently. Review retained metrics or audit events across relevant job schedules, inspect deployment definitions, and test infrequent callers in staging. Recollecting after an upgrade does not recover earlier observations.

[kubent](https://github.com/doitintl/kube-no-trouble) and [Pluto](https://pluto.docs.fairwinds.com/) are optional complementary scanners, not prerequisites. This script does not install or execute them, or import their results. Customers can retain existing scan reports alongside the assessment, or review manifests and historical usage directly. Local manifest/chart scanning can avoid cluster access; cluster-based scans require appropriate read permissions. Static scans cannot establish the safety of API calls embedded in application code.

See the [Kubernetes deprecation policy](https://kubernetes.io/docs/reference/deprecation-policy/) for metric and audit behaviour.

### Component catalog

The script contains a reviewed catalog; it does not fetch upstream compatibility documentation dynamically. Supply a reviewed replacement with `--catalog FILE`. The global review date and refresh interval control stale-catalog handling. Verify source links, release lifecycle and exact managed add-on builds before use.

Offline mode cannot collect missing fields or target-specific OCI catalogs. A source override changes the scenario only; it does not change the observed workload versions. After each real upgrade round, recollect the cluster.

## Development

```bash
python3.12 -m unittest discover -s tests -v
```

Tests use synthetic in-memory resources only. No cluster access, OCI credentials or real inventory is required. GitHub Actions runs the same tests on Python 3.12.

## License

[Universal Permissive License (UPL), Version 1.0](LICENSE.txt).

