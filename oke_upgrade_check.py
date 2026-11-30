#!/usr/bin/env python3
"""OKE upgrade readiness assessor (Kubernetes 1.33 -> 1.37). Read-only; Python 3.12 standard library only.

Needs: kubectl (read access) and, for OKE enrichment, the OCI CLI (read access to the cluster,
node pools, add-ons and, optionally, compute images). It never modifies the cluster.
Output: OUT/upgrade-assessment.xlsx, OUT/upgrade-assessment.html, OUT/inventory.json.
"""
import argparse
import collections
import datetime as dt
import fnmatch
import html
import json
import os
import re
import subprocess
import sys
import zipfile
import xml.etree.ElementTree as ET
from pathlib import Path

# ----------------------------------------------------------------------------------------------
# Embedded compatibility catalog (open-source projects). Reviewed evidence, not a live lookup.
# Override with --catalog FILE (same schema). Refresh the evidence, then update reviewed_on.
# ----------------------------------------------------------------------------------------------
CATALOG = json.loads(r'''{"reviewed_on":"2026-11-28","refresh_after_days":30,"minors":["1.33","1.34","1.35","1.36","1.37"],"projects":[{"id":"istio","name":"Istio","image_patterns":["*/istio/*","*/istio-release/*","*/oke-public-istio*"],"reference":"https://istio.io/latest/docs/releases/supported-releases/","notes":"OCI-packaged releases require the regional OKE catalog. Upstream range is not security-patch certification.","platform":"any","releases":[{"component_version":"1.32.x","kubernetes_min":"1.33","kubernetes_max":"1.37","evidence_type":"supported_matrix","lifecycle":"maintained","end_of_life":null,"reference":"https://istio.io/latest/docs/releases/supported-releases/"},{"component_version":"1.31.x","kubernetes_min":"1.32","kubernetes_max":"1.37","evidence_type":"supported_matrix","lifecycle":"maintained","end_of_life":null,"reference":"https://istio.io/latest/docs/releases/supported-releases/"},{"component_version":"1.30.x","kubernetes_min":"1.32","kubernetes_max":"1.36","evidence_type":"supported_matrix","lifecycle":"maintained","end_of_life":"2026-12-16","reference":"https://istio.io/latest/docs/releases/supported-releases/"},{"component_version":"1.29.x","kubernetes_min":"1.31","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":"2026-10-15","reference":"https://istio.io/latest/docs/releases/supported-releases/"},{"component_version":"1.28.x","kubernetes_min":"1.30","kubernetes_max":"1.34","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":"2026-07-01","reference":"https://istio.io/latest/docs/releases/supported-releases/"},{"component_version":"1.27.x","kubernetes_min":"1.29","kubernetes_max":"1.33","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":"2026-04-07","reference":"https://istio.io/latest/docs/releases/supported-releases/"}]},{"id":"kong-kic","name":"Kong Ingress Controller","image_patterns":["*/kong/kubernetes-ingress-controller","kong/kubernetes-ingress-controller"],"reference":"https://developer.konghq.com/kubernetes-ingress-controller/version-compatibility/","notes":"KIC and Gateway are separate products; Gateway API CRDs must also match.","platform":"any","releases":[{"component_version":"2.12.x","kubernetes_min":"1.33","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":null,"reference":"https://developer.konghq.com/kubernetes-ingress-controller/version-compatibility/"},{"component_version":"3.0.x","kubernetes_min":"1.33","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":null,"reference":"https://developer.konghq.com/kubernetes-ingress-controller/version-compatibility/"},{"component_version":"3.1.x","kubernetes_min":"1.33","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":null,"reference":"https://developer.konghq.com/kubernetes-ingress-controller/version-compatibility/"},{"component_version":"3.2.x","kubernetes_min":"1.33","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":null,"reference":"https://developer.konghq.com/kubernetes-ingress-controller/version-compatibility/"},{"component_version":"3.3.x","kubernetes_min":"1.33","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":null,"reference":"https://developer.konghq.com/kubernetes-ingress-controller/version-compatibility/"},{"component_version":"3.4.x","kubernetes_min":"1.33","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"maintained","end_of_life":null,"reference":"https://developer.konghq.com/kubernetes-ingress-controller/version-compatibility/"},{"component_version":"3.5.x","kubernetes_min":"1.33","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"maintained","end_of_life":null,"reference":"https://developer.konghq.com/kubernetes-ingress-controller/version-compatibility/"},{"component_version":"3.5.x","kubernetes_min":"1.36","kubernetes_max":"1.36","evidence_type":"supported_matrix","lifecycle":"maintained","end_of_life":null,"reference":"https://developer.konghq.com/kubernetes-ingress-controller/support/"}]},{"id":"kong","name":"Kong Gateway","image_patterns":["kong","library/kong","*/kong","*/kong/kong-gateway"],"reference":"https://developer.konghq.com/kubernetes-ingress-controller/support/","notes":"Gateway 2.8 LTS/3.x are listed as KIC dependencies for 1.33\u20131.36; that does not certify every Gateway patch, edition or standalone deployment. Validate the installed Gateway/KIC combination.","platform":"any","releases":[]},{"id":"envoy-gateway","name":"Envoy Gateway","image_patterns":["*/envoyproxy/gateway","envoyproxy/gateway"],"reference":"https://gateway.envoyproxy.io/news/releases/matrix/","notes":"Released rows only; dev-latest is never recommended.","platform":"any","releases":[{"component_version":"1.9.x","kubernetes_min":"1.33","kubernetes_max":"1.36","evidence_type":"supported_matrix","lifecycle":"maintained","end_of_life":"2027-02-14","reference":"https://gateway.envoyproxy.io/news/releases/matrix/"},{"component_version":"1.8.x","kubernetes_min":"1.32","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":"2026-11-08","reference":"https://gateway.envoyproxy.io/news/releases/matrix/"},{"component_version":"1.7.x","kubernetes_min":"1.32","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":"2026-08-05","reference":"https://gateway.envoyproxy.io/news/releases/matrix/"},{"component_version":"1.6.x","kubernetes_min":"1.30","kubernetes_max":"1.33","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":"2026-05-13","reference":"https://gateway.envoyproxy.io/news/releases/matrix/"}]},{"id":"envoy","name":"Envoy Proxy","image_patterns":["*/envoyproxy/envoy*","envoyproxy/envoy*"],"reference":"https://gateway.envoyproxy.io/news/releases/matrix/","notes":"Envoy 1.39.x is paired with Envoy Gateway 1.9; Istio bundles its own Envoy. No independent universal Envoy-to-Kubernetes matrix established. Do not apply the Gateway version matcher to the proxy.","platform":"any","releases":[]},{"id":"metrics-server","name":"Metrics Server","image_patterns":["*/metrics-server/metrics-server","*/metrics-server"],"reference":"https://github.com/kubernetes-sigs/metrics-server#compatibility-matrix","notes":"","platform":"any","releases":[{"component_version":"0.9.x","kubernetes_min":"1.34","kubernetes_max":null,"evidence_type":"supported_range","lifecycle":"not assessed","end_of_life":null,"reference":"https://github.com/kubernetes-sigs/metrics-server#compatibility-matrix"},{"component_version":"0.8.x","kubernetes_min":"1.31","kubernetes_max":null,"evidence_type":"supported_range","lifecycle":"not assessed","end_of_life":null,"reference":"https://github.com/kubernetes-sigs/metrics-server#compatibility-matrix"},{"component_version":"0.7.x","kubernetes_min":"1.27","kubernetes_max":null,"evidence_type":"supported_range","lifecycle":"not assessed","end_of_life":null,"reference":"https://github.com/kubernetes-sigs/metrics-server#compatibility-matrix"},{"component_version":"0.6.x","kubernetes_min":"1.25","kubernetes_max":null,"evidence_type":"supported_range","lifecycle":"not assessed","end_of_life":null,"reference":"https://github.com/kubernetes-sigs/metrics-server#compatibility-matrix"}]},{"id":"cert-manager","name":"cert-manager","image_patterns":["*/cert-manager*","*/cert-manager/*","*/jetstack/cert-manager*","*/oke-public-cert-manager*"],"reference":"https://cert-manager.io/docs/releases/","notes":"No upstream 1.37 range established in the reviewed release table; an OKE package may have distinct Oracle support.","platform":"any","releases":[{"component_version":"1.21.x","kubernetes_min":"1.33","kubernetes_max":"1.36","evidence_type":"supported_matrix","lifecycle":"maintained","end_of_life":null,"reference":"https://cert-manager.io/docs/releases/"},{"component_version":"1.20.x","kubernetes_min":"1.32","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"maintained","end_of_life":null,"reference":"https://cert-manager.io/docs/releases/"}]},{"id":"keda","name":"KEDA","image_patterns":["*/kedacore/keda*","*/keda/keda*"],"reference":"https://keda.sh/docs/2.21/operate/cluster/","notes":"Tested ranges; no released 1.37 row established.","platform":"any","releases":[{"component_version":"2.21.x","kubernetes_min":"1.34","kubernetes_max":"1.36","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://keda.sh/docs/2.21/operate/cluster/"},{"component_version":"2.20.x","kubernetes_min":"1.33","kubernetes_max":"1.35","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://keda.sh/docs/2.21/operate/cluster/"},{"component_version":"2.19.x","kubernetes_min":"1.32","kubernetes_max":"1.34","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://keda.sh/docs/2.21/operate/cluster/"},{"component_version":"2.18.x","kubernetes_min":"1.31","kubernetes_max":"1.33","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://keda.sh/docs/2.21/operate/cluster/"}]},{"id":"kpo","name":"Karpenter Provider for OCI (KPO)","image_patterns":["*karpenter-provider-oci*"],"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm","notes":"Oracle-specific provider; not upstream AWS Karpenter.","platform":"oke","releases":[{"component_version":">=1.0.0","kubernetes_min":"1.33","kubernetes_max":"1.33","evidence_type":"supported_range","lifecycle":"not assessed","end_of_life":null,"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm"},{"component_version":">=1.0.0","kubernetes_min":"1.34","kubernetes_max":"1.34","evidence_type":"supported_range","lifecycle":"not assessed","end_of_life":null,"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm"},{"component_version":">=1.1.0","kubernetes_min":"1.35","kubernetes_max":"1.35","evidence_type":"supported_range","lifecycle":"not assessed","end_of_life":null,"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm"},{"component_version":">=1.3.0","kubernetes_min":"1.36","kubernetes_max":"1.36","evidence_type":"supported_range","lifecycle":"not assessed","end_of_life":null,"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm"},{"component_version":">=1.5.0","kubernetes_min":"1.37","kubernetes_max":"1.37","evidence_type":"supported_range","lifecycle":"not assessed","end_of_life":null,"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm"}]},{"id":"keycloak-operator","name":"Keycloak Operator","image_patterns":["*/keycloak/keycloak-operator","*/keycloak-operator"],"reference":"https://www.keycloak.org/operator/installation","notes":"Server/operator versions and CRDs must align. No exact release-to-1.33\u20131.37 matrix established.","platform":"any","releases":[]},{"id":"keycloak","name":"Keycloak","image_patterns":["*/keycloak/keycloak","*/keycloak"],"reference":"https://www.keycloak.org/server/supported-configurations","notes":"Current platform page lists Kubernetes API 1.31\u20131.34 via OpenShift and best-effort other distributions, but does not pin a Keycloak release. No universal PASS inferred.","platform":"any","releases":[]},{"id":"prometheus","name":"Prometheus","image_patterns":["*/prometheus/prometheus","prom/prometheus"],"reference":"https://prometheus-operator.dev/docs/getting-started/compatibility/","notes":"Prometheus >=2.0 is an Operator dependency range, not direct Kubernetes certification. Validate actual operator/chart and service discovery.","platform":"any","releases":[]},{"id":"crossplane","name":"Crossplane","image_patterns":["*/crossplane/crossplane"],"reference":"https://docs.crossplane.io/latest/get-started/install/","notes":"No reviewed release-specific matrix established.","platform":"any","releases":[]},{"id":"oci-csi","name":"OCI CSI","image_patterns":["*cloud-provider-oci*"],"reference":"https://github.com/oracle/oci-cloud-controller-manager","notes":"Exact managed CSI build requires OKE image/provider evidence; do not infer from CSIDriver API version.","platform":"any","releases":[]},{"id":"prometheus-operator","name":"Prometheus Operator","image_patterns":["*/prometheus-operator/prometheus-operator","*/prometheus-operator/prometheus-config-reloader"],"reference":"https://prometheus-operator.dev/docs/getting-started/compatibility/","notes":"Minimum Kubernetes requirement only; client-go compatibility and actual chart/schema tests still required.","platform":"any","releases":[{"component_version":">=0.84.0","kubernetes_min":"1.25","kubernetes_max":null,"evidence_type":"minimum_requirement","lifecycle":"not assessed","end_of_life":null,"reference":"https://prometheus-operator.dev/docs/getting-started/compatibility/"}]},{"id":"kyverno","name":"Kyverno","image_patterns":["*/kyverno/kyverno*","*/kyverno/*controller"],"reference":"https://kyverno.io/docs/installation/releases/","notes":"Kyverno 1.20 policy migration must be reviewed; historical 1.19 is EOL and cannot be a maintained bridge from 1.33.","platform":"any","releases":[{"component_version":"1.20.x","kubernetes_min":"1.34","kubernetes_max":"1.37","evidence_type":"supported_matrix","lifecycle":"maintained","end_of_life":null,"reference":"https://kyverno.io/docs/installation/releases/"},{"component_version":"1.19.x","kubernetes_min":"1.33","kubernetes_max":"1.35","evidence_type":"supported_matrix","lifecycle":"EOL","end_of_life":null,"reference":"https://release-1-19-0.kyverno.io/docs/installation/releases/"}]},{"id":"argocd","name":"Argo CD","image_patterns":["*/argoproj/argocd"],"reference":"https://argo-cd.readthedocs.io/en/stable/operator-manual/tested-kubernetes-versions/","notes":"","platform":"any","releases":[{"component_version":"3.6.x","kubernetes_min":"1.34","kubernetes_max":"1.37","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://argo-cd.readthedocs.io/en/stable/operator-manual/tested-kubernetes-versions/"},{"component_version":"3.5.x","kubernetes_min":"1.33","kubernetes_max":"1.36","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://argo-cd.readthedocs.io/en/stable/operator-manual/tested-kubernetes-versions/"},{"component_version":"3.4.x","kubernetes_min":"1.32","kubernetes_max":"1.35","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://argo-cd.readthedocs.io/en/stable/operator-manual/tested-kubernetes-versions/"}]},{"id":"ingress-nginx","name":"ingress-nginx","image_patterns":["*/ingress-nginx/controller"],"reference":"https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/","notes":"Project retired March 2026. Migrate to a maintained controller; no maintained recommendation.","platform":"any","releases":[],"retired":true},{"id":"external-secrets","name":"External Secrets","image_patterns":["*/external-secrets/external-secrets","*/external-secrets"],"reference":"https://external-secrets.io/latest/introduction/stability-support/","notes":"Historical 2.5 row, not a maintained recommendation.","platform":"any","releases":[{"component_version":"2.5.x","kubernetes_min":"1.34","kubernetes_max":"1.35","evidence_type":"tested_matrix","lifecycle":"EOL","end_of_life":"2026-06-05","reference":"https://external-secrets.io/latest/introduction/stability-support/"}]},{"id":"calico","name":"Calico","image_patterns":["*/calico/node","calico/node","*/calico/kube-controllers","*/calico/typha"],"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm","platform":"oke","notes":"Oracle-tested Calico builds. Verify supported network-policy deployment mode; not permission to replace the OKE CNI.","reviewed_on":"2026-11-30","releases":[{"component_version":"3.30.3","kubernetes_min":"1.34","kubernetes_max":"1.34","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm"},{"component_version":"3.31.5","kubernetes_min":"1.35","kubernetes_max":"1.35","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm"},{"component_version":"3.32.0","kubernetes_min":"1.36","kubernetes_max":"1.36","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm"},{"component_version":"3.33.0","kubernetes_min":"1.37","kubernetes_max":"1.37","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://docs.oracle.com/en-us/iaas/Content/ContEng/Concepts/contengCompatibilitymatrix_topic.htm"}]},{"id":"cilium","name":"Cilium","image_patterns":["*/cilium/cilium","cilium/cilium","*/cilium/operator*"],"reference":"https://docs.cilium.io/en/stable/network/kubernetes/compatibility/","platform":"any","notes":"Upstream tested matrix; no reviewed 1.37 row. OKE networking integration requires separate validation.","reviewed_on":"2026-11-30","releases":[{"component_version":"1.20.x","kubernetes_min":"1.33","kubernetes_max":"1.36","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://docs.cilium.io/en/stable/network/kubernetes/compatibility/"}]},{"id":"velero","name":"Velero","image_patterns":["*/velero/velero","velero/velero"],"reference":"https://github.com/velero-io/velero#velero-compatibility-matrix","platform":"any","notes":"Tested minor ranges: 1.19 tested on 1.36.5/1.37.1; 1.18 on 1.33.7/1.34.1/1.35.0. Validate OCI storage plugins and restore separately; lifecycle not assessed.","reviewed_on":"2026-11-30","releases":[{"component_version":"1.19.x","kubernetes_min":"1.36","kubernetes_max":"1.37","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://github.com/velero-io/velero#velero-compatibility-matrix"},{"component_version":"1.18.x","kubernetes_min":"1.33","kubernetes_max":"1.35","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://github.com/velero-io/velero#velero-compatibility-matrix"}]},{"id":"linkerd","name":"Linkerd","image_patterns":["*/linkerd/controller","*/linkerd/policy-controller"],"reference":"https://linkerd.io/2-edge/reference/k8s-versions/","platform":"any","notes":"Stable matrix stops at 1.35. No reviewed stable 1.36/1.37 recommendation; edge builds are not stable substitutes.","reviewed_on":"2026-11-30","releases":[{"component_version":"2.20.x","kubernetes_min":"1.31","kubernetes_max":"1.35","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://linkerd.io/2-edge/reference/k8s-versions/"},{"component_version":"2.19.x","kubernetes_min":"1.22","kubernetes_max":"1.35","evidence_type":"tested_matrix","lifecycle":"not assessed","end_of_life":null,"reference":"https://linkerd.io/2-edge/reference/k8s-versions/"}]},{"id":"traefik","name":"Traefik","image_patterns":["traefik","library/traefik","*/library/traefik","*/traefik/traefik"],"reference":"https://doc.traefik.io/traefik/includes/kubernetes-requirements/","platform":"any","notes":"Current supported 3.8 release combined with latest-three Kubernetes support policy as of 2026-11-30; re-review on new releases. Release proof: https://doc.traefik.io/traefik/deprecation/releases/","reviewed_on":"2026-11-30","releases":[{"component_version":"3.8.x","kubernetes_min":"1.35","kubernetes_max":"1.37","evidence_type":"supported_range","lifecycle":"not assessed","end_of_life":null,"reference":"https://doc.traefik.io/traefik/includes/kubernetes-requirements/"}]}]}''')

MIN_MINOR, MAX_MINOR = 33, 37
MAX_SKEW = 3  # kubelet may trail kube-apiserver by up to 3 minors (Kubernetes >= 1.28, OKE docs)

D = 'https://docs.oracle.com/iaas/'
REF = {
    'skew': 'https://kubernetes.io/releases/version-skew-policy/',
    'oke_upgrade': D + 'Content/ContEng/Concepts/contengaboutupgradingclusters.htm',
    'oke_versions': D + 'Content/ContEng/Concepts/contengupgradeoverview.htm',
    'oke_cp': D + 'Content/ContEng/Tasks/contengupgradingk8smasternode.htm',
    'oke_workers': D + 'Content/ContEng/Tasks/contengupgradingworkernodes.htm',
    'oke_managed': 'https://docs.oracle.com/en-us/iaas/Content/ContEng/Tasks/contengupgradingk8sworkernode.htm',
    'oke_images': D + 'Content/ContEng/Reference/contengimagesshapes.htm#contengimagesshapes_topic-k8s-135-support',
    'oke_cgroup2': D + 'Content/ContEng/Tasks/contengcreatingcgroupv2enabledworkernodes.htm',
    'oke_135': D + 'releasenotes/conteng/conteng-K8s-1-35-2-support.htm',
    'oke_136': D + 'releasenotes/conteng/conteng-K8s-1-36-1-support.htm',
    'oke_137': D + 'releasenotes/conteng/conteng-K8s-1-37-1-support.htm',
    'oke_kms2': D + 'Content/ContEng/Tasks/contengmigratingsecretstokmsv2.htm',
    'addon_opt': 'https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/ce/addon-option/list.html',
    'oke_options': 'https://docs.oracle.com/en-us/iaas/tools/oci-cli/latest/oci_cli_docs/cmdref/ce/cluster-options/get.html',
    'crd': 'https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definition-versioning/',
    'crd_migrate': 'https://kubernetes.io/docs/tasks/extend-kubernetes/custom-resources/custom-resource-definition-versioning/#upgrade-existing-objects-to-a-new-stored-version',
    'deprecation': 'https://kubernetes.io/docs/reference/using-api/deprecation-guide/',
    'pdb': 'https://kubernetes.io/docs/tasks/run-application/configure-pdb/',
    'webhook': 'https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/',
    'apiservice': 'https://kubernetes.io/docs/tasks/extend-kubernetes/configure-aggregation-layer/',
    'gitrepo': 'https://kubernetes.io/docs/concepts/storage/volumes/#gitrepo',
    'extips': 'https://kubernetes.io/docs/concepts/services-networking/service/#external-ips',
    'ingress_nginx': 'https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/',
    'kubectl_skew': 'https://kubernetes.io/releases/version-skew-policy/#kubectl',
    'lb_tls': D + 'Content/ContEng/Tasks/contengcreatingloadbalancer.htm',
    'pv_topology': 'https://kubernetes.io/docs/concepts/storage/persistent-volumes/#node-affinity',
}
# OKE end-of-support dates taken from the OKE release notes (extend when Oracle announces more).
OKE_EOS = {'1.33': ('2026-08-10', REF['oke_136']), '1.34': ('2026-12-21', REF['oke_137'])}
# OKE-managed add-on images (kube-system defaults) -> OCI add-on name
ADDON_IMAGES = {'CoreDNS': ['*public-coredns*'], 'Flannel': ['*public-flannel*'], 'KubeProxy': ['*public-kube-proxy*'],
                'NodeProblemDetector': ['*node-problem-detector*'], 'NvidiaGpuPlugin': ['*k8s-device-plugin*'],
                'ObservabilityAgent': ['*opentelemetry-collector*', '*observability-discovery*']}
PROJECT_ADDON = {'istio': 'Istio', 'cert-manager': 'CertManager'}
# CRD API group suffix -> catalog project that owns it
CRD_OWNERS = {'istio.io': 'istio', 'keda.sh': 'keda', 'cert-manager.io': 'cert-manager', 'monitoring.coreos.com': 'prometheus-operator',
              'argoproj.io': 'argocd', 'kyverno.io': 'kyverno', 'crossplane.io': 'crossplane', 'external-secrets.io': 'external-secrets',
              'konghq.com': 'kong-kic', 'gateway.envoyproxy.io': 'envoy-gateway', 'k8s.keycloak.org': 'keycloak-operator'}
CRD_ADDON_OWNERS = {'istio': 'Istio', 'cert-manager': 'CertManager'}
RESULTS = ('PASS', 'FAIL', 'UNVERIFIED')

# ----------------------------------------------------------------------------------------------
# Version helpers
# ----------------------------------------------------------------------------------------------
def version(value):
    m = re.fullmatch(r'v?(\d+)\.(\d+)(?:\.(\d+))?(?:\+[-\w.]+)?', str(value))
    if not m:
        raise ValueError('Expected a stable version like 1.34 or 1.34.10: ' + str(value))
    return tuple(int(x or 0) for x in m.groups())


def kversion(value):
    """Kubernetes version incl. provider suffixes (v1.34.2-oke.1); pre-releases rejected."""
    m = re.fullmatch(r'(v?\d+\.\d+(?:\.\d+)?)(?:[-+](.+))?', str(value))
    if not m or (m.group(2) and re.match(r'(alpha|beta|rc)(?:\.|\d|$)', m.group(2))):
        raise ValueError('Unsupported Kubernetes release: ' + str(value))
    return version(m.group(1))


def kminor(value):
    return kversion(value)[1]


def mstr(value):
    return '1.%d' % kminor(value)


def norm(v):
    return str(v).lstrip('v')


def exact(v):
    return len(norm(v).split('.')) == 3


def image_semver(tag):
    """Leading stable semver of an image tag (v1.2.3, 1.2.3-distroless); None for rc/latest/sha-like tags."""
    m = re.match(r'v?(\d+\.\d+(?:\.\d+)?)(?:[-_.+](.*))?$', tag or '')
    if not m or (m.group(2) and re.match(r'(rc|alpha|beta|pre|dev|snapshot)', m.group(2), re.I)):
        return None
    return m.group(1)


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def js(v):
    return json.dumps(v, sort_keys=True, separators=(',', ':'))


def save(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + '\n')


def load(path, default=None):
    p = Path(path)
    return json.loads(p.read_text()) if p.exists() else default


# ----------------------------------------------------------------------------------------------
# Images -> catalog projects
# ----------------------------------------------------------------------------------------------
def image_parts(image):
    base, _, digest = image.partition('@')
    last = base.rsplit('/', 1)[-1]
    tag = last.rsplit(':', 1)[1] if ':' in last else ''
    repo = base.rsplit(':', 1)[0] if tag else base
    first = repo.split('/')[0]
    return repo, tag, digest, ('/' in repo and ('.' in first or ':' in first or first == 'localhost'))


def is_oke_managed_image(image):
    repo = image_parts(image)[0]
    return repo.split('/')[0].endswith('.ocir.io') and '/oke-public-' in repo


def identify(image, catalog):
    repo = image_parts(image)[0]
    cands = [repo] if image_parts(image)[3] else [repo, 'docker.io/' + repo]
    for p in catalog['projects']:
        if any(fnmatch.fnmatchcase(c, pat) for c in cands for pat in p['image_patterns']):
            return p['id'], p['name']
    for name, pats in ADDON_IMAGES.items():
        if any(fnmatch.fnmatchcase(repo, p) for p in pats):
            return 'oci:' + name, name
    if re.search(r'(^|/)(bitnami/)?kubectl$', repo):
        return 'kubectl', 'kubectl (in-cluster image)'
    return None, None


# ----------------------------------------------------------------------------------------------
# Upgrade rounds
# ----------------------------------------------------------------------------------------------
def build_rounds(source, target, offered, steps):
    s, t = kversion(source), version(target)
    if not (s[0] == 1 and t[0] == 1 and MIN_MINOR <= s[1] <= MAX_MINOR and MIN_MINOR <= t[1] <= MAX_MINOR):
        raise ValueError('This assessor covers Kubernetes 1.%d to 1.%d (source %s, target %s).' % (MIN_MINOR, MAX_MINOR, source, target))
    parts = len(norm(target).split('.'))
    if t[:2] < s[:2] or (t[:2] == s[:2] and parts == 3 and exact(source) and t < s):
        raise ValueError('Downgrade requested; the control plane cannot be downgraded. Use --source-version only for a labelled planning scenario.')

    def resolve(m):
        key = '1.%d' % m
        if key in steps:
            return steps[key]
        cands = [norm(v) for v in offered if version(v)[:2] == (1, m)]
        return max(cands, key=version) if cands else key

    final = norm(target) if parts == 3 else resolve(t[1])
    dests = [final] if s[1] == t[1] else [final if m == t[1] else resolve(m) for m in range(s[1] + 1, t[1] + 1)]
    out, prev = [], norm(source)
    for i, to in enumerate(dests, 1):
        out.append({'Round': i, 'From': prev, 'To': to, 'Label': 'R%d (%s -> %s)' % (i, prev, to)})
        prev = to
    return out


# ----------------------------------------------------------------------------------------------
# Compatibility logic for open-source projects (catalog)
# ----------------------------------------------------------------------------------------------
def rule_matches(v, constraint):
    try:
        n = version(v)
    except ValueError:
        return False
    if constraint.startswith('>='):
        return n >= version(constraint[2:])
    if constraint.endswith('.x'):
        return n[:2] == tuple(map(int, constraint[:-2].split('.')))
    return n == version(constraint)


def covers(rule, k):
    n = kversion(k)[:2]
    return n >= version(rule['kubernetes_min'])[:2] and (not rule['kubernetes_max'] or n <= version(rule['kubernetes_max'])[:2])


def expired(rule, today):
    return rule.get('lifecycle') == 'EOL' or bool(rule.get('end_of_life') and today >= dt.date.fromisoformat(rule['end_of_life']))


def assess_project(project, current, target, today, provider, stale):
    """-> dict(result, choices, reason, link, evidence). Never invents support."""
    base = {'choices': '', 'link': project['reference'], 'evidence': 'none'}
    rr = project['releases']
    good = [r for r in rr if covers(r, target) and not expired(r, today) and r['evidence_type'] != 'minimum_requirement']
    base['choices'] = '; '.join(dict.fromkeys(r['component_version'] for r in good)) or 'No maintained documented release'
    if project.get('retired'):
        return dict(base, result='FAIL', reason='Project is retired; no maintained release exists.')
    if project['platform'] != 'any' and provider != project['platform']:
        return dict(base, result='UNVERIFIED', reason='Provider-specific matrix does not cover this cluster provider.')
    try:
        version(current)
    except ValueError:
        return dict(base, result='UNVERIFIED', reason='Installed version could not be resolved (latest/digest-only/non-semver tag).')
    matched = [r for r in rr if rule_matches(current, r['component_version'])]
    covered = [r for r in matched if covers(r, target)]
    valid = [r for r in covered if not expired(r, today)]
    if valid:
        rule = next((r for r in valid if r['evidence_type'] != 'minimum_requirement'), valid[0])
        if rule['evidence_type'] == 'minimum_requirement':
            return dict(base, result='UNVERIFIED', reason='Only a minimum Kubernetes prerequisite is documented, not target certification.', link=rule['reference'], evidence=rule['evidence_type'])
        if stale:
            return dict(base, result='UNVERIFIED', reason='Catalog is older than refresh_after_days; re-verify the evidence before PASS.', link=rule['reference'], evidence=rule['evidence_type'])
        return dict(base, result='PASS', reason='Installed release is inside the documented Kubernetes range for the target.', link=rule['reference'], evidence=rule['evidence_type'])
    if covered:
        return dict(base, result='FAIL', reason='Release lists the target but is end-of-life / out of maintenance.', evidence=covered[0]['evidence_type'], link=covered[0]['reference'])
    if matched:
        top = max((r['kubernetes_max'] for r in matched if r['kubernetes_max']), key=version, default=None)
        reason = ('Documented/tested only up to Kubernetes %s; the target is outside that range (not proven incompatible, but unsupported by the project).' % top) if top and version(top)[:2] < kversion(target)[:2] \
            else 'Target Kubernetes is below this release\'s documented minimum.'
        return dict(base, result='FAIL', reason=reason, evidence=matched[0]['evidence_type'], link=matched[0]['reference'])
    return dict(base, result='UNVERIFIED', reason=project['notes'] or 'No reviewed support row for the installed release.')


def bridge_versions(project, frm, to, today):
    return '; '.join(dict.fromkeys(r['component_version'] for r in project['releases']
                                   if covers(r, frm) and covers(r, to) and not expired(r, today) and r['evidence_type'] != 'minimum_requirement'))


# ----------------------------------------------------------------------------------------------
# OKE managed add-on check (exact patch -> regional OCI catalog)
# ----------------------------------------------------------------------------------------------
def addon_options(inv, name, target):
    catalog = inv.get('addon_catalogs', {}).get(norm(target))
    if catalog is None:
        return None
    out = []
    for x in catalog:
        if x['name'] != name:
            continue
        for v in x['versions']:
            f = v.get('kubernetes-version-filters') or {}
            ex = f.get('exact-kubernetes-versions') or []
            if v.get('status') != 'ACTIVE':
                continue
            if ex and version(target) not in [version(e) for e in ex]:
                continue
            if f.get('minimal-version') and version(target) < version(f['minimal-version']):
                continue
            if f.get('maximum-version') and version(target) > version(f['maximum-version']):
                continue
            out.append(v)
    return out


def addon_matches(current, options):
    cur = norm(current)
    return any(cur == norm(v['version-number']) or re.search(r'(?<![\w.])v?' + re.escape(cur) + r'(?![\w.+-])', v.get('description') or '') for v in options)


# ----------------------------------------------------------------------------------------------
# Collection (kubectl + OCI CLI). Allow-listed projection only: no Secrets/ConfigMaps/env/args/logs.
# ----------------------------------------------------------------------------------------------
def project_nodes(payload):
    rows = []
    for x in payload.get('items', []):
        meta, spec, st = x.get('metadata', {}), x.get('spec', {}), x.get('status', {})
        info, labels = st.get('nodeInfo', {}), meta.get('labels', {})
        ip = next((a['address'] for a in st.get('addresses', []) if a.get('type') == 'InternalIP'), '')
        ready = next((c['status'] for c in st.get('conditions', []) if c.get('type') == 'Ready'), 'Unknown')
        rows.append({'Name': meta.get('name', ''), 'InternalIP': ip, 'Kubelet': info.get('kubeletVersion', ''), 'Runtime': info.get('containerRuntimeVersion', ''),
                     'OS': info.get('osImage', ''), 'Kernel': info.get('kernelVersion', ''), 'Arch': info.get('architecture', ''),
                     'Zone': labels.get('topology.kubernetes.io/zone', ''), 'Shape': labels.get('node.kubernetes.io/instance-type', ''),
                     'Ready': ready, 'Unschedulable': bool(spec.get('unschedulable'))})
    return rows


def rollout_projection(kind, payload):
    rows=[]
    for x in payload.get('items',[]):
        meta,spec,status=x.get('metadata',{}),x.get('spec',{}),x.get('status',{})
        if kind=='Pod' and status.get('phase') in ('Succeeded','Failed'): continue
        template=x if kind=='Pod' else spec.get('template',{})
        ps=template.get('spec',{}); containers=ps.get('containers',[])
        rows.append({'Namespace':meta.get('namespace','default'),'Kind':kind,'Name':meta.get('name',''),
          'Labels':template.get('metadata',{}).get('labels',{}),'Selector':spec.get('selector'),
          'Desired':spec.get('replicas',1) if kind!='Pod' else 1,'Ready':status.get('readyReplicas',0) if kind!='Pod' else int(any(c.get('type')=='Ready' and c.get('status')=='True' for c in status.get('conditions',[]))),
          'Generation':meta.get('generation'),'ObservedGeneration':status.get('observedGeneration'),
          'Owner':[(o.get('kind','')+'/'+o.get('name','')) for o in meta.get('ownerReferences',[]) if o.get('controller')],
          'Node':ps.get('nodeName',''),'Phase':status.get('phase',''),'Strategy':spec.get('strategy',spec.get('updateStrategy',{})),
          'ReadinessProbes':all('readinessProbe' in c for c in containers) if containers else False,
          'PVCs':[v['persistentVolumeClaim']['claimName'] for v in ps.get('volumes',[]) if 'persistentVolumeClaim' in v],
          'ClaimTemplates':[v.get('metadata',{}).get('name','') for v in spec.get('volumeClaimTemplates',[])],
          'LocalStorage':any('emptyDir' in v or 'hostPath' in v for v in ps.get('volumes',[])),
          'NodeSelector':ps.get('nodeSelector',{}),'Affinity':ps.get('affinity',{}),'TopologySpread':ps.get('topologySpreadConstraints',[]),
          'TerminationGrace':ps.get('terminationGracePeriodSeconds',30),'PVCRetention':spec.get('persistentVolumeClaimRetentionPolicy',{})})
    return rows


def selector_matches(selector,labels):
    # policy/v1: empty selector matches all pods in namespace; null matches none.
    if selector is None:return False
    if any(labels.get(k)!=v for k,v in selector.get('matchLabels',{}).items()):return False
    for e in selector.get('matchExpressions',[]):
        k,op,vs=e['key'],e['operator'],e.get('values',[])
        if op=='In' and (k not in labels or labels[k] not in vs):return False
        if op=='NotIn' and k in labels and labels[k] in vs:return False
        if op=='Exists' and k not in labels:return False
        if op=='DoesNotExist' and k in labels:return False
        if op not in ('In','NotIn','Exists','DoesNotExist'):return False
    return True


def workload_rollout_rows(inv):
    res=inv['resources']; pdbs=res.get('pdbs'); data=res.get('rollout_workloads'); pods=res.get('rollout_pods')
    rows=[]
    def add(kind,ns,name,desired,ready,pdb,allowed,result,findings,action,evidence='',strategy=''):
        rows.append({'Kind':kind,'Namespace':ns,'Workload / PDB':name,'Desired replicas':desired,'Ready replicas':ready,'Matching PDBs':pdb,'Allowed disruptions':allowed,'Result':result,'Finding':findings,'Changes required before upgrade':action,'Evidence':evidence,'Controller rollout strategy':strategy,'Availability verdict':'Not certified: validate application/quorum and target-pool scheduling during drain rehearsal','Reference':REF['pdb']})
    for p in pdbs or []:
        zero=p['Allowed']==0 and p['Expected']>0
        stale=p.get('Generation') is not None and p.get('ObservedGeneration')!=p['Generation']
        result='UNVERIFIED' if stale or p['Allowed']<0 or p['Expected']==0 else 'FAIL' if zero else 'PASS'
        add('PDB',p['Namespace'],p['Name'],p['Expected'],p['Healthy'],p['Name'],p['Allowed'],result,
            'Zero allowed disruptions: eviction of a selected healthy pod will block node drain.' if zero else 'No selected pods / stale or missing status; inspect selector and status.' if result=='UNVERIFIED' else 'Current budget permits eviction; allowance is shared across matching pods.',
            'Restore unhealthy replicas first. If minAvailable is fixed, add healthy replicas where application-safe; minAvailable=100% or maxUnavailable=0 may still block after scaling. Agree a quorum-safe budget or planned downtime; do not delete the PDB automatically.' if zero else 'Recheck immediately before each drain; compare allowance against concurrent evictions.',
            json.dumps({k:p.get(k,'Not collected') for k in ('MinAvailable','MaxUnavailable','Selector','UnhealthyPodEvictionPolicy','DesiredHealthy')}))
    if data is None:
        seen={(w['Kind'],w['Namespace'],w['Name']) for w in res.get('workloads',[]) if w['Kind'] in ('Deployment','StatefulSet','Pod')}
        for kind,ns,name in sorted(seen):add(kind,ns,name,'Not collected','Not collected','Unknown','Unknown','UNVERIFIED','Legacy snapshot lacks replicas, labels, PDB selectors and placement.','Run a fresh read-only collection with this script; no resilience result inferred from image inventory.')
        return rows
    missing=[q for q in ('pods','deployments','statefulsets','poddisruptionbudgets') if not any(c['Query']==q and c['Status']=='COLLECTED' for c in inv['coverage'])]
    if missing:
        add('Coverage','','Workload collection','','','','','UNVERIFIED','Missing successful queries: '+', '.join(missing),'Recollect missing workload categories; partial collection cannot certify rollout readiness.')
    for w in data+(pods or []):
        if w['Kind']=='Pod' and w['Owner']:
            # Include owned pods too: node drain acts on pods, not controller templates.
            pass
        findings=[];actions=[];results=[]
        matching=[p for p in pdbs or [] if p['Namespace']==w['Namespace'] and 'Selector' in p and selector_matches(p['Selector'],w['Labels'])]
        if pdbs is None or any('Selector' not in p for p in pdbs):
            results.append('UNVERIFIED');findings.append('PDB coverage not collected');actions.append('Recollect PDB selectors')
        elif not matching:
            results.append('UNVERIFIED');findings.append('No matching PDB');actions.append('For availability-critical workloads, define an application-safe PDB; absence is not a drain blocker')
        if len(matching)>1:
            results.append('FAIL');findings.append('Overlapping PDB selectors');actions.append('Make PDB coverage unambiguous: eviction does not support multiple matching PDBs')
        if any(p['Allowed']==0 and p['Expected']>0 for p in matching):
            results.append('FAIL');findings.append('Matching PDB has zero allowance');actions.append('Resolve budget/health before draining; inspect corresponding PDB row')
        if any(p['Allowed']<0 or (p.get('Generation') is not None and p.get('ObservedGeneration')!=p['Generation']) for p in matching):results.append('UNVERIFIED');findings.append('PDB status missing or stale')
        if w['Kind']!='Pod' and w['Desired']==0:
            results.append('UNVERIFIED');findings.append('Scaled to zero');actions.append('Validate startup and capacity if workload must run after upgrade')
        elif w['Ready']<w['Desired']:
            results.append('FAIL');findings.append('Ready replicas below desired');actions.append('Restore readiness and complete the current rollout before draining')
        if w['Kind']!='Pod' and w['Desired']==1:
            results.append('UNVERIFIED');findings.append('Single replica: no continuous-availability margin');actions.append('For stateless services consider >=2 healthy replicas on separate nodes; StatefulSet scaling must follow application/quorum rules, otherwise plan downtime')
        if w['Kind']=='Pod' and not w['Owner']:
            results.append('FAIL');findings.append('Unmanaged pod: no controller replacement');actions.append('Move to a suitable controller or document explicit recreation; normal drain refuses unmanaged pods')
        if w['Kind']=='Pod' and any(o.startswith('DaemonSet/') for o in w['Owner']):
            results.append('UNVERIFIED');findings.append('DaemonSet-managed pod');actions.append('Drain skips DaemonSet pods with --ignore-daemonsets; verify replacement-node DaemonSet readiness')
        if not w['ReadinessProbes']:
            results.append('UNVERIFIED');findings.append('At least one regular container lacks readiness probe');actions.append('Define meaningful readiness checks where appropriate; Pod Ready alone may not reflect service availability')
        if w['PVCs'] or w['ClaimTemplates']:
            results.append('UNVERIFIED');findings.append('Persistent storage requires reattachment validation');actions.append('Verify PV topology, access mode, target-pool zones and CSI reattach; preserve PVCs and test data/quorum after rescheduling')
        if w['LocalStorage']:
            results.append('UNVERIFIED');findings.append('emptyDir/hostPath storage');actions.append('Confirm disposable data or migrate it; emptyDir data is lost on eviction and hostPath does not follow pods')
        if w['Kind']!='Pod':
            selected=[p for p in pods or [] if p['Namespace']==w['Namespace'] and selector_matches(w['Selector'],p['Labels'])]
            nodes={p['Node'] for p in selected if p['Ready'] and p['Node']}
            if w['Desired']>1 and len(nodes)<2:
                results.append('UNVERIFIED');findings.append('Multiple replicas not demonstrated across >=2 ready nodes');actions.append('Spread replicas across nodes/failure domains and prove replacement-pool capacity')
            if w.get('Generation')!=w.get('ObservedGeneration'):
                results.append('UNVERIFIED');findings.append('Controller observedGeneration not current')
        strategy=w['Strategy'];typ=strategy.get('type','RollingUpdate')
        if w['Kind']!='Pod' and typ in ('Recreate','OnDelete'):
            results.append('UNVERIFIED');findings.append(typ+' controller update strategy');actions.append('Plan controller rollout separately; PDBs constrain eviction, not Deployment/StatefulSet controller rollout')
        actions.append('Rehearse one-node drain; validate target-pool constraints, spare capacity, termination grace and application SLO/quorum')
        add(w['Kind'],w['Namespace'],w['Name'],w['Desired'],w['Ready'],', '.join(p['Name'] for p in matching) or 'None / unknown',', '.join(str(p['Allowed']) for p in matching),worst(results),'; '.join(findings) or 'Collected replica/PDB checks pass; this is not application certification.','; '.join(dict.fromkeys(actions)),json.dumps({k:w[k] for k in ('Node','Owner','PVCs','ClaimTemplates','NodeSelector','Affinity','TopologySpread','TerminationGrace','PVCRetention')}),json.dumps(strategy))
    return rows



def project_pods(payload):
    images, problems = [], []
    for x in payload.get('items', []):
        meta, spec, st = x.get('metadata', {}), x.get('spec', {}), x.get('status', {})
        phase = st.get('phase', '')
        if phase in ('Succeeded', 'Failed'):
            continue
        statuses = st.get('containerStatuses', [])
        waiting = next((c['state']['waiting'].get('reason', '') for c in statuses if 'waiting' in c.get('state', {})), '')
        if phase != 'Running' or any(not c.get('ready') for c in statuses):
            problems.append({'Namespace': meta.get('namespace', ''), 'Name': meta.get('name', ''), 'Phase': phase, 'Reason': waiting or phase})
        if not meta.get('ownerReferences'):  # owned pods are covered by their controller template
            for c in spec.get('containers', []) + spec.get('initContainers', []):
                images.append({'Namespace': meta.get('namespace', ''), 'Kind': 'Pod', 'Name': meta.get('name', ''), 'Container': c['name'], 'Image': c.get('image', ''),
                               'VersionLabel': meta.get('labels', {}).get('app.kubernetes.io/version', ''), 'GitRepo': any('gitRepo' in v for v in spec.get('volumes', []))})
    return images, problems


def project_controllers(kind, payload):
    rows = []
    for x in payload.get('items', []):
        meta, spec = x.get('metadata', {}), x.get('spec', {})
        pod = spec.get('jobTemplate', {}).get('spec', {}).get('template', {}) if kind == 'CronJob' else spec.get('template', {})
        ps = pod.get('spec', {})
        label = (pod.get('metadata', {}).get('labels', {}) or {}).get('app.kubernetes.io/version') or meta.get('labels', {}).get('app.kubernetes.io/version', '')
        git = any('gitRepo' in v for v in ps.get('volumes', []))
        for c in ps.get('containers', []) + ps.get('initContainers', []):
            rows.append({'Namespace': meta.get('namespace', ''), 'Kind': kind, 'Name': meta.get('name', ''), 'Container': c['name'], 'Image': c.get('image', ''),
                         'VersionLabel': label, 'GitRepo': git})
    return rows


def project_crds(payload):
    rows = []
    for x in payload.get('items', []):
        meta, spec, st = x.get('metadata', {}), x.get('spec', {}), x.get('status', {})
        vv = spec.get('versions', [])
        cond = {c['type']: c['status'] for c in st.get('conditions', [])}
        conv = spec.get('conversion', {})
        rows.append({'Name': meta.get('name', ''), 'Group': spec.get('group', ''), 'Kind': spec.get('names', {}).get('kind', ''),
                     'Served': [v['name'] for v in vv if v.get('served')], 'Storage': [v['name'] for v in vv if v.get('storage')],
                     'Stored': st.get('storedVersions', []), 'Specified': [v['name'] for v in vv], 'Deprecated': [v['name'] for v in vv if v.get('deprecated')],
                     'Conversion': conv.get('strategy', 'None'),
                     'ConversionService': ((conv.get('webhook') or {}).get('clientConfig') or {}).get('service', {}) and
                     '%s/%s' % (conv['webhook']['clientConfig']['service'].get('namespace', ''), conv['webhook']['clientConfig']['service'].get('name', '')) or '',
                     'Established': cond.get('Established', 'Unknown'), 'NamesAccepted': cond.get('NamesAccepted', 'Unknown')})
    return rows


def project_pdbs(payload):
    return [{'Namespace': x['metadata'].get('namespace', ''), 'Name': x['metadata'].get('name', ''), 'Allowed': x.get('status', {}).get('disruptionsAllowed', -1),
             'Expected': x.get('status', {}).get('expectedPods', 0), 'Healthy': x.get('status', {}).get('currentHealthy', 0), 'Selector': x.get('spec', {}).get('selector'), 'MinAvailable': x.get('spec', {}).get('minAvailable'), 'MaxUnavailable': x.get('spec', {}).get('maxUnavailable'), 'UnhealthyPodEvictionPolicy': x.get('spec', {}).get('unhealthyPodEvictionPolicy','IfHealthyBudget'), 'DesiredHealthy': x.get('status', {}).get('desiredHealthy'), 'Generation': x['metadata'].get('generation'), 'ObservedGeneration': x.get('status', {}).get('observedGeneration')} for x in payload.get('items', [])]


def project_webhooks(kind, payload):
    rows = []
    for x in payload.get('items', []):
        for w in x.get('webhooks', []):
            cc = w.get('clientConfig', {})
            svc = cc.get('service') or {}
            rows.append({'Kind': kind, 'Config': x['metadata'].get('name', ''), 'Webhook': w.get('name', ''), 'FailurePolicy': w.get('failurePolicy', 'Fail'),
                         'Service': '%s/%s' % (svc.get('namespace', ''), svc.get('name', '')) if svc else '', 'URL': bool(cc.get('url')),
                         'Resources': sorted({r for rule in w.get('rules', []) for r in rule.get('resources', [])}),
                         'Rules': w.get('rules', []), 'ObjectSelector': w.get('objectSelector', {}), 'NamespaceSelectorDetails': w.get('namespaceSelector', {}), 'MatchConditions': w.get('matchConditions', []),
                         'NamespaceSelector': bool(w.get('namespaceSelector'))})
    return rows


def project_apiservices(payload):
    rows = []
    for x in payload.get('items', []):
        svc = x.get('spec', {}).get('service')
        if not svc:
            continue  # local APIServices are always served by kube-apiserver
        c = next((c for c in x.get('status', {}).get('conditions', []) if c.get('type') == 'Available'), {})
        rows.append({'Name': x['metadata'].get('name', ''), 'Service': '%s/%s' % (svc.get('namespace', ''), svc.get('name', '')), 'Available': c.get('status', 'Unknown'), 'Reason': c.get('reason', '')})
    return rows


def project_pvs(payload):
    rows = []
    for x in payload.get('items', []):
        spec, st = x.get('spec', {}), x.get('status', {})
        zones = []
        for term in (spec.get('nodeAffinity', {}).get('required', {}) or {}).get('nodeSelectorTerms', []):
            for e in term.get('matchExpressions', []):
                if e.get('key') in ('topology.kubernetes.io/zone', 'failure-domain.beta.kubernetes.io/zone'):
                    zones += e.get('values', [])
        claim = spec.get('claimRef', {})
        rows.append({'Name': x['metadata'].get('name', ''), 'Driver': spec.get('csi', {}).get('driver', ''), 'Zones': sorted(set(zones)), 'Phase': st.get('phase', ''),
                     'Claim': '%s/%s' % (claim.get('namespace', ''), claim.get('name', '')) if claim else ''})
    return rows


def project_services(payload):
    rows = []
    for x in payload.get('items', []):
        spec, meta = x.get('spec', {}), x.get('metadata', {})
        ann = meta.get('annotations', {}) or {}
        tls = {k: v for k, v in ann.items() if k in ('service.beta.kubernetes.io/oci-load-balancer-tls-secret', 'service.beta.kubernetes.io/oci-load-balancer-tls-backendset-secret')}
        if spec.get('type') == 'LoadBalancer' and tls or spec.get('externalIPs'):
            rows.append({'Namespace': meta.get('namespace', ''), 'Name': meta.get('name', ''), 'Type': spec.get('type', ''), 'ExternalIPs': len(spec.get('externalIPs', [])), 'TLS': tls})
    return rows


def parse_deprecated_metrics(text):
    out = {}
    for line in text.splitlines():
        if not line.startswith('apiserver_requested_deprecated_apis{'):
            continue
        labels = dict(re.findall(r'(\w+)="([^"]*)"', line))
        key = (labels.get('group', ''), labels.get('version', ''), labels.get('resource', ''), labels.get('removed_release', ''))
        out[key] = True
    return [{'Group': g, 'Version': v, 'Resource': r, 'RemovedIn': rel} for (g, v, r, rel) in sorted(out)]


class Collector:
    def __init__(self, args):
        self.args = args
        self.coverage = []

    def run(self, name, cmd, kind='json', optional=False):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=self.args.timeout)
            if r.returncode:
                raise ValueError('exit %d; check access/tool availability (stderr not retained)' % r.returncode)
            data = json.loads(r.stdout) if kind == 'json' else r.stdout
            self.coverage.append({'Query': name, 'Status': 'COLLECTED', 'Detail': ''})
            print('%-34s COLLECTED' % name, flush=True)
            return data
        except (OSError, ValueError, subprocess.TimeoutExpired) as e:
            self.coverage.append({'Query': name, 'Status': 'SKIPPED' if optional else 'UNVERIFIED', 'Detail': str(e)})
            print('%-34s %s' % (name, 'SKIPPED' if optional else 'UNVERIFIED'), flush=True)
            return None


def trim_catalog(raw):
    return [{'name': x['name'], 'versions': [{k: v.get(k) for k in ('version-number', 'status', 'description', 'kubernetes-version-filters')} for v in x.get('versions', [])]} for x in raw]


def project_nodepool(p):
    cfg, cyc, ev = p.get('node-config-details') or {}, p.get('node-pool-cycling-details') or {}, p.get('node-eviction-node-pool-settings') or {}
    src = p.get('node-source-details') or {}
    return {'Id': p.get('id', ''), 'Name': p.get('name', ''), 'Version': p.get('kubernetes-version', ''), 'State': p.get('lifecycle-state', ''),
            'Shape': p.get('node-shape', ''), 'ImageId': src.get('image-id', ''), 'Size': cfg.get('size', p.get('quantity-per-subnet', '')),
            'ADs': sorted({(c.get('availability-domain') or '').split(':')[-1] for c in cfg.get('placement-configs') or [] if c.get('availability-domain')}),
            'CyclingEnabled': cyc.get('is-node-cycling-enabled'), 'MaxSurge': cyc.get('maximum-surge'), 'MaxUnavailable': cyc.get('maximum-unavailable'),
            'EvictionGrace': ev.get('eviction-grace-duration'), 'ForceDelete': ev.get('is-force-delete-after-grace-duration'),
            'Nodes': [{'Name': n.get('name', ''), 'IP': n.get('private-ip', ''), 'Version': n.get('kubernetes-version', ''), 'State': n.get('lifecycle-state', '')} for n in p.get('nodes') or []]}


def collect(args):
    c = Collector(args)
    inv = {'schema_version': 3, 'context': args.context or 'unknown', 'collected_at': now(), 'provider': 'kubernetes', 'resources': {}, 'cluster': {},
           'nodepools': [], 'virtual_nodepools': [], 'addons': [], 'addon_catalogs': {}, 'offered_versions': [], 'images': {}, 'kubernetes': {}}
    kc = ['kubectl'] + (['--context', args.context] if args.context else []) + ['--request-timeout=25s']
    ver = c.run('kubectl version', kc + ['version', '-o', 'json'])
    inv['kubernetes'] = {'server': (ver or {}).get('serverVersion', {}).get('gitVersion', 'UNKNOWN'), 'client': (ver or {}).get('clientVersion', {}).get('gitVersion', 'UNKNOWN')}
    res = inv['resources']
    if ver:
        raw = c.run('nodes', kc + ['get', 'nodes', '-o', 'json'])
        if raw is not None:
            res['nodes'] = project_nodes(raw)
        workloads, problems, got = [], [], False
        raw = c.run('pods', kc + ['get', 'pods', '-A', '-o', 'json'])
        if raw is not None:
            res['rollout_pods'] = rollout_projection('Pod', raw)
            imgs, problems = project_pods(raw)
            workloads += imgs
            got = True
        for kind, name in (('Deployment', 'deployments'), ('DaemonSet', 'daemonsets'), ('StatefulSet', 'statefulsets'), ('CronJob', 'cronjobs')):
            raw = c.run(name, kc + ['get', name, '-A', '-o', 'json'])
            if raw is not None:
                workloads += project_controllers(kind, raw)
                if kind in ('Deployment','StatefulSet'):
                    res.setdefault('rollout_workloads', []).extend(rollout_projection(kind, raw))
                got = True
        if got:
            res['workloads'] = workloads
            res['pod_problems'] = problems
        simple = [('crds', 'customresourcedefinitions', False, project_crds), ('pdbs', 'poddisruptionbudgets', True, project_pdbs),
                  ('apiservices', 'apiservices', False, project_apiservices), ('pvs', 'persistentvolumes', False, project_pvs), ('services', 'services', True, project_services)]
        for key, name, ns, fn in simple:
            raw = c.run(name, kc + ['get', name] + (['-A'] if ns else []) + ['-o', 'json'])
            if raw is not None:
                res[key] = fn(raw)
        hooks = []
        ok = True
        for kind, name in (('Validating', 'validatingwebhookconfigurations'), ('Mutating', 'mutatingwebhookconfigurations')):
            raw = c.run(name, kc + ['get', name, '-o', 'json'])
            if raw is None:
                ok = False
            else:
                hooks += project_webhooks(kind, raw)
        if ok:
            res['webhooks'] = hooks
            ready = {}
            for svc in sorted({h['Service'] for h in hooks if h['Service'] and h['FailurePolicy'] == 'Fail'}):
                ns, name = svc.split('/')
                raw = c.run('endpoints ' + svc, kc + ['get', 'endpointslices', '-n', ns, '-l', 'kubernetes.io/service-name=' + name, '-o', 'json'], optional=True)
                if raw is not None:
                    ready[svc] = sum(1 for s in raw.get('items', []) for e in s.get('endpoints', []) if (e.get('conditions') or {}).get('ready') is not False)
            res['webhook_ready'] = ready
        txt = c.run('deprecated API metrics', kc + ['get', '--raw', '/metrics'], kind='text', optional=True)
        if txt is not None:
            res['deprecated_apis'] = parse_deprecated_metrics(txt)
    if not args.skip_oci:
        cfg = c.run('kubeconfig exec args', kc + ['config', 'view', '--minify', '-o', 'json'], optional=True)
        cargs = ((cfg or {}).get('users') or [{}])[0].get('user', {}).get('exec', {}).get('args', [])

        def getarg(flag):
            return cargs[cargs.index(flag) + 1] if flag in cargs and cargs.index(flag) + 1 < len(cargs) else None
        cluster_id, region = getarg('--cluster-id') or args.cluster_id, args.region or getarg('--region')
        if args.cluster_id and getarg('--cluster-id') and args.cluster_id != getarg('--cluster-id'):
            raise ValueError('--cluster-id does not match the selected kubectl context')
        if cluster_id and region:
            inv['provider'] = 'oke'
            oci = ['oci', '--region', region, '--connection-timeout', '10', '--read-timeout', '25', '--no-retry']
            profile = args.profile or getarg('--profile')
            if profile:
                oci += ['--profile', profile]
            raw = c.run('oci cluster', oci + ['ce', 'cluster', 'get', '--cluster-id', cluster_id])
            cl = (raw or {}).get('data', {})
            inv['cluster'] = {'Id': cluster_id, 'Name': cl.get('name', ''), 'Version': cl.get('kubernetes-version', ''), 'State': cl.get('lifecycle-state', ''), 'Type': cl.get('type', ''),
                              'KmsKey': bool(cl.get('kms-key-id')), 'AvailableUpgrades': cl.get('available-kubernetes-upgrades'), 'Region': region,
                              'CNI': [x.get('cni-type') for x in cl.get('cluster-pod-network-options') or []]}
            comp = args.compartment_id or cl.get('compartment-id')
            raw = c.run('oci cluster-options', oci + ['ce', 'cluster-options', 'get', '--cluster-option-id', 'all'])
            inv['offered_versions'] = [norm(v) for v in (raw or {}).get('data', {}).get('kubernetes-versions', [])]
            if comp:
                raw = c.run('oci node pools', oci + ['ce', 'node-pool', 'list', '--compartment-id', comp, '--cluster-id', cluster_id, '--all'])
                for p in (raw or {}).get('data', []):
                    full = c.run('oci node pool ' + p.get('name', ''), oci + ['ce', 'node-pool', 'get', '--node-pool-id', p['id']])
                    inv['nodepools'].append(project_nodepool((full or {}).get('data', p)))
                raw = c.run('oci virtual node pools', oci + ['ce', 'virtual-node-pool', 'list', '--compartment-id', comp, '--cluster-id', cluster_id, '--all'], optional=True)
                inv['virtual_nodepools'] = [{'Name': p.get('display-name', p.get('name', '')), 'Version': p.get('kubernetes-version', ''), 'State': p.get('lifecycle-state', '')} for p in (raw or {}).get('data', [])]
            else:
                c.coverage.append({'Query': 'oci node pools', 'Status': 'UNVERIFIED', 'Detail': 'compartment id unknown; pass --compartment-id'})
            if not args.skip_image_lookup:
                for iid in sorted({p['ImageId'] for p in inv['nodepools'] if p['ImageId']}):
                    raw = c.run('oci image ' + iid[-12:], oci + ['compute', 'image', 'get', '--image-id', iid], optional=True)
                    if raw:
                        inv['images'][iid] = (raw.get('data') or {}).get('display-name', '')
            raw = c.run('oci installed add-ons', oci + ['ce', 'cluster', 'list-addons', '--cluster-id', cluster_id, '--all'], optional=True)
            inv['addons'] = [{k: x.get(k) for k in ('name', 'current-installed-version', 'lifecycle-state')} for x in (raw or {}).get('data', [])]
            source = inv['cluster']['Version'] or inv['kubernetes']['server']
            try:
                rounds = build_rounds(args.source_version or source, args.target, inv['offered_versions'], args.step_versions)
            except ValueError as e:
                c.coverage.append({'Query': 'round planning', 'Status': 'UNVERIFIED', 'Detail': str(e)})
                rounds = []
            for r in rounds:
                if not exact(r['To']):
                    c.coverage.append({'Query': 'OCI add-on catalog ' + r['To'], 'Status': 'UNVERIFIED', 'Detail': 'No exact patch offered for this minor; pass --step-version'})
                    continue
                raw = c.run('oci add-on catalog ' + r['To'], oci + ['ce', 'addon-option', 'list', '--kubernetes-version', 'v' + r['To'], '--all'])
                if raw:
                    inv['addon_catalogs'][r['To']] = trim_catalog(raw.get('data', []))
        else:
            c.coverage.append({'Query': 'OCI discovery', 'Status': 'UNVERIFIED', 'Detail': 'Context is not a standard OCI exec kubeconfig; pass --cluster-id and --region or use --skip-oci'})
    inv['coverage'] = c.coverage
    return inv


# ----------------------------------------------------------------------------------------------
# Assessment
# ----------------------------------------------------------------------------------------------
def row(rnd, comp, check, cur, compat, result, remarks, ref):
    return {'Round': rnd, 'Component': comp, 'Check': check, 'Current': cur, 'Target / compatible': compat, 'Result': result, 'Remarks / workaround': remarks, 'Reference': ref}


def worst(results):
    return 'FAIL' if 'FAIL' in results else 'UNVERIFIED' if 'UNVERIFIED' in results else 'PASS'


def short(items, n=8):
    items = list(items)
    return ', '.join(items[:n]) + (' (+%d more)' % (len(items) - n) if len(items) > n else '')


def first_round(rounds, min_minor):
    return next((r for r in rounds if kminor(r['To']) >= min_minor), None)


def group_images(inv, catalog):
    groups, other = {}, set()
    for w in inv['resources'].get('workloads', []):
        img = w['Image']
        if img == 'auto':
            continue
        pid, name = identify(img, catalog)
        if pid is None:
            other.add(img)
            continue
        cur = image_semver(image_parts(img)[1])
        src = 'image tag'
        if not cur and re.fullmatch(r'v?\d+\.\d+(\.\d+)?', w.get('VersionLabel') or ''):
            cur, src = norm(w['VersionLabel']), 'version label (not image-pinned)'
        cur = cur or 'UNRESOLVED (%s)' % ('latest tag' if image_parts(img)[1] in ('', 'latest') and not image_parts(img)[2] else 'digest/non-semver tag')
        managed = is_oke_managed_image(img)
        g = groups.setdefault((pid, cur, managed), {'id': pid, 'name': name, 'current': cur, 'managed': managed, 'src': src, 'images': set(), 'ns': set()})
        g['images'].add(img)
        g['ns'].add(w['Namespace'])
    return groups, other


def build_report(inv, catalog, target, source=None, steps=None, today=None, args_scenario=False):
    if inv.get('schema_version') != 3:
        raise ValueError('Unsupported inventory schema (expected 3); recollect with this script.')
    today = today or dt.datetime.now(dt.timezone.utc).date()
    stale = (today - dt.date.fromisoformat(catalog['reviewed_on'])).days > catalog['refresh_after_days']
    cluster = inv.get('cluster') or {}
    observed = cluster.get('Version') or inv['kubernetes'].get('server') or 'UNKNOWN'
    src = source or observed
    offered = inv.get('offered_versions', [])
    rounds = build_rounds(src, target, offered, steps or {})
    final = rounds[-1]['To']
    projects = {p['id']: p for p in catalog['projects']}
    res = inv['resources']
    provider = inv['provider']
    sec = collections.OrderedDict((k, []) for k in ('1 Add-ons', '2 Open-source', '3 CRDs', '4 Node pools', '5 Readiness'))
    pre = 'Pre-flight'

    # ---- 5. Readiness: control-plane path ------------------------------------------------
    r5 = sec['5 Readiness']
    for i, r in enumerate(rounds):
        to, frm = r['To'], r['From']
        if offered:
            ok = norm(to) in offered
            rem = ('Offered by OKE in this region.' if ok else 'Not offered by OKE in this region. Offered: %s. If the source minor is no longer offered, raise an Oracle Support request or contact your Oracle team before planning; do not skip control-plane minors.' % short(offered))
            if i == 0 and ok and cluster.get('AvailableUpgrades') is not None and norm(to) not in [norm(x) for x in cluster['AvailableUpgrades']]:
                ok, rem = False, 'Version is offered in the region but not in this cluster\'s available upgrades (%s). Use one of those or upgrade stepwise.' % short(cluster['AvailableUpgrades'])
            r5.append(row(r['Label'], 'Control plane', 'Target version offered by OKE', frm, to, 'PASS' if ok else 'FAIL', rem, REF['oke_options']))
        else:
            r5.append(row(r['Label'], 'Control plane', 'Target version offered by OKE', frm, to, 'UNVERIFIED', 'OKE offered versions not collected (no OCI access). Confirm the exact patch in Console/`oci ce cluster-options get --cluster-option-id all`.', REF['oke_options']))
        n = kminor(to) - kminor(frm)
        r5.append(row(r['Label'], 'Control plane', 'One minor at a time', frm, to, 'PASS' if n <= 1 else 'FAIL', 'Control plane advances one minor per round; worker pools may skip minors within the skew limit.' if n <= 1 else 'Split the upgrade into one-minor rounds.', REF['oke_versions']))
    sm = mstr(src)
    eos = OKE_EOS.get(sm)
    if eos:
        days = (dt.date.fromisoformat(eos[0]) - today).days
        r5.append(row(pre, 'Control plane', 'Source version in OKE support', src, 'supported until ' + eos[0], 'PASS' if days >= 0 else 'FAIL',
                      ('OKE support ends in %d days; schedule the first round now.' % days) if days >= 0 else 'OKE support for %s ended %s (%d days ago). Upgrade urgently; support may be limited.' % (sm, eos[0], -days), eos[1]))
    elif offered and sm not in {mstr(v) for v in offered}:
        r5.append(row(pre, 'Control plane', 'Source version in OKE support', src, 'minor offered: ' + short(sorted({mstr(v) for v in offered})), 'FAIL', 'Source minor is no longer offered by OKE (out of support). Upgrade urgently.', REF['oke_versions']))
    else:
        r5.append(row(pre, 'Control plane', 'Source version in OKE support', src, 'currently offered', 'UNVERIFIED', 'Support end date is not established by the reviewed metadata; version availability alone is not proof of support.', REF['oke_versions']))
    if cluster:
        r5.append(row(pre, 'Cluster', 'Cluster lifecycle ACTIVE', cluster.get('State', ''), 'ACTIVE', 'PASS' if cluster.get('State') == 'ACTIVE' else 'FAIL',
                      'Cluster is ACTIVE.' if cluster.get('State') == 'ACTIVE' else 'Wait for/finish in-flight work requests (Console > Work requests) before starting.', REF['oke_cp']))
    nodes = res.get('nodes')
    if nodes is not None:
        bad = [n['Name'] for n in nodes if n['Ready'] != 'True']
        r5.append(row(pre, 'Worker nodes', 'All nodes Ready (OKE requirement)', '%d/%d Ready' % (len(nodes) - len(bad), len(nodes)), 'all Ready', 'PASS' if not bad else 'FAIL',
                      'All nodes Ready.' if not bad else 'Control-plane upgrade needs every worker node READY. Fix or delete NotReady nodes: %s.' % short(bad), REF['oke_cp']))
    kc = inv['kubernetes'].get('client', 'UNKNOWN')
    for r in rounds:
        try:
            diff = abs(kminor(kc) - kminor(r['To']))
            ok = diff <= 1
            r5.append(row(r['Label'], 'Operator workstation', 'kubectl within +/-1 minor of API server', kc, '1.%d.x - 1.%d.x' % (kminor(r['To']) - 1, kminor(r['To']) + 1), 'PASS' if ok else 'FAIL',
                          'Client skew OK.' if ok else 'Install a kubectl within one minor of %s before this round.' % r['To'], REF['kubectl_skew']))
        except ValueError:
            r5.append(row(r['Label'], 'Operator workstation', 'kubectl within +/-1 minor of API server', kc, '', 'UNVERIFIED', 'kubectl client version unknown.', REF['kubectl_skew']))
    dep = res.get('deprecated_apis')
    if dep is None:
        r5.append(row(pre, 'API usage', 'Removed/deprecated API calls', 'not collected', 'none removed by target', 'UNVERIFIED',
                      'Metric apiserver_requested_deprecated_apis was not readable (needs GET on nonResourceURL /metrics). Run a manifest/cluster scan with kubent or pluto, or grant the permission and recollect.', REF['deprecation']))
    else:
        removed = [d for d in dep if d['RemovedIn'] and version(d['RemovedIn']) <= (1, kminor(final))]
        for d in removed:
            rr = next((r for r in rounds if kminor(r['To']) >= version(d['RemovedIn'])[1]), rounds[-1])
            r5.append(row(rr['Label'], 'API usage', 'Call to API removed in %s' % d['RemovedIn'], '%s/%s %s' % (d['Group'] or 'core', d['Version'], d['Resource']), 'migrate to a served version', 'FAIL',
                          'Clients/manifests still request this API. Migrate manifests, Helm charts and controllers to the replacement version before the round; find callers with audit annotation k8s.io/deprecated or kubent/pluto.', REF['deprecation']))
        if not removed:
            r5.append(row(pre, 'API usage', 'Removed/deprecated API calls', '%d deprecated API(s) seen' % len(dep), 'none removed by %s' % mstr(final), 'PASS',
                          'No call to an API removed by the target. Deprecated (still served): %s.' % (short('%s/%s %s->%s' % (d['Group'] or 'core', d['Version'], d['Resource'], d['RemovedIn']) for d in dep) or 'none'), REF['deprecation']))
    # PDB
    pdbs = res.get('pdbs')
    if pdbs is not None:
        blk = [p for p in pdbs if p['Allowed'] == 0 and p['Expected'] > 0]
        r5.append(row(pre, 'Workloads', 'PodDisruptionBudgets that block drains', '%d blocking of %d' % (len(blk), len(pdbs)), '0 blocking', 'PASS' if not blk else 'FAIL',
                      'No PDB currently blocks node drain.' if not blk else 'Zero allowed disruptions can block eviction during node drain (cordon itself still works): %s. See Workload rollout for health, replicas and application-safe PDB changes. Do not delete budgets automatically.' % short('%s/%s' % (p['Namespace'], p['Name']) for p in blk), REF['pdb']))
    # webhooks
    hooks = res.get('webhooks')
    if hooks is not None:
        ready = res.get('webhook_ready', {})
        risky = []
        for h in hooks:
            if h['FailurePolicy'] != 'Fail':
                continue
            if h['URL'] or not h['Service']:
                risky.append((h, 'UNVERIFIED', 'External URL webhook with failurePolicy=Fail; confirm reachability during the upgrade.'))
            elif h['Service'] not in ready:
                risky.append((h, 'UNVERIFIED', 'Backing endpoints not collected for failurePolicy=Fail webhook.'))
            elif ready[h['Service']] == 0:
                risky.append((h, 'FAIL', 'Snapshot reports zero ready endpoints behind %s. Requests matching this webhook rules/selectors may fail. Inspect the collected webhook rules for resource scope; this does not establish a CRD-version incompatibility or failure of all pod creation. Restore and verify the backend; do not bypass admission automatically.' % h['Service']))
            elif ready[h['Service']] == 1:
                risky.append((h, 'UNVERIFIED', 'One ready endpoint in the snapshot: test backend availability during drain. Use the operator-supported HA configuration and disruption protection; endpoint count alone does not establish outage or safe horizontal scaling.'))
        for h, rs, msg in risky:
            r5.append(row(pre, 'Admission webhook', h['Kind'] + ' ' + h['Webhook'], 'failurePolicy=Fail, ' + (h['Service'] or 'external'), 'healthy HA backend', rs, msg, REF['webhook']))
        if not risky:
            r5.append(row(pre, 'Admission webhooks', 'failurePolicy=Fail webhooks have healthy backends', '%d webhooks' % len(hooks), 'healthy', 'PASS', 'No fail-closed webhook with a missing/single backend.', REF['webhook']))
    aps = res.get('apiservices')
    if aps is not None:
        bad = [a for a in aps if a['Available'] != 'True']
        for a in bad:
            r5.append(row(pre, 'Aggregated API', a['Name'], 'Available=%s (%s)' % (a['Available'], a['Reason']), 'Available=True', 'FAIL',
                          'Unavailable aggregated API breaks discovery, namespace deletion and HPA metrics. Fix backing service %s (kubectl describe apiservice %s).' % (a['Service'], a['Name']), REF['apiservice']))
        if not bad:
            r5.append(row(pre, 'Aggregated APIs', 'All APIServices Available', '%d external' % len(aps), 'Available', 'PASS', 'All aggregated APIs are Available.', REF['apiservice']))
    pp = res.get('pod_problems')
    if pp is not None:
        r5.append(row(pre, 'Workloads', 'Baseline pod health', '%d pods not ready' % len(pp), '0', 'PASS' if not pp else 'UNVERIFIED',
                      'All active pods are ready.' if not pp else 'Fix or consciously accept before starting, otherwise upgrade failures cannot be told from pre-existing ones: %s.' % short('%s/%s (%s)' % (p['Namespace'], p['Name'], p['Reason']) for p in pp), REF['oke_cp']))
    # storage zones
    pvs = res.get('pvs')
    if pvs is not None and nodes is not None:
        have = {n['Zone'] for n in nodes if n['Zone'] and n['Ready'] == 'True'}
        zoned = [p for p in pvs if p['Zones'] and p['Phase'] in ('Bound', 'Available')]
        stranded = [p for p in zoned if not set(p['Zones']) & have]
        r5.append(row(pre, 'Storage', 'Zonal volumes have nodes in their AD', '%d zonal PVs, nodes in %s' % (len(zoned), short(sorted(have)) or 'none'), 'every PV zone has Ready nodes', 'PASS' if not stranded else 'FAIL',
                      'Every zonal volume can be re-attached after node replacement. Keep the same ADs when you create replacement node pools.' if not stranded else 'PVs with no Ready node in their AD cannot attach: %s. Add the AD to a node pool placement.' % short(p['Name'] for p in stranded), REF['pv_topology']))
    # version-gated workload checks
    wl = res.get('workloads')
    g136, g137 = first_round(rounds, 36), first_round(rounds, 37)
    if wl is not None:
        git = sorted({'%s/%s' % (w['Namespace'], w['Name']) for w in wl if w['GitRepo']})
        if g136:
            r5.append(row(g136['Label'], 'Workloads', 'gitRepo volumes (disabled from 1.36)', '%d workloads' % len(git), '0', 'PASS' if not git else 'FAIL',
                          'No workload uses a gitRepo volume.' if not git else 'gitRepo volumes are permanently disabled in 1.36; pods will not mount them. Replace with an init container (git clone) writing to an emptyDir, or git-sync sidecar: %s.' % short(git), REF['gitrepo']))
        else:
            r5.append(row('n/a', 'Workloads', 'gitRepo volumes (disabled from 1.36)', '%d workloads' % len(git), '0', 'PASS', 'Not applicable: target is below 1.36.', REF['gitrepo']))
    svcs = res.get('services')
    if svcs is not None:
        ext = [s for s in svcs if s['ExternalIPs']]
        if g136:
            r5.append(row(g136['Label'], 'Services', 'spec.externalIPs (deprecated in 1.36)', '%d services' % len(ext), 'migrate eventually', 'PASS',
                          'Not removed by 1.36-1.37 (warning only).' if not ext else 'Still works, but deprecated with a warning: %s. Replace with Service type LoadBalancer/NodePort or Gateway API.' % short('%s/%s' % (s['Namespace'], s['Name']) for s in ext), REF['extips']))
        xns = []
        for s in svcs:
            for k, v in s['TLS'].items():
                if '/' in v and v.split('/')[0] != s['Namespace']:
                    xns.append('%s/%s -> %s' % (s['Namespace'], s['Name'], v))
        if g137:
            r5.append(row(g137['Label'], 'Services', 'LB TLS secret must be in the Service namespace (enforced in 1.37)', '%d cross-namespace refs' % len(xns), '0', 'PASS' if not xns else 'FAIL',
                          'No cross-namespace TLS secret reference.' if not xns else 'OKE 1.37 rejects these and stops reconciling the Service: %s. Copy each secret into the Service namespace and update the annotation first.' % short(xns), REF['oke_137']))
        else:
            r5.append(row('n/a', 'Services', 'LB TLS secret must be in the Service namespace (enforced in 1.37)', '%d cross-namespace refs' % len(xns), '0', 'PASS', 'Not applicable: target is below 1.37.', REF['oke_137']))
    if cluster and g136:
        r5.append(row(g136['Label'], 'Cluster', 'Secrets encryption: KMS v2 (1.36+)', 'customer-managed key' if cluster.get('KmsKey') else 'Oracle-managed key', 'no blocker', 'PASS',
                      'Post-upgrade action: existing unchanged secrets stay on KMS v1 as a read fallback. Re-encrypt them with the OKE KMS v2 migration procedure.' if cluster.get('KmsKey') else 'No customer-managed key: nothing to migrate.', REF['oke_kms2']))

    # ---- 1. Add-ons ----------------------------------------------------------------------
    r1 = sec['1 Add-ons']
    installed = {a['name']: a for a in inv.get('addons', [])}
    groups, other = group_images(inv, catalog)
    for r in rounds:
        for name, a in sorted(installed.items()):
            cur = a.get('current-installed-version') or 'UNRESOLVED'
            state = a.get('lifecycle-state') or ''
            opts, before = addon_options(inv, name, r['To']), addon_options(inv, name, r['From'])
            if opts is None:
                res_, rem, comp = 'UNVERIFIED', 'Regional OCI add-on catalog for exactly %s was not collected. Run `oci ce addon-option list --kubernetes-version v%s --all` with OCI access.' % (r['To'], r['To']), 'unknown'
            else:
                comp = short(v['version-number'] for v in opts) or 'no ACTIVE option'
                if cur.startswith('UNRESOLVED'):
                    res_, rem = 'UNVERIFIED', 'Installed add-on version is not reported by OCI.'
                elif addon_matches(cur, opts):
                    res_, rem = 'PASS', 'Installed package is an ACTIVE OCI option for %s. Re-check after the control-plane upgrade; OKE may offer a newer build.' % r['To']
                else:
                    both = [v['version-number'] for v in opts if before and any(v['version-number'] == b['version-number'] for b in before)]
                    res_ = 'FAIL'
                    rem = ('Update the add-on to %s (valid for both %s and %s) BEFORE this round, then upgrade the control plane.' % (short(both, 3), r['From'], r['To'])) if both else \
                          ('No add-on build is valid for both versions. Upgrade the control plane, then immediately update the add-on to %s (Console > Add-ons or oci ce cluster update-addon).' % (short((v['version-number'] for v in opts), 3) or 'a listed target option; if none is listed, open an Oracle Support request'))
            if state and state != 'ACTIVE':
                res_, rem = 'FAIL', 'Add-on lifecycle state is %s. Resolve (Console > Add-ons > Work requests) before upgrading. %s' % (state, rem)
            r1.append(row(r['Label'], name, 'Installed package vs OCI catalog for target', '%s (%s)' % (cur, state or 'state n/a'), comp, res_, rem, REF['addon_opt']))
        for (pid, cur, managed), g in sorted(groups.items()):
            if not pid.startswith('oci:') or g['name'] in installed:
                continue
            name = g['name']
            opts = addon_options(inv, name, r['To'])
            if opts is None:
                res_, rem, comp = 'UNVERIFIED', 'Default cluster component detected from its image; OCI catalog for %s not collected.' % r['To'], 'unknown'
            elif cur.startswith('UNRESOLVED') or not opts:
                res_, rem, comp = 'UNVERIFIED', 'Cannot map this image tag to an OCI add-on option; verify it in the Console.', short(v['version-number'] for v in opts) or 'none'
            elif addon_matches(cur, opts):
                res_, rem, comp = 'PASS', 'Image version matches an ACTIVE OCI add-on option for %s.' % r['To'], short(v['version-number'] for v in opts)
            else:
                res_, rem, comp = 'UNVERIFIED', 'Image tag does not match an OCI option (tag/option naming may differ). Compare with `addon-option list` and update the add-on in the Console if it is behind.', short(v['version-number'] for v in opts)
            r1.append(row(r['Label'], name + ' (default component)', 'Image version vs OCI catalog (not listed as add-on)', cur, comp, res_, rem, REF['addon_opt']))

    # ---- 2. Open-source (not OKE add-ons) -------------------------------------------------
    r2 = sec['2 Open-source']
    for r in rounds:
        for (pid, cur, managed), g in sorted(groups.items(), key=lambda kv: (kv[1]['name'], kv[1]['current'])):
            if g['managed'] or pid.startswith('oci:'):
                continue
            to, frm = r['To'], r['From']
            if pid == 'kubectl':
                try:
                    ok = abs(kminor(cur) - kminor(to)) <= 1
                    res_ = 'PASS' if ok else 'FAIL'
                except ValueError:
                    res_, ok = 'UNVERIFIED', False
                r2.append(row(r['Label'], g['name'] + ' @ ' + short(sorted(g['ns']), 3), 'kubectl image within +/-1 minor of API server', cur, '1.%d.x - 1.%d.x' % (kminor(to) - 1, kminor(to) + 1), res_,
                              'Image skew OK.' if res_ == 'PASS' else 'Use a kubectl image within one minor of %s in jobs/cronjobs.' % to, REF['kubectl_skew']))
                continue
            p = projects[pid]
            a = assess_project(p, cur, to, today, provider, stale)
            b = assess_project(p, cur, frm, today, provider, stale)
            bridge = bridge_versions(p, frm, to, today)
            if a['result'] == 'PASS':
                rem = 'Installed release is documented for Kubernetes %s. Smoke-test after the control-plane upgrade.' % to
            elif p.get('retired'):
                rem = 'Retired upstream (no fixes or security patches). Migrate to a maintained controller (e.g. Gateway API implementation such as Envoy Gateway/Kong/Istio gateway) before or alongside this upgrade; it keeps running until an API change breaks it.'
            elif a['result'] == 'FAIL':
                if bridge:
                    rem = '%s Upgrade to %s BEFORE this round (documented for %s and %s); follow the project upgrade guide (CRDs/Helm).' % (a['reason'], bridge, frm, to)
                elif a['choices'] and not a['choices'].startswith('No maintained'):
                    rem = '%s No release covers both versions; upgrade the control plane, then immediately move to %s (stage first). Source compatibility today: %s.' % (a['reason'], a['choices'], b['result'])
                else:
                    rem = '%s No release is documented for %s yet: hold the control plane at the previous minor until the project adds support, or accept the risk after a staging rehearsal.' % (a['reason'], to)
            else:
                rem = '%s Confirm in the project\'s support page, rehearse in staging%s.' % (a['reason'], (', or move to ' + a['choices']) if a['choices'] and not a['choices'].startswith('No maintained') else '')
                if p['notes'] and p['notes'] not in rem:
                    rem += ' Note: ' + p['notes']
            r2.append(row(r['Label'], '%s @ %s' % (g['name'], short(sorted(g['ns']), 3)), 'Installed release vs target Kubernetes', cur + ('' if g['src'] == 'image tag' else ' [from ' + g['src'] + ']'), a['choices'], a['result'], rem, a['link']))
    # unknown-source CRD owners handled below
    # ---- 3. CRDs -------------------------------------------------------------------------
    r3 = sec['3 CRDs']
    crds = res.get('crds')
    if crds is not None:
        by_key = collections.defaultdict(list)
        for x in crds:
            owner = next((v for k, v in CRD_OWNERS.items() if x['Group'] == k or x['Group'].endswith('.' + k)), None)
            by_key[owner or x['Group']].append((owner, x))
        pids_present = {g['id'] for g in groups.values() if not g['managed']}
        last = rounds[-1]
        quiet = []
        for key, entries in sorted(by_key.items()):
            owner = entries[0][0]
            items = [x for _, x in entries]
            grps = sorted({x['Group'] for x in items})
            issues, results = [], []
            multi, bad = [], []
            for x in items:
                if len(x['Storage']) != 1:
                    bad.append('%s: expected exactly one storage version' % x['Name']); results.append('FAIL')
                missing = set(x['Stored']) - set(x['Specified'])
                if missing:
                    bad.append('%s: storedVersions %s no longer in spec (objects unreadable after upgrade)' % (x['Name'], short(sorted(missing)))); results.append('FAIL')
                elif len(x['Stored']) > 1:
                    multi.append(x['Name']); results.append('UNVERIFIED')
                if x['Established'] != 'True' or x['NamesAccepted'] == 'False':
                    bad.append('%s: not Established / name conflict' % x['Name']); results.append('FAIL')
            issues += bad
            if multi:
                issues.append('%d CRD(s) still list old storedVersions (%s): safe now, but migrate objects before a newer release drops those versions' % (len(multi), short(multi, 3)))
            conv = sorted({'%s (%s)' % (x['Name'], x['ConversionService']) for x in items if x['Conversion'] == 'Webhook'})
            if conv:
                issues.append('conversion webhook must stay available during node drains: %s' % short(conv, 3)); results.append('UNVERIFIED')
            owner_state, owner_ref = '', REF['crd']
            if owner:
                addon = CRD_ADDON_OWNERS.get(owner)
                if addon and addon in installed:
                    ar = next((x for x in r1 if x['Component'] == addon and x['Round'] == last['Label']), None)
                    rs = ar['Result'] if ar else 'UNVERIFIED'
                    owner_state = 'OKE add-on %s %s -> %s for %s' % (addon, installed[addon].get('current-installed-version') or '', rs, last['To'])
                    owner_ref = REF['addon_opt']
                    if rs != 'PASS':
                        issues.append('Owning OKE add-on is %s for %s (see section 1): update the add-on; it manages these CRDs.' % (rs, last['To'])); results.append(rs)
                elif owner in projects and owner in pids_present:
                    cands = [g for g in groups.values() if g['id'] == owner and not g['managed']]
                    ar = [assess_project(projects[owner], g['current'], last['To'], today, provider, stale) for g in cands]
                    rs = worst([x['result'] for x in ar])
                    owner_state = '%s %s -> %s for %s' % (projects[owner]['name'], short(sorted({g['current'] for g in cands})), rs, last['To'])
                    owner_ref = ar[0]['link']
                    if rs != 'PASS':
                        issues.append('Owning project is %s for %s (see section 2): upgrade the operator and apply its new CRDs per its upgrade guide; Helm does not upgrade CRDs in crds/ automatically.' % (rs, last['To'])); results.append(rs)
                else:
                    owner_state = 'owner %s not detected' % projects.get(owner, {}).get('name', owner)
                    issues.append('CRDs present but no %s controller image was found; custom resources may be unmanaged or the controller uses an unrecognised image/mirror.' % projects.get(owner, {}).get('name', owner)); results.append('UNVERIFIED')
            result = worst(results)
            if result == 'PASS' and not owner:
                quiet += grps
                continue
            dep = sorted({v for x in items for v in x['Deprecated']})
            rem = ' | '.join(issues) if issues else 'Version structure healthy; every stored version still exists in the CRD.'
            if dep:
                rem += ' Deprecated served versions: %s.' % short(dep)
            if bad and any('storedVersions' in i for i in bad):
                rem += ' Workaround: rewrite objects to the storage version (kube-storage-version-migrator, or `kubectl get <crd> -A -o json | kubectl replace -f -`), then remove the old version from status.storedVersions.'
            label = (projects[owner]['name'] if owner in projects else owner) if owner else key
            r3.append(row(pre, '%s (%d CRDs, %s)' % (label, len(items), short(grps, 3)) , 'Versions, Established, conversion, owner compatibility', owner_state or 'no known owner', 'owner supports %s' % mstr(final), result, rem,
                          REF['crd_migrate'] if bad else owner_ref))
        if quiet:
            r3.append(row(pre, '%d other API groups' % len(quiet), 'Versions and Established', '%d groups' % len(quiet), 'healthy', 'PASS',
                          'No structural problem found in: %s. Schema compatibility with newer operator releases is not evaluated.' % short(quiet, 12), REF['crd']))

    # ---- 4. Node pools -------------------------------------------------------------------
    r4 = sec['4 Node pools']
    plan = []
    knodes = nodes or []
    by_ip = {n['InternalIP']: n for n in knodes if n['InternalIP']}
    mapped = set()
    cp_versions = [r['To'] for r in rounds]
    for pool in inv.get('nodepools', []):
        pk = [by_ip[n['IP']] for n in pool['Nodes'] if n['IP'] in by_ip]
        mapped |= {k['InternalIP'] for k in pk}
        vers = [k['Kubelet'] for k in pk if k['Kubelet']] or [n['Version'] for n in pool['Nodes'] if n['Version']] or [pool['Version']]
        try:
            lo, hi = min(vers, key=kversion), max(vers, key=kversion)
        except ValueError:
            lo = hi = pool['Version']
        oses = sorted({k['OS'] for k in pk if k['OS']})
        imgname = inv.get('images', {}).get(pool['ImageId'], '')
        pool_min = kminor(lo)
        exceed = [r for r in rounds if kminor(r['To']) - pool_min > MAX_SKEW]
        for r in rounds:
            skew = kminor(r['To']) - pool_min
            if kminor(hi) > kminor(r['To']) or (kminor(hi) == kminor(r['To']) and kversion(hi) > kversion(r['To'])):
                rs, rem = 'FAIL', 'Nodes run a newer Kubernetes (%s) than the control plane target %s; workers must never be ahead.' % (hi, r['To'])
            elif skew > MAX_SKEW:
                keep = r['From']
                rs = 'FAIL'
                rem = 'Skew %d exceeds the limit of %d. Before this round the pool must reach >= 1.%d (control plane is at %s): create a new node pool at %s and drain/delete this one, or upgrade it in place.' % (skew, MAX_SKEW, kminor(r['To']) - MAX_SKEW, keep, keep)
            else:
                rs = 'PASS'
                rem = 'Skew %d of %d allowed.%s' % (skew, MAX_SKEW, ' At the limit: this pool must be upgraded before the next control-plane round.' if skew == MAX_SKEW else '')
            r4.append(row(r['Label'], pool['Name'], 'Worker version skew vs control plane', '%s (nodes %s)' % (pool['Version'] or 'n/a', lo if lo == hi else lo + ' .. ' + hi), 'node minor 1.%d - 1.%d' % (max(kminor(r['To']) - MAX_SKEW, 0), kminor(r['To'])), rs, rem, REF['skew']))
        # image / OS for >=1.35
        g135 = first_round(rounds, 35)
        needs_image_change = False
        if g135:
            ol7 = any(re.search(r'Oracle Linux Server 7|Oracle-Linux-7', x) for x in oses + [imgname])
            oke_img = 'OKE' in imgname
            if ol7:
                rs, needs_image_change = 'FAIL', True
                rem = 'Oracle Linux 7 images are not supported for 1.35+ (OKE OL8 images and cgroups v2 required). Create a new node pool with an OKE Oracle Linux 8 image built for the target version and migrate.'
            elif imgname and oke_img:
                rs, rem = 'PASS', 'OKE image (%s). Choose the OKE image built for the target version when upgrading.' % imgname
            elif not oses and not imgname:
                rs, rem = 'UNVERIFIED', 'No node OS information collected for this pool.'
            else:
                rs = 'UNVERIFIED'
                rem = 'OS %s%s is not confirmed as an OKE image. For 1.35+ use OKE images; platform images are not recommended, and custom OL8 images need cgroups v2 enabled.' % (short(oses) or 'unknown', ' / image ' + imgname if imgname else '')
            r4.append(row(g135['Label'], pool['Name'], 'Node image/OS supported for 1.35+', short(oses) or imgname or 'unknown', 'OKE OL8 image, cgroups v2', rs, rem, REF['oke_images'] if rs != 'FAIL' else REF['oke_cgroup2']))
        else:
            r4.append(row('n/a', pool['Name'], 'Node image/OS supported for 1.35+', short(oses) or 'unknown', 'n/a', 'PASS', 'Not applicable: target is below 1.35.', REF['oke_images']))
        if pool['Version'] and kversion(pool['Version']) > kversion(lo) and kminor(pool['Version']) > pool_min:
            r4.append(row(pre, pool['Name'], 'Nodes already cycled to pool version', 'pool %s, nodes %s' % (pool['Version'], lo), 'nodes at pool version', 'UNVERIFIED',
                          'The pool version was raised but existing nodes still run %s; skew is evaluated on actual nodes. Cycle the nodes (replace boot volume/replace nodes) to finish.' % lo, REF['oke_managed']))
        # plan
        if exceed or needs_image_change:
            method = 'NEW NODE POOL (out-of-place)'
            why = []
            if exceed:
                why.append('skew would exceed %d at %s (first at %s)' % (MAX_SKEW, final, exceed[0]['Label']))
            if needs_image_change:
                why.append('OS image must change (OL7/unsupported image)')
            deadlines = ([exceed[0]] if exceed else []) + ([g135] if needs_image_change and g135 else [])
            deadline = min(deadlines, key=lambda d: d['Round'])
            steps_txt = 'Create a node pool at %s using an OKE OL8 image with the same shape and ADs (%s); cordon and drain the old pool respecting PDBs; verify workloads; delete the old pool. Complete this before %s.' % (
                deadline['From'], short(pool['ADs']) or 'current ADs', deadline['Label'])
            if pool['ADs'] and pvs:
                zones = {z for p in pvs for z in p['Zones']}
                if zones & {a for a in pool['ADs']}:
                    steps_txt += ' Zonal block volumes exist in this pool\'s AD(s): the new pool must include them.'
        else:
            method = 'IN-PLACE (upgrade pool, cycle nodes)'
            why = ['skew stays within %d at every round' % MAX_SKEW]
            steps_txt = 'After the control plane reaches the target, set the pool to the target version and cycle nodes (replace boot volume or replace node) with max surge %s / max unavailable %s; drain respects PDBs (eviction grace %s).' % (
                pool['MaxSurge'] if pool['MaxSurge'] is not None else 'default', pool['MaxUnavailable'] if pool['MaxUnavailable'] is not None else 'default', pool['EvictionGrace'] or 'default')
            if len(pool['Nodes']) == 1 or pool['Size'] in (1, '1'):
                steps_txt += ' Single-node pool: expect downtime for its pods, or add a node first.'
        plan.append({'Node pool': pool['Name'], 'Type': 'managed', 'Pool version': pool['Version'], 'Node versions': lo if lo == hi else lo + ' .. ' + hi, 'Nodes': len(pool['Nodes']) or pool['Size'],
                     'Shape': pool['Shape'], 'OS / image': short(oses) or imgname or 'unknown', 'ADs': short(pool['ADs']), 'Skew at final target': kminor(final) - pool_min,
                     'Recommended method': method, 'Why': '; '.join(why), 'Steps': steps_txt, 'Reference': REF['oke_managed']})
    for vp in inv.get('virtual_nodepools', []):
        for r in rounds:
            r4.append(row(r['Label'], vp['Name'] + ' (virtual)', 'Virtual node pool follows the control plane', vp['Version'], r['To'], 'PASS', 'Virtual nodes upgrade automatically with the control plane; no worker action. Re-test pods after the round.', REF['oke_workers']))
        plan.append({'Node pool': vp['Name'], 'Type': 'virtual', 'Pool version': vp['Version'], 'Node versions': vp['Version'], 'Nodes': '', 'Shape': 'serverless', 'OS / image': 'managed by OKE', 'ADs': '',
                     'Skew at final target': 0, 'Recommended method': 'AUTOMATIC (with control plane)', 'Why': 'virtual nodes follow the control plane', 'Steps': 'No action; validate workloads after the control-plane upgrade.', 'Reference': REF['oke_workers']})
    orphans = [n for n in knodes if n['InternalIP'] not in mapped and inv.get('nodepools')]
    if orphans:
        for n in orphans:
            r4.append(row(pre, n['Name'], 'Node belongs to an OKE node pool', n['Kubelet'], 'managed node pool member', 'UNVERIFIED',
                          'Node is not in any managed node pool (self-managed or virtual). Self-managed nodes are upgraded by replacing them; verify skew manually (%s vs %s).' % (n['Kubelet'], final), REF['oke_workers']))
    if not inv.get('nodepools') and not inv.get('virtual_nodepools'):
        # no OCI data: kubectl-only skew view per observed kubelet version
        for r in rounds:
            for v in sorted({n['Kubelet'] for n in knodes if n['Kubelet']}):
                sk = kminor(r['To']) - kminor(v)
                r4.append(row(r['Label'], 'nodes running ' + v, 'Worker version skew vs control plane (kubectl only)', v, 'node minor 1.%d - 1.%d' % (kminor(r['To']) - MAX_SKEW, kminor(r['To'])), 'PASS' if 0 <= sk <= MAX_SKEW else 'FAIL',
                              'Skew %d of %d.' % (sk, MAX_SKEW) if 0 <= sk <= MAX_SKEW else 'Skew limit violated: replace with a new pool at a compatible version.', REF['skew']))
        plan.append({'Node pool': 'OCI data not collected', 'Type': '', 'Pool version': '', 'Node versions': '', 'Nodes': len(knodes), 'Shape': '', 'OS / image': '', 'ADs': '', 'Skew at final target': '',
                     'Recommended method': 'UNVERIFIED', 'Why': 'No node pool metadata (no OCI CLI access).', 'Steps': 'Rerun with OCI CLI access to list node pools.', 'Reference': REF['oke_managed']})

    # ---- summary ---------------------------------------------------------------------------
    all_rows = [dict(x, Section=k) for k, v in sec.items() for x in v]
    stages = []
    for r in rounds:
        mine = [x for x in all_rows if x['Round'] in (r['Label'], pre)]
        c = {k: sum(x['Result'] == k for x in mine) for k in RESULTS}
        gate = 'BLOCKED' if c['FAIL'] else 'REVIEW' if c['UNVERIFIED'] else 'REVIEW' if any(x['Status'] == 'UNVERIFIED' for x in inv['coverage']) else 'READY'
        stages.append({'Round': r['Label'], 'FAIL': c['FAIL'], 'UNVERIFIED': c['UNVERIFIED'], 'PASS': c['PASS'], 'Gate': gate,
                       'Control-plane step': 'oci ce cluster update --cluster-id <OCID> --kubernetes-version v%s' % r['To']})
    incomplete = [x for x in inv['coverage'] if x['Status'] == 'UNVERIFIED']
    sections = {k: {s: sum(x['Result'] == s for x in v) for s in RESULTS} for k, v in sec.items()}
    summary = [{'Item': 'Cluster', 'Value': cluster.get('Name') or inv['context'], 'Note': 'OKE %s, %s' % (cluster.get('Type') or 'type n/a', cluster.get('Region', ''))},
               {'Item': 'Observed control plane', 'Value': observed, 'Note': 'Planning scenario: ' + src if source else 'Collected'},
               {'Item': 'Target', 'Value': final, 'Note': '%d round(s), one control-plane minor each' % len(rounds)},
               {'Item': 'Collected', 'Value': inv['collected_at'], 'Note': 'Offline rebuilds do not refresh live data'},
               {'Item': 'Open-source catalog reviewed', 'Value': catalog['reviewed_on'], 'Note': 'STALE: PASS downgraded to UNVERIFIED until refreshed' if stale else 'Version matrices; not runtime certification'},
               {'Item': 'Collection gaps', 'Value': len(incomplete), 'Note': short('%s' % x['Query'] for x in incomplete) or 'none'},
               {'Item': 'Other images (not in catalog)', 'Value': len(other), 'Note': 'Listed in Inventory; not assessed'}]
    report = {'schema_version': 3, 'meta': {'target': final, 'source': src, 'observed': observed, 'rounds': rounds, 'stale': stale, 'generated': now()},
              'summary': summary, 'stages': stages, 'section_counts': sections, 'sheets': collections.OrderedDict()}
    sh = report['sheets']
    sh['Summary'] = summary
    sh['Rounds'] = stages
    for k, v in sec.items():
        sh[k] = v
    sh['Node pool plan'] = plan
    sh['Manual checklist'] = MANUAL
    sh['Inventory'] = [{'Image': i, 'Tag': image_parts(i)[1] or 'none', 'Digest pinned': bool(image_parts(i)[2])} for i in sorted(other)] if other else []
    sh['Collection status'] = inv['coverage']
    add_review_sheets(report, inv, catalog, today)
    return report


MANUAL = [
    {'Check': 'Rehearse the same round in a non-production cluster', 'Why': 'Control plane cannot be downgraded after upgrade.', 'Reference': REF['oke_cp']},
    {'Check': 'Back up application data and cluster objects (Velero/CSI snapshots, database dumps, manifests in Git)', 'Why': 'OKE does not back up workload data; node replacement is a failure domain.', 'Reference': REF['oke_managed']},
    {'Check': 'Service limits/quota for surge or replacement nodes (shape, OCPU, block volume) and free subnet IPs (VCN-native pod IPs)', 'Why': 'Node cycling and new node pools temporarily add capacity.', 'Reference': REF['oke_managed']},
    {'Check': 'Maintenance window, change freeze, on-call and rollback owner agreed', 'Why': 'Node cycling evicts every pod; rollback is replacing pools, not the control plane.', 'Reference': REF['oke_upgrade']},
    {'Check': 'Critical workloads have >=2 replicas, anti-affinity across ADs and sensible PDBs', 'Why': 'Drains are safe only for replicated workloads.', 'Reference': REF['pdb']},
    {'Check': 'Load balancers, health checks, ingress/gateway, DNS and certificates smoke tests prepared', 'Why': 'Add-on or controller restarts briefly interrupt traffic paths.', 'Reference': REF['oke_137']},
    {'Check': 'Monitoring/alerting muted or tuned, and dashboards ready for post-upgrade comparison', 'Why': 'Node cycling triggers expected alerts.', 'Reference': REF['oke_upgrade']},
    {'Check': 'Admin/CI credentials, IAM policies and kubectl/OCI CLI versions are current', 'Why': 'Operator access is needed throughout; kubectl must be within one minor.', 'Reference': REF['kubectl_skew']},
    {'Check': 'Functional tests of operators/CRDs/storage after each round', 'Why': 'This tool checks versions and structure, it does not run functional tests.', 'Reference': REF['oke_upgrade']},
]
for _m in MANUAL:
    _m['Result'] = 'MANUAL'

# ----------------------------------------------------------------------------------------------
# Output: XLSX (stdlib) and HTML
# ----------------------------------------------------------------------------------------------
def write_xlsx(path, sheets):
    ns = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
    rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
    pkg = 'http://schemas.openxmlformats.org/package/2006/relationships'
    ET.register_namespace('', ns)
    ET.register_namespace('r', rel)

    def el(parent, tag, attrs=None, text=None):
        x = ET.SubElement(parent, '{' + ns + '}' + tag, attrs or {})
        if text is not None:
            x.text = str(text)
        return x

    def col(n):
        s = ''
        while n:
            n, r = divmod(n - 1, 26)
            s = chr(65 + r) + s
        return s

    wide = {'Remarks / workaround': 70, 'Steps': 70, 'Why': 45, 'Reference': 40, 'Current': 32, 'Target / compatible': 32, 'Component': 30, 'Check': 36, 'Image': 60, 'Note': 50, 'Detail': 60, 'Control-plane step': 60}
    styles = ('<styleSheet xmlns="%s"><fonts count="3"><font><sz val="10"/><name val="Arial"/></font><font><b/><color rgb="FFFFFFFF"/><sz val="10"/><name val="Arial"/></font>'
              '<font><color rgb="FF1767A5"/><u/><sz val="10"/><name val="Arial"/></font></fonts>'
              '<fills count="7"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
              '<fill><patternFill patternType="solid"><fgColor rgb="FF27496D"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFC6EFCE"/></patternFill></fill>'
              '<fill><patternFill patternType="solid"><fgColor rgb="FFFFC7CE"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFFFEB9C"/></patternFill></fill>'
              '<fill><patternFill patternType="solid"><fgColor rgb="FFE7E6E6"/></patternFill></fill></fills><borders count="1"><border/></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
              '<cellXfs count="7"><xf fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
              '<xf fontId="1" fillId="2" borderId="0" xfId="0" applyFill="1" applyFont="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>'
              '<xf fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
              + ''.join('<xf fontId="0" fillId="%d" borderId="0" xfId="0" applyFill="1" applyAlignment="1"><alignment vertical="top" horizontal="center" wrapText="1"/></xf>' % f for f in (3, 4, 5, 6))
              + '</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>') % ns
    wb = ET.Element('{' + ns + '}workbook')
    ss = el(wb, 'sheets')
    wr = ET.Element('Relationships', xmlns=pkg)
    types = ET.Element('Types', xmlns='http://schemas.openxmlformats.org/package/2006/content-types')
    ET.SubElement(types, 'Default', Extension='rels', ContentType='application/vnd.openxmlformats-package.relationships+xml')
    ET.SubElement(types, 'Default', Extension='xml', ContentType='application/xml')
    ET.SubElement(types, 'Override', PartName='/xl/workbook.xml', ContentType='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml')
    ET.SubElement(types, 'Override', PartName='/xl/styles.xml', ContentType='application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml')
    stylemap = {'PASS': '3', 'READY': '3', 'FAIL': '4', 'BLOCKED': '4', 'UNVERIFIED': '5', 'REVIEW': '5', 'MANUAL': '6'}
    path = Path(path)
    tmp = path.with_suffix('.tmp.xlsx')
    with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED) as z:
        for i, (name, rows) in enumerate(sheets.items(), 1):
            headers = list(rows[0]) if rows else ['No records']
            rows = rows or []
            el(ss, 'sheet', {'name': name[:31], 'sheetId': str(i), '{' + rel + '}id': 'rId%d' % i})
            ET.SubElement(wr, 'Relationship', Id='rId%d' % i, Type=rel + '/worksheet', Target='worksheets/sheet%d.xml' % i)
            ET.SubElement(types, 'Override', PartName='/xl/worksheets/sheet%d.xml' % i, ContentType='application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml')
            ws = ET.Element('{' + ns + '}worksheet')
            view = el(el(ws, 'sheetViews'), 'sheetView', {'workbookViewId': '0', 'showGridLines': '0'})
            el(view, 'pane', {'ySplit': '1', 'topLeftCell': 'A2', 'activePane': 'bottomLeft', 'state': 'frozen'})
            widths = [wide.get(h, 16 if h in ('Round', 'Result', 'Gate') else 22) for h in headers]
            cols = el(ws, 'cols')
            for j, w in enumerate(widths, 1):
                el(cols, 'col', {'min': str(j), 'max': str(j), 'width': str(w), 'customWidth': '1'})
            sd = el(ws, 'sheetData')
            links = []
            for r, values in enumerate([headers] + [[x.get(k, '') for k in headers] for x in rows], 1):
                lines = max([1] + [sum(max(1, -(-len(line) // max(1, int(widths[j])))) for line in str(v).split('\n')) for j, v in enumerate(values)])
                rw = el(sd, 'row', {'r': str(r), 'ht': str(30 if r == 1 else min(400, max(18, lines * 13 + 6))), 'customHeight': '1'})
                for c, v in enumerate(values, 1):
                    text = '' if v is None else (js(v) if isinstance(v, (list, dict)) else str(v))
                    url = text.startswith('https://') and ' ' not in text and '\n' not in text
                    style = '1' if r == 1 else '2' if url else stylemap.get(text, '0') if headers[c - 1] in ('Result', 'Gate') else '0'
                    cell = el(rw, 'c', {'r': col(c) + str(r), 's': style})
                    if isinstance(v, bool):
                        cell.set('t', 'b')
                        el(cell, 'v', text='1' if v else '0')
                    elif isinstance(v, (int, float)):
                        el(cell, 'v', text=v)
                    else:
                        cell.set('t', 'inlineStr')
                        el(el(cell, 'is'), 't', {'{http://www.w3.org/XML/1998/namespace}space': 'preserve'}, re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', text)[:32767])
                    if url and r > 1:
                        links.append((col(c) + str(r), text))
            el(ws, 'autoFilter', {'ref': 'A1:%s%d' % (col(len(headers)), len(rows) + 1)})
            if links:
                hl = el(ws, 'hyperlinks')
                rels = ET.Element('Relationships', xmlns=pkg)
                for j, (addr, url) in enumerate(links, 1):
                    el(hl, 'hyperlink', {'ref': addr, '{' + rel + '}id': 'rId%d' % j})
                    ET.SubElement(rels, 'Relationship', Id='rId%d' % j, Type=rel + '/hyperlink', Target=url, TargetMode='External')
                z.writestr('xl/worksheets/_rels/sheet%d.xml.rels' % i, ET.tostring(rels))
            z.writestr('xl/worksheets/sheet%d.xml' % i, ET.tostring(ws))
        ET.SubElement(wr, 'Relationship', Id='styles', Type=rel + '/styles', Target='styles.xml')
        rr = ET.Element('Relationships', xmlns=pkg)
        ET.SubElement(rr, 'Relationship', Id='root', Type=rel + '/officeDocument', Target='xl/workbook.xml')
        z.writestr('_rels/.rels', ET.tostring(rr))
        z.writestr('xl/workbook.xml', ET.tostring(wb))
        z.writestr('xl/_rels/workbook.xml.rels', ET.tostring(wr))
        z.writestr('xl/styles.xml', styles)
        z.writestr('[Content_Types].xml', ET.tostring(types))
    tmp.replace(path)


HTML_CSS = """:root{--bg:#f6f7f9;--fg:#1c2430;--mut:#5b6675;--card:#fff;--line:#dfe3ea;--pass:#1b7f3b;--passb:#dff3e4;--fail:#b3261e;--failb:#fbe0de;--unv:#8a5a00;--unvb:#fdf0d0;--man:#445;--manb:#e8eaee;--acc:#27496d;--link:#1767a5}
@media(prefers-color-scheme:dark){:root{--bg:#14181f;--fg:#e6e9ee;--mut:#9aa5b4;--card:#1c222c;--line:#2d3644;--pass:#7bd491;--passb:#173a24;--fail:#ff9a92;--failb:#47201d;--unv:#f0c36b;--unvb:#41330f;--man:#c5cad3;--manb:#2a313c;--acc:#7fb0e0;--link:#7fb0e0}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:18px 24px;border-bottom:1px solid var(--line);background:var(--card)}h1{margin:0 0 4px;font-size:20px}h2{font-size:16px;margin:0 0 8px;padding:12px 16px;background:#27496d;color:#fff;border-radius:6px;text-transform:uppercase}
.sub{color:var(--mut)}main{padding:16px 24px;max-width:1500px;margin:auto}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px;min-width:200px}
.card b{display:block;font-size:13px;margin-bottom:6px}.pill{display:inline-block;padding:1px 9px;border-radius:99px;font-weight:600;font-size:12px}
.PASS,.READY{background:var(--passb);color:var(--pass)}.FAIL,.BLOCKED{background:var(--failb);color:var(--fail)}.UNVERIFIED,.REVIEW{background:var(--unvb);color:var(--unv)}.MANUAL{background:var(--manb);color:var(--man)}
nav{position:sticky;top:0;background:var(--bg);padding:8px 0;z-index:2;display:flex;gap:8px;flex-wrap:wrap}nav a{padding:5px 11px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg);text-decoration:none}
section{margin:18px 0}.tools{display:flex;gap:8px;margin:6px 0;flex-wrap:wrap}select,input{padding:5px 8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg)}
.wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px;background:var(--card)}table{border-collapse:collapse;width:100%}th,td{padding:7px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{background:var(--acc);color:#fff;position:sticky;top:0;white-space:nowrap}td.rem{min-width:340px}a{color:var(--link);word-break:break-all}.note{color:var(--mut);font-size:12px;margin:4px 0 0}"""

HTML_JS = """function flt(id){var s=document.getElementById(id),rs=s.querySelector('.fr'),st=s.querySelector('.fs'),q=s.querySelector('.fq');
function ap(){var a=rs?rs.value:'',b=st?st.value:'',c=q.value.toLowerCase();s.querySelectorAll('tbody tr').forEach(function(r){var ok=(!a||r.dataset.r==a||r.dataset.r=='Pre-flight'||r.dataset.r=='n/a')&&(!b||r.dataset.s==b)&&(!c||r.textContent.toLowerCase().indexOf(c)>-1);r.style.display=ok?'':'none'})}
[rs,st,q].forEach(function(e){if(e)e.addEventListener('input',ap)})}
document.querySelectorAll('section[data-f]').forEach(function(s){flt(s.id)});"""


def write_html(path, report):
    e = html.escape
    meta = report['meta']

    def cell(k, v):
        t = '' if v is None else (js(v) if isinstance(v, (list, dict)) else str(v))
        if k in ('Result', 'Gate'):
            return '<td><span class="pill %s">%s</span></td>' % (e(t), e(t))
        if t.startswith('https://') and ' ' not in t:
            return '<td><a href="%s" target="_blank" rel="noopener">link</a></td>' % e(t)
        return '<td class="%s">%s</td>' % ('rem' if k in ('Remarks / workaround', 'Steps') else '', e(t))

    def table(rows, filt=False):
        if not rows:
            return '<p class="note">No records.</p>'
        heads = list(rows[0])
        body = ''.join('<tr data-r="%s" data-s="%s">%s</tr>' % (e(str(r.get('Round', ''))), e(str(r.get('Result', r.get('Gate', '')))), ''.join(cell(k, r.get(k)) for k in heads)) for r in rows)
        return '<div class="wrap"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (''.join('<th>%s</th>' % e(h) for h in heads), body)

    def tools(rows):
        rounds = sorted({r['Round'] for r in rows if r.get('Round') and r['Round'] not in ('Pre-flight', 'n/a')})
        return '<div class="tools"><select class="fr"><option value="">All rounds</option>%s</select><select class="fs"><option value="">All results</option><option>FAIL</option><option>UNVERIFIED</option><option>PASS</option></select><input class="fq" placeholder="Search..."></div>' % ''.join('<option>%s</option>' % e(r) for r in rounds)

    titles = {'1 Add-ons': 'OKE managed add-ons', '2 Open-source': 'Open-source components (not OKE add-ons)', '3 CRDs': 'Custom resource definitions', '4 Node pools': 'Node pools: skew, image and checks', '5 Readiness': 'Cluster readiness and other crucial checks'}
    cards = ''.join('<div class="card"><b>%s</b><span class="pill FAIL">%d FAIL</span> <span class="pill UNVERIFIED">%d UNVERIFIED</span> <span class="pill PASS">%d PASS</span></div>' % (e(titles[k]), c['FAIL'], c['UNVERIFIED'], c['PASS']) for k, c in report['section_counts'].items())
    out = ['<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>OKE upgrade assessment</title><style>%s</style></head><body>' % HTML_CSS,
           '<header><h1>OKE upgrade assessment: %s &rarr; %s</h1><div class="sub">Generated %s. PASS = documented compatible; FAIL = incompatible, see the workaround; UNVERIFIED = evidence missing, confirm manually. Version and structure checks only, no functional tests.</div></header><main>' % (e(meta['observed']), e(meta['target']), e(meta['generated'][:19])),
           '<h2>Rounds</h2>' + table(report['stages']), '<div class="cards">%s</div>' % cards, '<h2>Summary</h2>' + table(report['summary']),
           '<nav>%s<a href="#plan">Node pool plan</a><a href="#manual">Manual checklist</a><a href="#status">Collection status</a></nav>' % ''.join('<a href="#s%d">%s</a>' % (i, e(titles[k])) for i, k in enumerate(titles, 1))]
    for i, k in enumerate(titles, 1):
        rows = report['sheets'][k]
        out.append('<section id="s%d" data-f="1"><h2>%s</h2>%s%s</section>' % (i, e(titles[k]), tools(rows), table(rows)))
    out.append('<section id="plan"><h2>Node pool plan (new pool vs in-place)</h2><p class="note">New pool when the skew limit of %d would be exceeded or the OS image must change; otherwise upgrade in place.</p>%s</section>' % (MAX_SKEW, table(report['sheets']['Node pool plan'])))
    out.append('<section id="manual"><h2>Manual checklist (cannot be automated)</h2>%s</section>' % table(report['sheets']['Manual checklist']))
    out.append('<section id="status"><h2>Collection status</h2>%s</section>' % table(report['sheets']['Collection status']))
    for idx, name in enumerate(('Other Opensource Guide', 'Workload rollout', 'Collected details')):
        rows = report['sheets'].get(name, [])
        out.append('<section id="extra%d" data-f="1"><h2>%s</h2>%s%s</section>' % (idx, e(name), tools(rows), table(rows)))
    out.append('</main><script>%s</script></body></html>' % HTML_JS)
    Path(path).write_text(''.join(out), encoding='utf-8')


# ----------------------------------------------------------------------------------------------
def validate_catalog(c):
    ids = set()
    for p in c['projects']:
        if p['id'] in ids:
            raise ValueError('Duplicate catalog project: ' + p['id'])
        ids.add(p['id'])
        for r in p['releases']:
            if not re.fullmatch(r'(?:>=\d+\.\d+\.\d+|\d+\.\d+\.(?:x|\d+))', r['component_version']) or not r['reference'].startswith('https://'):
                raise ValueError('Invalid catalog rule in ' + p['id'])
            if r['evidence_type'] not in ('supported_matrix', 'supported_range', 'tested_matrix', 'minimum_requirement'):
                raise ValueError('Unsupported evidence type in ' + p['id'])
    dt.date.fromisoformat(c['reviewed_on'])
    return c


# Curated notes: highlights, not an exhaustive changelog or runtime certification.
UPGRADE_NOTES = []
def _note(minor, provider, topic, action, link):
    UPGRADE_NOTES.append({'Version': minor, 'Provider': provider, 'Topic': topic, 'Upgrade summary / action': action, 'Reference': link, 'Reviewed': '2026-11-30'})
for _minor, _date, _topic, _action in [
 ('1.33','2025/04/23','Native sidecars stable','Validate sidecar lifecycle and shutdown sequencing for injected proxies and StatefulSets.'),
 ('1.34','2025/08/27','Runtime cgroup driver detection','Manual cgroup driver configuration is deprecated; verify CRI cgroup-driver reporting. Plan containerd 1.x replacement before 1.36 if used (OKE typically uses CRI-O).'),
 ('1.35','2025/12/17','cgroup v1 retirement','Validate cgroup v2 and runtime compatibility on replacement workers before draining existing nodes.')]:
    _note(_minor,'Kubernetes',_topic,_action,'https://kubernetes.io/blog/'+_date+'/kubernetes-v'+_minor.replace('.','-')+'-release/')
_note('1.36','Kubernetes','Storage metric rename','Update dashboards/alerts from volume_operation_total_errors to volume_operation_errors_total. Custom scheduler PreBind plugins also require API review.','https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.36.md#v1360')
_note('1.37','Kubernetes','SELinux volume labels','SELinuxMount becomes GA and enabled by default. On SELinux workers check shared-volume label conflicts before the upgrade.','https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.37.md#v1370')
_note('1.37','Kubernetes','Removed alpha scheduling API','If used, migrate scheduling.k8s.io/v1alpha2 objects before upgrade; v1alpha3 replaces it. Review kubelet eventRecordQPS=0, which now means unlimited.','https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.37.md#v1370')
_note('1.33','OKE','Support lifecycle','OKE 1.33 support ended August 10, 2026. Confirm a supported sequential upgrade path with Oracle if the next minor is unavailable.',REF['oke_versions'])
_note('1.34','OKE','Image names','Use fully qualified image references and test fresh pulls on replacement workers; short-name resolution changes with the OKE runtime.','https://docs.oracle.com/en-us/iaas/releasenotes/conteng/conteng-K8s-1-34-1-support.htm')
_note('1.35','OKE','Worker OS/cgroups','Use supported OKE OL8 images or supported custom images. Custom OL8 platform-derived images require cgroup v2.',REF['oke_135'])
_note('1.36','OKE','KMS v2 transition','For customer-managed keys, new/updated secrets use KMS v2 after upgrade; unchanged secrets may retain KMS v1. Plan explicit migration if required.',REF['oke_136'])
_note('1.37','OKE','Load balancer defaults and TLS','New load balancers default to flexible 100 Mbps min/max; existing LBs are unchanged. Validate TLS secret references reside in the Service namespace.',REF['oke_137'])
_note('1.37','OKE','Support lifecycle','OKE 1.34.10 support ends December 21, 2026; include this deadline in upgrade scheduling.',REF['oke_137'])

CRITICAL = [
 ('P0','StatefulSet PVC migration','Rehearse rescheduling a representative StatefulSet to the actual replacement pool. Verify PV zone/node affinity, pool labels/taints, CSI attach/detach, mount and data checksum; preserve PVC/PV objects. A single replica can be unavailable during detach/attach.','https://kubernetes.io/docs/concepts/storage/persistent-volumes/'),
 ('P0','Backup and restore','Restore an application-consistent backup to isolated storage and validate recovery time/data. A successful backup job alone is insufficient.','https://velero.io/docs/main/restore-reference/'),
 ('P0','Admission and CRD conversion','Verify endpoints, API-server-to-webhook network path, TLS/CA expiry and all served versions. Exercise representative custom resource reads/writes before and after each drain.',REF['webhook']),
 ('P0','CRD stored-version migration','Compare spec.versions and status.storedVersions per CRD. Use the operator-approved migration procedure before removing a version; retain backups and validate conversion. Never blindly patch storedVersions.',REF['crd_migrate']),
 ('P0','Target pool capacity and network','Check shape/volume quotas, subnet free IPs, topology and scheduling constraints for surge and evacuation. Prove capacity with a canary pool.',REF['oke_managed']),
 ('P0','CSI and CNI compatibility','Verify exact OKE add-on builds for every intermediate patch. Test new PVC provisioning, existing-volume reattach, DNS, network policy and cross-node traffic.',REF['addon_opt']),
 ('P1','Fresh image pull and architecture','Audit short image names, mutable tags and private registry credentials; test uncached pulls on target OS/architecture. Existing cached containers are insufficient evidence.',REF['oke_images']),
 ('P1','Deprecated API clients','Scan Helm/GitOps source and audit/API metrics over a representative period. No observed deprecated request does not prove dormant clients are compatible.',REF['deprecation']),
 ('P1','Disruption and application quorum','Validate PDBs, quorum, topology spread, termination grace and shutdown hooks. Test a drain with application checks; never weaken PDBs automatically.',REF['pdb']),
 ('P1','Per-round acceptance and recovery','Define latency/error/data-integrity thresholds, restore owner and stop conditions. Control-plane downgrade is unavailable; retain old worker capacity until acceptance.',REF['oke_cp']),
]

def add_review_sheets(report, inv, catalog, today):
    sh, res = report['sheets'], inv['resources']
    groups, _ = group_images(inv, catalog)
    guide = []
    discovery_ok = res.get('workloads') is not None and all(any(x['Query'] == q and x['Status'] == 'COLLECTED' for x in inv['coverage']) for q in ('pods','deployments','daemonsets','statefulsets','cronjobs'))
    crd_pids = {v for x in res.get('crds', []) for k,v in CRD_OWNERS.items() if x['Group'] == k or x['Group'].endswith('.'+k)}
    for rnd in report['meta']['rounds']:
        for p in catalog['projects']:
            found = [g for g in groups.values() if g['id'] == p['id']]
            for g in found or [None]:
                cur = g['current'] if g else 'Not detected'
                a = assess_project(p, cur, rnd['To'], today, inv['provider'], report['meta']['stale'])
                status = 'Installed' if g else 'UNVERIFIED' if not discovery_ok or p['id'] in crd_pids else 'Not Installed'
                managed = bool(g and g['managed'])
                rules = [r for r in p['releases'] if covers(r,rnd['To']) and not expired(r,today) and r['evidence_type'] != 'minimum_requirement']
                provider_ok = p['platform'] in ('any',inv['provider'])
                candidate = '; '.join(dict.fromkeys(r['component_version'] for r in rules)) if provider_ok else ''
                guide.append({'Round':rnd['Label'],'Component':p['name'],'Installation status':status,'Current version':cur,'Target Kubernetes':rnd['To'],
                    'Target Compatible version':candidate or 'No reviewed target-compatible release',
                    'Target compatibility':('See 1 Add-ons (Oracle package)' if managed else a['result']) if g else 'Not applicable (not installed)' if status == 'Not Installed' else 'UNVERIFIED',
                    'Candidate evidence':'UNVERIFIED' if report['meta']['stale'] or not candidate else '; '.join(sorted({r['evidence_type'] for r in rules})),
                    'Link for Compatible version':rules[0]['reference'] if rules else p['reference'],
                    'Images':'; '.join(sorted(g['images'])) if g else '',
                    'Notes':p['notes']+' '+('Absent from collected workload image patterns; mirrored/renamed images may evade detection. Not a readiness gate.' if status == 'Not Installed' else 'CRDs or collection gaps prevent confirming absence.' if not g else a['reason'])})
    sh['Workload rollout'] = workload_rollout_rows(inv)
    sh['Other Opensource Guide'] = guide
    sh['Collected details']=[{'Category':k,'Record':str(i+1),'Collected fields':json.dumps(x,sort_keys=True)} for k,values in res.items() for i,x in enumerate(values if isinstance(values,list) else [values])]



def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--context', help='kubectl context (live collection)')
    p.add_argument('--target-version', '--target', dest='target', required=True, help='e.g. 1.37.1, or 1.37 to use the latest offered patch')
    p.add_argument('--out', required=True, help='new output directory')
    p.add_argument('--source-version', help='planning scenario override of the observed control-plane version')
    p.add_argument('--step-version', action='append', default=[], help='override an intermediate patch, e.g. 1.34=1.34.10 (default: latest offered by OKE)')
    p.add_argument('--snapshot', type=Path, help='rebuild the report offline from a previous output directory (inventory.json)')
    p.add_argument('--catalog', help='replacement open-source compatibility catalog (JSON)')
    p.add_argument('--skip-oci', action='store_true', help='kubectl-only assessment')
    p.add_argument('--skip-image-lookup', action='store_true', help='do not call oci compute image get for node image names')
    p.add_argument('--cluster-id')
    p.add_argument('--compartment-id')
    p.add_argument('--region')
    p.add_argument('--profile')
    p.add_argument('--timeout', type=int, default=90)
    p.add_argument('--as-of', help=argparse.SUPPRESS)
    a = p.parse_args()
    a.step_versions = {}
    for item in a.step_version:
        k, v = item.split('=', 1)
        if mstr(v) != k or not exact(v):
            p.error('--step-version must look like 1.34=1.34.10')
        a.step_versions[k] = norm(v)
    version(a.target)
    catalog = validate_catalog(load(a.catalog) if a.catalog else CATALOG)
    out = Path(a.out)
    os.umask(0o077)
    if a.snapshot:
        inv = load(a.snapshot / 'inventory.json')
        if not inv:
            raise ValueError('Missing inventory.json in ' + str(a.snapshot))
        out.mkdir(parents=True, exist_ok=True)
    else:
        if not a.context:
            p.error('--context is required for live collection')
        out.mkdir(parents=True, exist_ok=False)
        inv = collect(a)
        save(out / 'inventory.json', inv)
    today = dt.date.fromisoformat(a.as_of) if a.as_of else None
    report = build_report(inv, catalog, a.target, a.source_version, a.step_versions, today)
    save(out / 'inventory.json', inv)
    save(out / 'compatibility-catalog.json', catalog)
    save(out / 'upgrade-notes.json', UPGRADE_NOTES)
    save(out / 'report-data.json', report)
    write_xlsx(out / 'upgrade-assessment.xlsx', report['sheets'])
    write_html(out / 'upgrade-assessment.html', report)
    print('\nWorkbook: %s\nHTML:     %s' % ((out / 'upgrade-assessment.xlsx').resolve(), (out / 'upgrade-assessment.html').resolve()))
    for s in report['stages']:
        print('%-34s %-8s FAIL=%d UNVERIFIED=%d PASS=%d' % (s['Round'], s['Gate'], s['FAIL'], s['UNVERIFIED'], s['PASS']))
    print('PASS is a version/structure check, not execution approval.')
    return 2 if any(x['Status'] == 'UNVERIFIED' for x in inv['coverage']) else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, FileExistsError, KeyError, TypeError) as exc:
        print('ERROR: ' + str(exc), file=sys.stderr)
        sys.exit(2)
