from typing import Dict, Iterable, List, Tuple

import yaml

from ingest.models import AuditIssue, DetectedResource
from ingest.repo_scanner import load_file_snippet


WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet"}


def _iter_pod_specs(doc: Dict) -> Iterable[Tuple[Dict, Dict]]:
    """Yield (pod_spec, metadata) pairs from workload documents."""
    kind = doc.get("kind")
    metadata = doc.get("metadata") or {}
    spec = doc.get("spec") or {}
    if kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"}:
        template = spec.get("template") or {}
        pod_spec = template.get("spec") or {}
        yield pod_spec, metadata
    elif kind == "Job":
        template = spec.get("template") or {}
        yield template.get("spec") or {}, metadata
    elif kind == "CronJob":
        job_template = spec.get("jobTemplate") or {}
        job_spec = job_template.get("spec") or {}
        template = job_spec.get("template") or {}
        yield template.get("spec") or {}, metadata
    elif kind == "Pod":
        yield spec, metadata


def _image_unpinned(image: str) -> bool:
    if not image:
        return False
    if "@" in image:
        return False  # digest pinned
    return ":" not in image or image.endswith(":latest")


def audit(resources: List[DetectedResource]) -> List[AuditIssue]:
    issues: List[AuditIssue] = []
    k8s_paths = [res for res in resources if res.kind == "k8s"]
    network_policies_present = any(res.metadata.get("kind", "").lower() == "networkpolicy" for res in k8s_paths)

    processed_paths = set()
    for res in k8s_paths:
        if res.path in processed_paths:
            continue
        processed_paths.add(res.path)
        text = load_file_snippet(res.path, max_lines=800) or ""
        try:
            docs = list(yaml.safe_load_all(text))
        except Exception:
            continue

        for doc in docs:
            if not isinstance(doc, dict):
                continue
            kind = doc.get("kind")
            metadata = doc.get("metadata") or {}
            name = metadata.get("name", "")
            if kind == "NetworkPolicy":
                continue
            for pod_spec, _ in _iter_pod_specs(doc):
                containers = (pod_spec.get("containers") or []) + (pod_spec.get("initContainers") or [])
                for container in containers:
                    cname = container.get("name", "<unnamed>")
                    image = str(container.get("image", ""))
                    if _image_unpinned(image):
                        issues.append(
                            AuditIssue(
                                title="Kubernetes image not pinned",
                                description=f"Container {cname} uses unpinned image '{image}'.",
                                recommendation="Pin images to immutable digests or versioned tags.",
                                severity="medium",
                                category="kubernetes",
                                path=res.path,
                                metadata={"check": "image_tag", "container": cname, "kind": kind or "", "name": name},
                            )
                        )
                    resources_block = container.get("resources") or {}
                    if not resources_block.get("requests") or not resources_block.get("limits"):
                        issues.append(
                            AuditIssue(
                                title="Resources not set",
                                description=f"Container {cname} is missing requests/limits.",
                                recommendation="Define cpu/memory requests and limits for each container.",
                                severity="high",
                                category="kubernetes",
                                path=res.path,
                                metadata={"check": "resources", "container": cname, "kind": kind or "", "name": name},
                            )
                        )
                    if not container.get("livenessProbe") or not container.get("readinessProbe"):
                        issues.append(
                            AuditIssue(
                                title="Health probes missing",
                                description=f"Container {cname} lacks liveness/readiness probes.",
                                recommendation="Add both liveness and readiness probes.",
                                severity="medium",
                                category="kubernetes",
                                path=res.path,
                                metadata={"check": "probes", "container": cname, "kind": kind or "", "name": name},
                            )
                        )
                    security = container.get("securityContext") or pod_spec.get("securityContext") or {}
                    run_as_non_root = bool(security.get("runAsNonRoot")) or (
                        security.get("runAsUser") not in (0, "0", None)
                    )
                    if not run_as_non_root:
                        issues.append(
                            AuditIssue(
                                title="Pod runs as root",
                                description=f"SecurityContext does not enforce non-root for container {cname}.",
                                recommendation="Set securityContext.runAsNonRoot=true and specify a non-root UID.",
                                severity="critical",
                                category="kubernetes",
                                path=res.path,
                                metadata={"check": "security_context", "container": cname, "kind": kind or "", "name": name},
                            )
                        )

                sa_name = pod_spec.get("serviceAccountName")
                if not sa_name or sa_name == "default":
                    issues.append(
                        AuditIssue(
                            title="Default service account in use",
                            description="Using the default service account broadens permissions by default.",
                            recommendation="Specify a least-privileged serviceAccountName and bind roles explicitly.",
                            severity="medium",
                            category="kubernetes",
                            path=res.path,
                            metadata={"check": "service_account", "kind": kind or "", "name": name},
                        )
                    )

            if kind in WORKLOAD_KINDS and not network_policies_present:
                issues.append(
                    AuditIssue(
                        title="No NetworkPolicy found",
                        description="Workloads are not isolated by network policy.",
                        recommendation="Define NetworkPolicies to restrict ingress/egress as needed.",
                        severity="medium",
                        category="kubernetes",
                        path=res.path,
                        metadata={"check": "network_policy", "kind": kind or "", "name": name},
                    )
                )
    return issues
