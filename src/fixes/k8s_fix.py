import difflib
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List

import yaml

from ingest.models import AuditIssue, DetectedResource


def generate(resources: List[DetectedResource], issues: List[AuditIssue], patch_dir: str, apply_changes: bool = False) -> List[str]:
    """Generate patches for Kubernetes findings using structured YAML edits."""
    patches: List[str] = []
    issues_by_path: Dict[str, List[AuditIssue]] = defaultdict(list)
    for issue in [i for i in issues if i.category == "kubernetes"]:
        issues_by_path[issue.path].append(issue)

    for path, file_issues in issues_by_path.items():
        target = Path(path)
        if not target.exists():
            continue
        original_text = target.read_text(encoding="utf-8", errors="ignore")
        original_lines = original_text.splitlines()

        try:
            docs = list(yaml.safe_load_all(original_text))
        except Exception:
            continue

        changed = False
        checks_by_container = defaultdict(set)
        checks_file_level = set()
        for issue in file_issues:
            check = issue.metadata.get("check")
            container = issue.metadata.get("container")
            if container:
                checks_by_container[container].add(check)
            else:
                checks_file_level.add(check)

        for idx, doc in enumerate(docs):
            if not isinstance(doc, dict):
                continue
            kind = doc.get("kind")
            metadata = doc.get("metadata") or {}
            name = metadata.get("name", "")
            for pod_spec in _iter_pod_specs(doc):
                if "service_account" in checks_file_level:
                    sa_name = pod_spec.get("serviceAccountName")
                    if not sa_name or sa_name == "default":
                        pod_spec["serviceAccountName"] = f"{name}-sa" if name else "nonroot-sa"
                        changed = True

                containers = (pod_spec.get("containers") or []) + (pod_spec.get("initContainers") or [])
                for container in containers:
                    cname = container.get("name", "<unnamed>")
                    container_checks = checks_by_container.get(cname, set()) | checks_file_level
                    if "image_tag" in container_checks:
                        image = str(container.get("image", ""))
                        if image and ("@" not in image) and (":" not in image or image.endswith(":latest")):
                            if ":" in image:
                                base = image.rsplit(":", 1)[0]
                                container["image"] = f"{base}:stable"
                            else:
                                container["image"] = f"{image}:stable"
                            changed = True
                    if "resources" in container_checks:
                        resources = container.get("resources") or {}
                        requests = resources.get("requests") or {}
                        limits = resources.get("limits") or {}
                        changed |= _apply_default_resources(requests, limits)
                        resources["requests"] = requests
                        resources["limits"] = limits
                        container["resources"] = resources

                    if "probes" in container_checks:
                        port = _first_container_port(container)
                        if not container.get("livenessProbe"):
                            container["livenessProbe"] = _default_probe(port, "/healthz", initial_delay=10)
                            changed = True
                        if not container.get("readinessProbe"):
                            container["readinessProbe"] = _default_probe(port, "/ready", initial_delay=5)
                            changed = True

                    if "security_context" in container_checks:
                        security = container.get("securityContext") or {}
                        if not security.get("runAsNonRoot"):
                            security["runAsNonRoot"] = True
                            security["runAsUser"] = security.get("runAsUser", 1000)
                            security["allowPrivilegeEscalation"] = False
                            security.setdefault("seccompProfile", {"type": "RuntimeDefault"})
                            container["securityContext"] = security
                            changed = True

                pod_spec["containers"] = [c for c in containers if c] if containers else pod_spec.get("containers")
                if pod_spec:
                    _set_pod_spec(doc, pod_spec)

            if kind and "network_policy" in checks_file_level:
                docs.append(_network_policy_doc(metadata))
                changed = True
                checks_file_level.discard("network_policy")
                break  # avoid duplicating policies

            docs[idx] = doc

        if not changed:
            continue

        updated_text = yaml.safe_dump_all(docs, sort_keys=False)
        updated_lines = updated_text.splitlines()
        diff = "\n".join(difflib.unified_diff(original_lines, updated_lines, fromfile=str(target), tofile=str(target)))
        patch_path = _write_patch(diff, patch_dir, target.name + ".patch")
        if apply_changes:
            target.write_text(updated_text, encoding="utf-8")
        for issue in file_issues:
            issue.patch_file = patch_path
            issue.diff = diff
        patches.append(patch_path)
    return patches


def _iter_pod_specs(doc: Dict) -> Iterable[Dict]:
    spec = doc.get("spec") or {}
    kind = doc.get("kind")
    if kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"}:
        template = spec.get("template") or {}
        pod_spec = template.get("spec") or {}
        return [pod_spec]
    if kind == "Job":
        template = spec.get("template") or {}
        return [template.get("spec") or {}]
    if kind == "CronJob":
        job_template = spec.get("jobTemplate") or {}
        job_spec = job_template.get("spec") or {}
        template = job_spec.get("template") or {}
        return [template.get("spec") or {}]
    if kind == "Pod":
        return [spec]
    return []


def _set_pod_spec(doc: Dict, pod_spec: Dict) -> None:
    kind = doc.get("kind")
    spec = doc.get("spec") or {}
    if kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet"}:
        template = spec.get("template") or {}
        template["spec"] = pod_spec
        spec["template"] = template
        doc["spec"] = spec
    elif kind == "Job":
        template = spec.get("template") or {}
        template["spec"] = pod_spec
        spec["template"] = template
        doc["spec"] = spec
    elif kind == "CronJob":
        job_template = spec.get("jobTemplate") or {}
        job_spec = job_template.get("spec") or {}
        template = job_spec.get("template") or {}
        template["spec"] = pod_spec
        job_spec["template"] = template
        job_template["spec"] = job_spec
        spec["jobTemplate"] = job_template
        doc["spec"] = spec
    elif kind == "Pod":
        doc["spec"] = pod_spec


def _apply_default_resources(requests: Dict, limits: Dict) -> bool:
    changed = False
    if "cpu" not in requests:
        requests["cpu"] = "250m"
        changed = True
    if "memory" not in requests:
        requests["memory"] = "256Mi"
        changed = True
    if "cpu" not in limits:
        limits["cpu"] = "500m"
        changed = True
    if "memory" not in limits:
        limits["memory"] = "512Mi"
        changed = True
    return changed


def _first_container_port(container: Dict) -> int:
    ports = container.get("ports") or []
    if ports:
        try:
            return int(ports[0].get("containerPort", 8080))
        except Exception:
            return 8080
    return 8080


def _default_probe(port: int, path: str, initial_delay: int) -> Dict:
    return {
        "httpGet": {"path": path, "port": port},
        "initialDelaySeconds": initial_delay,
        "periodSeconds": 10,
    }


def _network_policy_doc(metadata: Dict) -> Dict:
    ns = metadata.get("namespace")
    name = metadata.get("name") or "workloads"
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": f"default-deny-{name}", **({"namespace": ns} if ns else {})},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
    }


def _write_patch(diff: str, patch_dir: str, filename: str) -> str:
    Path(patch_dir).mkdir(parents=True, exist_ok=True)
    patch_path = Path(patch_dir) / filename
    patch_path.write_text(diff, encoding="utf-8")
    return str(patch_path)
