import difflib
from pathlib import Path
from typing import List

from ingest.models import AuditIssue, DetectedResource


def generate(resources: List[DetectedResource], issues: List[AuditIssue], patch_dir: str) -> List[str]:
    patches: List[str] = []
    for issue in [i for i in issues if i.category == "kubernetes"]:
        target = Path(issue.path)
        if not target.exists():
            continue
        original = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        updated = list(original)
        if "image uses latest" in issue.title.lower():
            updated = [line.replace(":latest", ":stable") for line in updated]
        if "resources not set" in issue.title.lower() and not _has_block(original, "resources"):
            updated.append("        resources:")
            updated.append("          requests:")
            updated.append("            cpu: \"250m\"")
            updated.append("            memory: \"256Mi\"")
            updated.append("          limits:")
            updated.append("            cpu: \"500m\"")
            updated.append("            memory: \"512Mi\"")
        if "health probes missing" in issue.title.lower():
            updated.append("        livenessProbe:")
            updated.append("          httpGet:")
            updated.append("            path: /healthz")
            updated.append("            port: 8080")
            updated.append("          initialDelaySeconds: 10")
            updated.append("          periodSeconds: 10")
            updated.append("        readinessProbe:")
            updated.append("          httpGet:")
            updated.append("            path: /ready")
            updated.append("            port: 8080")
            updated.append("          initialDelaySeconds: 5")
            updated.append("          periodSeconds: 5")
        if "runs as root" in issue.title.lower() and not _has_block(original, "securitycontext"):
            updated.append("        securityContext:")
            updated.append("          runAsNonRoot: true")
            updated.append("          runAsUser: 1000")
            updated.append("          allowPrivilegeEscalation: false")
        if "default service account" in issue.title.lower() and "serviceAccountName" not in "\n".join(original):
            updated.append("      serviceAccountName: workload-sa")
        if "networkpolicy" in issue.title.lower() and "NetworkPolicy" not in "\n".join(original):
            updated.extend(_network_policy_stub(target))
        if original == updated:
            continue
        diff = "\n".join(difflib.unified_diff(original, updated, fromfile=str(target), tofile=str(target)))
        patch_path = _write_patch(diff, patch_dir, target.name + ".patch")
        issue.patch_file = patch_path
        issue.diff = diff
        patches.append(patch_path)
    return patches


def _has_block(lines: List[str], key: str) -> bool:
    needle = key.lower()
    return any(needle in line.strip().lower() for line in lines)


def _network_policy_stub(target: Path) -> List[str]:
    ns = target.parent.name
    return [
        "---",
        "apiVersion: networking.k8s.io/v1",
        "kind: NetworkPolicy",
        "metadata:",
        f"  name: default-deny-{ns}",
        "spec:",
        "  podSelector: {}",
        "  policyTypes:",
        "  - Ingress",
        "  - Egress",
    ]


def _write_patch(diff: str, patch_dir: str, filename: str) -> str:
    Path(patch_dir).mkdir(parents=True, exist_ok=True)
    patch_path = Path(patch_dir) / filename
    patch_path.write_text(diff, encoding="utf-8")
    return str(patch_path)
