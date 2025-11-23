import re
from pathlib import Path
from typing import List

from ingest.models import DetectedResource


_K8S_KIND_PATTERN = re.compile(r"^kind:\\s*(Deployment|StatefulSet|DaemonSet|Service|Ingress|Pod)$", re.IGNORECASE | re.MULTILINE)
_APIV_PATTERN = re.compile(r"^apiVersion:", re.IGNORECASE | re.MULTILINE)


def detect_k8s_manifests(root: Path) -> List[DetectedResource]:
    manifests: List[DetectedResource] = []
    for path in root.rglob("*.y*ml"):
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        if _APIV_PATTERN.search(text) and _K8S_KIND_PATTERN.search(text):
            manifests.append(DetectedResource(kind="k8s", path=str(path), metadata={"kind_hint": _extract_kind(text)}))
    return manifests


def _extract_kind(text: str) -> str:
    for line in text.splitlines():
        if line.lower().startswith("kind:"):
            return line.split(":", 1)[1].strip()
    return "unknown"
