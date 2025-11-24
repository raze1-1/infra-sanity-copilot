from pathlib import Path
from typing import List

import yaml

from ingest.models import DetectedResource


def detect_k8s_manifests(root: Path) -> List[DetectedResource]:
    """Detect Kubernetes manifests by parsing YAML documents."""
    manifests: List[DetectedResource] = []
    for path in root.rglob("*.y*ml"):
        if not path.is_file():
            continue
        try:
            docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8", errors="ignore")))
        except Exception:
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            kind = doc.get("kind")
            api_version = doc.get("apiVersion")
            if not kind or not api_version:
                continue
            metadata = doc.get("metadata") or {}
            manifests.append(
                DetectedResource(
                    kind="k8s",
                    path=str(path),
                    metadata={"kind": str(kind), "name": metadata.get("name", ""), "apiVersion": str(api_version)},
                )
            )
    return manifests
