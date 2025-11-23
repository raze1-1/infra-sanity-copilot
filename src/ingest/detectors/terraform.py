from pathlib import Path
from typing import List

from ingest.models import DetectedResource


def detect_tf(root: Path) -> List[DetectedResource]:
    resources: List[DetectedResource] = []
    for path in root.rglob("*.tf"):
        if not path.is_file():
            continue
        resources.append(DetectedResource(kind="terraform", path=str(path), metadata={"name": path.name}))
    for tfvars in root.rglob("*.tfvars"):
        if tfvars.is_file():
            resources.append(DetectedResource(kind="terraform-vars", path=str(tfvars), metadata={"name": tfvars.name}))
    return resources
