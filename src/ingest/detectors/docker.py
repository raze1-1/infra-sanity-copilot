from pathlib import Path
from typing import List

from ingest.models import DetectedResource


def detect_dockerfiles(root: Path) -> List[DetectedResource]:
    dockerfiles: List[DetectedResource] = []
    for path in root.rglob("*"):
        if path.is_dir():
            continue
        name = path.name.lower()
        if name == "dockerfile" or name.endswith(".dockerfile"):
            dockerfiles.append(DetectedResource(kind="dockerfile", path=str(path), metadata={"name": path.name}))
    return dockerfiles
