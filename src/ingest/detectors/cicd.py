from pathlib import Path
from typing import List

from ingest.models import DetectedResource


def detect_cicd(root: Path) -> List[DetectedResource]:
    pipelines: List[DetectedResource] = []
    for workflow in root.glob(".github/workflows/*.y*ml"):
        if workflow.is_file():
            pipelines.append(DetectedResource(kind="github-actions", path=str(workflow), metadata={"name": workflow.name}))
    gitlab = root / ".gitlab-ci.yml"
    if gitlab.exists():
        pipelines.append(DetectedResource(kind="gitlab-ci", path=str(gitlab), metadata={"name": gitlab.name}))
    for circle in (root / ".circleci").glob("*.y*ml"):
        if circle.is_file():
            pipelines.append(DetectedResource(kind="circleci", path=str(circle), metadata={"name": circle.name}))
    azure = root / ".azure-pipelines.yml"
    if azure.exists():
        pipelines.append(DetectedResource(kind="azure-pipelines", path=str(azure), metadata={"name": azure.name}))
    return pipelines
