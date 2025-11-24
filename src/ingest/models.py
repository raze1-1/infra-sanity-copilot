from dataclasses import dataclass, field
from typing import Dict, Optional


@dataclass
class DetectedResource:
    kind: str
    path: str
    metadata: Dict[str, str] = field(default_factory=dict)


@dataclass
class AuditIssue:
    title: str
    description: str
    recommendation: str
    severity: str
    category: str
    path: str
    metadata: Dict[str, str] = field(default_factory=dict)
    patch_file: Optional[str] = None
    diff: Optional[str] = None
