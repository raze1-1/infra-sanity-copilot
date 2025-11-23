import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from ingest.models import AuditIssue, DetectedResource


def _safe_read(path: Path) -> Tuple[Optional[str], Optional[str]]:
    try:
        content = path.read_text(encoding="utf-8")
        return content, None
    except Exception as exc:  # pragma: no cover - defensive logging
        return None, f"Failed to read {path}: {exc}"


def scan_repository(root: str) -> List[DetectedResource]:
    """Walk a repository and gather resources using lightweight detectors."""
    root_path = Path(root).expanduser().resolve()
    if not root_path.exists() or not root_path.is_dir():
        raise ValueError(f"Target path does not exist or is not a directory: {root}")

    # Import detectors lazily to avoid circular imports during module load.
    from ingest.detectors import cicd, docker, k8s, terraform

    detectors = [docker.detect_dockerfiles, k8s.detect_k8s_manifests, terraform.detect_tf, cicd.detect_cicd]
    resources: List[DetectedResource] = []

    for detector in detectors:
        try:
            detected = detector(root_path)
            resources.extend(detected)
        except Exception as exc:
            resources.append(
                DetectedResource(
                    kind="error",
                    path=str(root_path),
                    metadata={"detector": detector.__name__, "error": str(exc)},
                )
            )
    return resources


def load_file_snippet(path: str, max_lines: int = 200) -> Optional[str]:
    """Read a portion of a file to include in reports or patches."""
    text, error = _safe_read(Path(path))
    if error:
        return None
    lines = text.splitlines()
    return "\n".join(lines[:max_lines])


def write_json(data: Dict, out_path: str) -> None:
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)
