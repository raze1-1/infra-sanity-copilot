from pathlib import Path
from typing import List, Tuple

from ingest.models import AuditIssue, DetectedResource
from ingest.repo_scanner import load_file_snippet


def _parse_instructions(path: str) -> List[Tuple[str, str, int]]:
    """Return a list of (INSTRUCTION, value, line_no)."""
    instructions: List[Tuple[str, str, int]] = []
    content = load_file_snippet(path, max_lines=600) or ""
    for idx, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(maxsplit=1)
        if not parts:
            continue
        instr = parts[0].upper()
        value = parts[1] if len(parts) > 1 else ""
        instructions.append((instr, value, idx))
    return instructions


def audit(resources: List[DetectedResource]) -> List[AuditIssue]:
    issues: List[AuditIssue] = []
    for res in resources:
        if res.kind != "dockerfile":
            continue
        instructions = _parse_instructions(res.path)
        froms = [(val.split()[0], line) for instr, val, line in instructions if instr == "FROM" and val]
        users = [val.split()[0] for instr, val, _ in instructions if instr == "USER" and val]
        has_healthcheck = any(instr == "HEALTHCHECK" for instr, _, _ in instructions)

        for image, line in froms:
            if image.endswith(":latest") or (":" not in image and "@" not in image):
                issues.append(
                    AuditIssue(
                        title="Docker base image not pinned",
                        description=f"Base image '{image}' is unpinned at line {line}; builds are not reproducible.",
                        recommendation="Pin to a specific digest or versioned tag.",
                        severity="medium",
                        category="docker",
                        path=res.path,
                        metadata={"check": "image_tag", "line": str(line), "image": image},
                    )
                )

        if not users:
            issues.append(
                AuditIssue(
                    title="Dockerfile missing non-root user",
                    description="No USER instruction found; containers will run as root.",
                    recommendation="Create an application user and switch with USER.",
                    severity="high",
                    category="docker",
                    path=res.path,
                    metadata={"check": "user", "line": "0"},
                )
            )
        elif any(user in ("root", "0") for user in users):
            issues.append(
                AuditIssue(
                    title="Dockerfile uses root user",
                    description="USER is explicitly set to root/0; this increases blast radius.",
                    recommendation="Create a dedicated user and run as non-root.",
                    severity="high",
                    category="docker",
                    path=res.path,
                    metadata={"check": "user", "line": "0"},
                )
            )

        for instr, val, line in instructions:
            if instr == "RUN" and "apt-get install" in val and "rm -rf /var/lib/apt/lists" not in val:
                issues.append(
                    AuditIssue(
                        title="APT cache not cleaned",
                        description=f"RUN command at line {line} installs packages without cleaning apt cache.",
                        recommendation="Append `rm -rf /var/lib/apt/lists/*` after apt installs to keep images small.",
                        severity="low",
                        category="docker",
                        path=res.path,
                        metadata={"check": "apt_cache", "line": str(line)},
                    )
                )
            if instr in {"COPY", "ADD"} and ".ssh" in val:
                issues.append(
                    AuditIssue(
                        title="Sensitive SSH material copied into image",
                        description=f"Instruction at line {line} references .ssh; credentials may be leaked.",
                        recommendation="Use build secrets or ephemeral tokens; do not bake SSH directories.",
                        severity="critical",
                        category="docker",
                        path=res.path,
                        metadata={"check": "ssh_copy", "line": str(line)},
                    )
                )

        if not has_healthcheck:
            issues.append(
                AuditIssue(
                    title="No healthcheck defined",
                    description="Missing HEALTHCHECK prevents platforms from detecting unhealthy containers.",
                    recommendation="Add a HEALTHCHECK command with sensible intervals.",
                    severity="medium",
                    category="docker",
                    path=res.path,
                    metadata={"check": "healthcheck"},
                )
            )
    return issues
