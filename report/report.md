# Infra Sanity Copilot Report

- Target: ../example-repo
- Generated: 2025-11-23T20:27:44.046967+00:00
- Total Issues: 8

## Summary by Category
- **docker**: 3 issues
- **terraform**: 1 issues
- **cicd**: 4 issues

## Findings
### 1. Dockerfile missing non-root user (high)
- Path: <REDACTED_ABS_PATH>/example-repo/Dockerfile
- Category: docker
- Description: Containers should drop root privileges to limit blast radius.
- Recommendation: Add a dedicated user and switch with `USER app`.
- Autofix Patch: n/a
### 2. APT cache not cleaned (low)
- Path: <REDACTED_ABS_PATH>/example-repo/Dockerfile
- Category: docker
- Description: APT cache increases image size and may leak mirrors.
- Recommendation: Clean package caches after install (rm -rf /var/lib/apt/lists/*).
- Autofix Patch: n/a
### 3. No healthcheck defined (medium)
- Path: <REDACTED_ABS_PATH>/example-repo/Dockerfile
- Category: docker
- Description: Missing HEALTHCHECK prevents platforms from detecting unhealthy containers.
- Recommendation: Add a HEALTHCHECK command with sensible intervals.
- Autofix Patch: n/a
### 4. Terraform version not pinned (low)
- Path: <REDACTED_ABS_PATH>/example-repo/terraform/main.tf
- Category: terraform
- Description: Lack of required_version causes provider drift across machines.
- Recommendation: Declare required_version in terraform block.
- Autofix Patch: n/a
### 5. CI pipeline lacks PR context (medium)
- Path: <REDACTED_ABS_PATH>/example-repo/.github/workflows/ci.yml
- Category: cicd
- Description: Pipelines may run only on default branch; missing PR triggers reduces coverage.
- Recommendation: Ensure workflows trigger on pull/merge requests for validation.
- Autofix Patch: n/a
### 6. CI cache not configured (low)
- Path: <REDACTED_ABS_PATH>/example-repo/.github/workflows/ci.yml
- Category: cicd
- Description: No caching leads to slower builds and wasted resources.
- Recommendation: Configure dependency caching (actions/cache, cache: for GitLab, save_cache for CircleCI).
- Autofix Patch: n/a
### 7. Secrets management missing (high)
- Path: <REDACTED_ABS_PATH>/example-repo/.github/workflows/ci.yml
- Category: cicd
- Description: Pipelines should pull secrets from managed stores instead of plaintext.
- Recommendation: Reference secrets via GitHub/Azure secrets or Vault integrations.
- Autofix Patch: n/a
### 8. No artifact retention (medium)
- Path: <REDACTED_ABS_PATH>/example-repo/.github/workflows/ci.yml
- Category: cicd
- Description: Build outputs are not archived for debugging or promotion.
- Recommendation: Upload build artifacts (logs, images, packages) with retention policies.
- Autofix Patch: n/a

## Notes
- Reports are heuristics-driven; validate before applying fixes.
- Patches are generated as unified diffs and stored alongside this report.
