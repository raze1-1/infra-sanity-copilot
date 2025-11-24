import tempfile
from pathlib import Path

import yaml

from audit import cicd_audit, docker_audit, k8s_audit, tf_audit
from fixes import cicd_fix, docker_fix, k8s_fix, tf_fix
from ingest.models import DetectedResource


def test_docker_audit_and_fix_applies_changes():
    with tempfile.TemporaryDirectory() as tmp:
        dockerfile = Path(tmp) / "Dockerfile"
        dockerfile.write_text(
            "\n".join(
                [
                    "FROM python:latest",
                    "RUN apt-get update && apt-get install -y curl",
                    "COPY .ssh /root/.ssh",
                    "CMD python app.py",
                ]
            ),
            encoding="utf-8",
        )
        resources = [DetectedResource(kind="dockerfile", path=str(dockerfile))]
        issues = docker_audit.audit(resources)
        assert any(i.metadata.get("check") == "user" for i in issues)
        assert any(i.metadata.get("check") == "apt_cache" for i in issues)
        assert any(i.metadata.get("check") == "healthcheck" for i in issues)

        patch_dir = Path(tmp) / "patches"
        docker_fix.generate(resources, issues, str(patch_dir), apply_changes=True)

        updated = dockerfile.read_text(encoding="utf-8")
        assert "USER app" in updated
        assert "rm -rf /var/lib/apt/lists" in updated
        assert "HEALTHCHECK" in updated


def test_k8s_audit_and_fix_applies_yaml_edits():
    with tempfile.TemporaryDirectory() as tmp:
        manifest = Path(tmp) / "deploy.yaml"
        manifest.write_text(
            "\n".join(
                [
                    "apiVersion: apps/v1",
                    "kind: Deployment",
                    "metadata:",
                    "  name: demo",
                    "spec:",
                    "  template:",
                    "    spec:",
                    "      containers:",
                    "      - name: demo",
                    "        image: ghcr.io/example/demo:latest",
                ]
            ),
            encoding="utf-8",
        )
        resources = [DetectedResource(kind="k8s", path=str(manifest), metadata={"kind": "Deployment"})]
        issues = k8s_audit.audit(resources)
        # Expect checks for image_tag, resources, probes, security, service account, and network policy
        check_keys = {i.metadata.get("check") for i in issues}
        assert {"image_tag", "resources", "probes", "security_context", "service_account", "network_policy"} <= check_keys

        patch_dir = Path(tmp) / "patches"
        k8s_fix.generate(resources, issues, str(patch_dir), apply_changes=True)

        docs = list(yaml.safe_load_all(manifest.read_text(encoding="utf-8")))
        deployment = docs[0]
        container = deployment["spec"]["template"]["spec"]["containers"][0]
        assert container["image"].endswith(":stable")
        assert container["resources"]["requests"]["cpu"] == "250m"
        assert container["readinessProbe"]["httpGet"]["path"] == "/ready"
        assert container["securityContext"]["runAsNonRoot"] is True
        assert deployment["spec"]["template"]["spec"]["serviceAccountName"] != "default"
        # network policy appended as second doc
        assert len(docs) == 2
        assert docs[1]["kind"] == "NetworkPolicy"


def test_cicd_audit_and_fix_updates_workflow():
    with tempfile.TemporaryDirectory() as tmp:
        workflow = Path(tmp) / "ci.yml"
        workflow.write_text(
            "\n".join(
                [
                    "name: CI",
                    "on:",
                    "  push:",
                    "    branches: [main]",
                    "jobs:",
                    "  build:",
                    "    runs-on: ubuntu-latest",
                    "    steps:",
                    "      - name: Install deps",
                    "        run: pip install -r requirements.txt",
                    "      - name: Set token",
                    "        env:",
                    "          SECRET_TOKEN: plain-token",
                    "        run: echo $SECRET_TOKEN",
                ]
            ),
            encoding="utf-8",
        )
        resources = [DetectedResource(kind="github-actions", path=str(workflow))]
        issues = cicd_audit.audit(resources)
        checks = {i.metadata.get("check") for i in issues}
        assert {"pr_trigger", "cache", "artifacts", "secrets", "permissions"} <= checks

        patch_dir = Path(tmp) / "patches"
        cicd_fix.generate(resources, issues, str(patch_dir), apply_changes=True)

        data = yaml.safe_load(workflow.read_text(encoding="utf-8"))
        assert "pull_request" in data["on"]
        assert data["permissions"]["contents"] == "read"
        steps = data["jobs"]["build"]["steps"]
        assert any("actions/cache" in str(step.get("uses", "")) for step in steps)
        assert any("upload-artifact" in str(step.get("uses", "")) for step in steps)
        assert any("secrets.SECRET_TOKEN" in str(step.get("env", {}).get("SECRET_TOKEN", "")) for step in steps)


def test_tf_audit_and_fix_generates_safer_defaults():
    with tempfile.TemporaryDirectory() as tmp:
        tf_file = Path(tmp) / "main.tf"
        tf_file.write_text(
            "\n".join(
                [
                    'terraform { backend "local" {} }',
                    'provider "aws" { region = "us-east-1" }',
                    'resource "aws_security_group" "web" {',
                    '  ingress { cidr_blocks = ["0.0.0.0/0"] }',
                    "}",
                    'token = "super-secret"',
                ]
            ),
            encoding="utf-8",
        )
        resources = [DetectedResource(kind="terraform", path=str(tf_file))]
        issues = tf_audit.audit(resources)
        checks = {i.metadata.get("check") for i in issues}
        assert {"open_sg", "secret", "local_backend", "version"} <= checks

        patch_dir = Path(tmp) / "patches"
        tf_fix.generate(resources, issues, str(patch_dir), apply_changes=True)

        updated = tf_file.read_text(encoding="utf-8")
        assert 'required_version = ">= 1.5.0"' in updated
        assert "10.0.0.0/24" in updated
        assert "backend \"s3\"" in updated
        assert "var.token" in updated
        assert 'variable "token"' in updated
