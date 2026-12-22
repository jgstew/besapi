"""PyPI publishing goes through Trusted Publishing (OIDC), not a stored token.

Pins the shape of .github/workflows/tag_and_release.yaml from #32:
  * no PYPI_API_TOKEN, and no password for the PyPI upload;
  * the workflow defaults to read-only, every job lists its own permissions;
  * only the publish job can mint an OIDC token, in the `pypi` environment,
    which the PyPI trusted publisher names;
  * the publish job runs no build code: it uploads what the release job built;
  * third-party actions in the publish job are pinned to a commit SHA.
"""

import os
import re

from ruamel.yaml import YAML

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "tag_and_release.yaml")
PYPI_ACTION = "pypa/gh-action-pypi-publish"
SHA_PIN = re.compile(r"^[^@]+@[0-9a-f]{40}$")


def normalize_if(expression):
    """Write an `if:` expression one way: no ${{ }}, spaces or quotes."""
    expression = expression.strip()
    if expression.startswith("${{") and expression.endswith("}}"):
        expression = expression[3:-2]
    return re.sub(r"\s+|'", "", expression)


def workflow_text():
    """Return the workflow file as text."""
    with open(WORKFLOW, encoding="utf-8") as handle:
        return handle.read()


def workflow():
    """Return the parsed workflow."""
    return YAML(typ="safe").load(workflow_text())


def uses(job):
    """Return the `uses:` value of every step in a job."""
    return [step.get("uses", "") for step in job.get("steps", [])]


def publish_job():
    """Return (name, job) for the one job that uploads to PyPI."""
    found = [
        (name, job)
        for name, job in workflow()["jobs"].items()
        if any(u.startswith(PYPI_ACTION + "@") for u in uses(job))
    ]
    assert len(found) == 1, "expected exactly one job that publishes to PyPI"
    return found[0]


def test_no_pypi_token():
    """The PyPI API token secret is no longer used anywhere."""
    assert "PYPI_API_TOKEN" not in workflow_text()
    _, job = publish_job()
    for step in job["steps"]:
        if step.get("uses", "").startswith(PYPI_ACTION + "@"):
            # no password, and no other index or folder: the defaults
            # upload dist/ to pypi.org
            assert not step.get("with")


def test_workflow_default_is_read_only():
    """Workflow-level permissions are read-only; no OIDC at workflow level."""
    assert workflow()["permissions"] == {"contents": "read"}


def test_every_job_lists_its_permissions():
    """No job falls back to the repository's default token permissions."""
    for name, job in workflow()["jobs"].items():
        assert "permissions" in job, f"job {name} has no permissions block"


def test_release_job_permissions():
    """The release job gets exactly the scopes its steps use."""
    name, _ = publish_job()
    release = workflow()["jobs"][workflow()["jobs"][name]["needs"]]
    assert release["permissions"] == {
        # push the tag, create the release, add the release notice
        "contents": "write",
        # lewagon/wait-on-check-action lists the commit's check runs
        "checks": "read",
        # action-automatic-releases lists each commit's pull requests
        "pull-requests": "read",
    }


def test_only_publish_job_gets_id_token():
    """Id-token: write is on the publish job only, with nothing else."""
    name, job = publish_job()
    assert job["permissions"] == {"id-token": "write"}
    for other, other_job in workflow()["jobs"].items():
        if other != name:
            assert "id-token" not in (other_job.get("permissions") or {})


def test_publish_job_uses_pypi_environment():
    """The trusted publisher on PyPI names the `pypi` environment."""
    _, job = publish_job()
    environment = job["environment"]
    if isinstance(environment, dict):
        environment = environment["name"]
    assert environment == "pypi"


def test_publish_job_actions_pinned_by_sha():
    """Every action in the publish job is pinned to a full commit SHA."""
    _, job = publish_job()
    for action in uses(job):
        if action:
            assert SHA_PIN.match(action), f"{action} is not pinned to a SHA"


def test_publish_job_uploads_what_release_job_built():
    """The publish job runs after a release was made, and builds nothing."""
    name, job = publish_job()
    jobs = workflow()["jobs"]
    needs = job["needs"]
    needs = [needs] if isinstance(needs, str) else needs
    assert len(needs) == 1
    release = jobs[needs[0]]
    # only when the release job made a new tag and release
    assert normalize_if(job["if"]) == f"needs.{needs[0]}.outputs.tagged==1"
    assert release["outputs"]["tagged"] == "${{ steps.tagged.outputs.tagged }}"
    # no checkout, no build: it downloads the release job's dist/ artifact
    assert not any(u.startswith("actions/checkout@") for u in uses(job))
    assert not any("run" in step for step in job["steps"])
    upload = [
        s for s in release["steps"] if s.get("uses", "").startswith("actions/upload-")
    ]
    download = [
        s for s in job["steps"] if s.get("uses", "").startswith("actions/download-")
    ]
    assert len(upload) == 1 and len(download) == 1
    assert upload[0]["with"]["name"] == download[0]["with"]["name"]
    assert upload[0]["with"]["path"].rstrip("/") == "dist"
    assert download[0]["with"]["path"].rstrip("/") == "dist"
