"""The release notice must reach every release's notes until it is removed.

.github/release-notice.md warns users about upcoming breaking changes (#48).
While it exists, tag_and_release.yaml must put it at the top of each release's
notes, above the changelog. Once every change in it has shipped and the file
is deleted, delete test_notice_file_exists and test_notice_names_each_change
with it; the workflow tests then pass, or skip, on their own.
"""

import os
import re
import shutil
import stat
import subprocess
import sys

import pytest
from ruamel.yaml import YAML

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NOTICE_REL = ".github/release-notice.md"
NOTICE = os.path.join(ROOT, *NOTICE_REL.split("/"))
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "tag_and_release.yaml")
# a local clone needs all four, in this order, after the rename
CLONE_COMMANDS = [
    "git branch -m master main",
    "git fetch origin",
    "git branch -u origin/main main",
    "git remote set-head origin -a",
]


def read_text(path):
    """Read a repo file as UTF-8."""
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def plain(text):
    """Drop Markdown emphasis and code marks, so wording is what's compared."""
    return text.replace("*", "").replace("`", "")


def normalize_if(expression):
    """Write an `if:` expression one way: no ${{ }}, spaces or quotes."""
    expression = expression.strip()
    if expression.startswith("${{") and expression.endswith("}}"):
        expression = expression[3:-2]
    return re.sub(r"\s+|'", "", expression)


def release_steps():
    """Return the steps of the job that creates the GitHub release."""
    workflow = YAML(typ="safe").load(read_text(WORKFLOW))
    for job in workflow["jobs"].values():
        steps = job.get("steps", [])
        if any("action-automatic-releases" in s.get("uses", "") for s in steps):
            return steps
    raise AssertionError("no job in tag_and_release.yaml creates the release")


def notice_step_index(steps):
    """Return the index of the step that adds the notice to the release notes."""
    found = [i for i, s in enumerate(steps) if NOTICE_REL in s.get("run", "")]
    assert len(found) == 1, f"expected one step that reads {NOTICE_REL}"
    return found[0]


def test_notice_file_exists():
    """Announcements are pending (#46), so the notice must be there."""
    assert os.path.isfile(NOTICE)


def test_notice_names_each_change():
    """Each upcoming change from #48 is named, with what users need to do."""
    notice = plain(read_text(NOTICE))
    # minimum Python 3.11.5, not 3.11.0: fixed soupsieve releases need it (#46)
    assert "Python 3.11.5 or newer" in notice
    assert "Python 3.11 or newer" not in notice
    assert "Minimum Python becomes 3.11.5" in notice
    # the RHEL 9 way to get and use it: python3.11 is 3.11.2 on RHEL 9.2,
    # 3.11.5 or newer from RHEL 9.3 on
    assert "RHEL 9.3" in notice
    assert "python3.11 --version" in notice
    assert "python3.11 -m pip install besapi" in notice
    # default branch rename, and how to update a local clone
    assert "master" in notice and "main" in notice
    lines = [line.strip() for line in notice.splitlines()]
    start = lines.index(CLONE_COMMANDS[0])
    assert lines[start : start + len(CLONE_COMMANDS)] == CLONE_COMMANDS
    # git doesn't follow the web redirect: installs pinned to @master break
    assert "git+https://github.com/jgstew/besapi@master" in notice
    # both are tracked in #46
    assert "#46" in notice


def test_workflow_adds_notice_after_release_is_created():
    """While the notice exists, the release job puts it into the notes."""
    if not os.path.isfile(NOTICE):
        return  # nothing to announce
    steps = release_steps()
    index = notice_step_index(steps)
    create = next(
        i
        for i, s in enumerate(steps)
        if "action-automatic-releases" in s.get("uses", "")
    )
    assert index > create, "the notice must be added after the release exists"
    step = steps[index]
    # only on a run that made a release, and only while the file exists
    condition = normalize_if(step["if"])
    assert "steps.tagged.outputs.tagged==1" in condition
    assert f"hashFiles({NOTICE_REL})" in condition
    # best effort: a failed edit must not stop the PyPI upload after it,
    # since the tag already exists and a re-run would not release again
    assert step.get("continue-on-error") is True
    # expressions reach the script through env, never inline in run
    assert "${{" not in step["run"]


@pytest.mark.skipif(sys.platform == "win32", reason="runs the step with bash")
def test_notice_step_puts_notice_above_changelog(tmp_path):
    """Run the step's script against a fake gh: notice first, changelog kept."""
    if not os.path.isfile(NOTICE):
        pytest.skip("no notice: the workflow skips this step")
    step = release_steps()[notice_step_index(release_steps())]
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    edited = tmp_path / "edited.md"
    gh = fake_bin / "gh"
    # `gh release view` prints the changelog the release was created with;
    # `gh release edit ... --notes-file F` saves F where the test can read it
    gh.write_text(
        "#!/usr/bin/env bash\n"
        'if [ "$1 $2" = "release view" ]; then\n'
        '  [ "$3" = "v9.9.9" ] || exit 3\n'
        "  printf 'CHANGELOG LINE 1\\nCHANGELOG LINE 2\\n'\n"
        'elif [ "$1 $2" = "release edit" ]; then\n'
        '  [ "$3" = "v9.9.9" ] || exit 4\n'
        "  shift 3\n"
        "  while [ $# -gt 0 ]; do\n"
        '    if [ "$1" = "--notes-file" ]; then cp "$2" "$EDITED"; fi\n'
        "    shift\n"
        "  done\n"
        "else\n"
        "  exit 2\n"
        "fi\n",
        encoding="utf-8",
    )
    gh.chmod(gh.stat().st_mode | stat.S_IXUSR)
    env = dict(os.environ)
    env.update(step.get("env", {}))
    env.update(
        {
            "PATH": f"{fake_bin}{os.pathsep}{env['PATH']}",
            "RELEASE_TAG": "v9.9.9",
            "GH_TOKEN": "placeholder",
            "GITHUB_REPOSITORY": "example/besapi",
            "RUNNER_TEMP": str(tmp_path),
            "EDITED": str(edited),
        }
    )
    subprocess.run(
        [shutil.which("bash") or "bash", "-c", step["run"]],
        cwd=ROOT,
        env=env,
        check=True,
    )
    notes = edited.read_text(encoding="utf-8")
    assert notes.startswith(read_text(NOTICE))
    assert notes.index("CHANGELOG LINE 1") > len(read_text(NOTICE))
    assert notes.rstrip().endswith("CHANGELOG LINE 2")
