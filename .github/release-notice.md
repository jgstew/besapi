## Upcoming changes

These breaking changes are planned for a future release. This notice is repeated in every release until they ship. Both are tracked in #46.

### Minimum Python becomes 3.11.5

- besapi will require **Python 3.11.5** or newer. Python 3.9 and 3.10 are end of life; 3.11.0 to 3.11.4 won't be supported either.
- **RHEL 9:** the system Python is 3.9, but RHEL 9 also packages `python3.11` and `python3.12`. RHEL 9.3 and later ship `python3.11` at 3.11.5 or newer; RHEL 9.2's is 3.11.2, which is too old, so update the system first. Install one of them (for example `dnf install python3.11`), check it with `python3.11 --version`, and install besapi with it: `python3.11 -m pip install besapi`, or in a virtual environment made with `python3.11 -m venv`.
- The last release before this change is the last one that installs on Python 3.9 and 3.10. To stay on Python 3.9 or 3.10, pin besapi to that release.

### The default branch is renamed `master` → `main`

- GitHub redirects web links to `master`, but git doesn't follow that redirect. Anything that names the branch must change to `main`, such as `pip install git+https://github.com/jgstew/besapi@master`, `git clone -b master`, and requirements files or CI pinned to `@master`.
- Update a local clone with:

  ```bash
  git branch -m master main
  git fetch origin
  git branch -u origin/main main
  git remote set-head origin -a
  ```
