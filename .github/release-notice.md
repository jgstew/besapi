## Upcoming changes

These breaking changes are planned for a future release. This notice is repeated in every release until they ship. Both are tracked in #46.

### Minimum Python becomes 3.11

- besapi will require **Python 3.11** or newer. Python 3.9 and 3.10 are end of life.
- **RHEL 9:** the system Python is 3.9, but RHEL 9 also packages `python3.11` and `python3.12`. Install one of them (for example `dnf install python3.11`) and run besapi with it.
- The last release before this change is the last one that installs on Python 3.9 and 3.10. To stay on Python 3.9 or 3.10, pin besapi to that release.

### The default branch is renamed `master` → `main`

- GitHub redirects links to `master`.
- Update a local clone with:

  ```bash
  git branch -m master main
  git fetch origin
  git branch -u origin/main main
  git remote set-head origin -a
  ```
