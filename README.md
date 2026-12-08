# context-con

Multi-folder repository with automated CI/CD, error testing, PR-only merges to `main`, and folder-based Code Owners.

## Team & Code Owners

Code ownership is enforced via [`.github/CODEOWNERS`](.github/CODEOWNERS):

| Code Owner | Assigned Areas / Folders |
| :--- | :--- |
| `@yajas360` | `.github/`, `backend/`, `server/`, `api/`, `services/`, `database/`, `db/`, `infra/`, `scripts/`, `README.md` |
| `@PranjaySrivastava` | `frontend/`, `client/`, `web/`, `app/`, `ui/`, `mobile/`, `docs/` |
| `@yajas360` / `@PranjaySrivastava` | Root & any new unmatched folders (default fallback) |

> Update `.github/CODEOWNERS` whenever you add new project folders so the right owner is automatically requested for review.

## Automated Workflows

- **Automated Error Tester** ([`.github/workflows/error-tester.yml`](.github/workflows/error-tester.yml)):
  Runs on every push and pull request across all folders to catch:
  - Merge conflict markers, committed `.env` / secrets, and oversized files (`> 10 MB`)
  - Syntax errors in JSON, YAML, XML, TOML, Python, and shell scripts
  - Folder-level lint, typecheck, and unit tests (Node.js, Python, Java, Go)
  - Invalid `CODEOWNERS` rules
- **CI/CD Pipeline** ([`.github/workflows/ci-cd.yml`](.github/workflows/ci-cd.yml)):
  Auto-discovers every subproject folder (`package.json`, `pyproject.toml`/`requirements.txt`, `pom.xml`/`build.gradle`, `go.mod`, `Dockerfile`), builds and verifies all folders on PRs/pushes, and packages a release artifact on `main`.

## Branch Rules & PR Workflow

1. **No direct commits to `main`**: Create a feature/fix branch (`git checkout -b feat/my-change`).
2. **Push & open a Pull Request** targeting `main` (or your shared integration branch such as `dev`).
3. **Automated checks must pass**: Both `Automated Error Tester` and `CI Pipeline` must succeed.
4. **Code Owner approval required**: The Code Owner(s) for the modified folders must approve the PR before merging, and new commits dismiss stale approvals.

### One-Time GitHub Settings Activation

Repository branch protection settings live on GitHub (not inside git files). Run the included script once as the repo owner with a GitHub Personal Access Token (`repo` / `Administration: Read & Write` scope):

```powershell
.\.github\scripts\setup-github-protection.ps1 -Token "<YOUR_GITHUB_PAT>"
```

To also protect a shared integration branch (for example `dev`), pass `-Branches @("main", "dev")`.
