# context-con — Trail: Shared-Memory Account Takeover Detector

Trail is a multi-agent account takeover detection system where channel agents write risk signals to a shared memory, a Correlator scores each account's cross-channel trail, a Fraud Ring detector clusters linked accounts, a Step-up agent selects explainable responses, and an Analyst Copilot supports case confirmation.

## Team & Code Owners

Code ownership is enforced via [`.github/CODEOWNERS`](.github/CODEOWNERS):

| Team Member | GitHub | Assigned Folders | Responsibilities |
| :--- | :--- | :--- | :--- |
| Gopal | `@gopal45-dev` | `memory/`, `correlator/`, `fraud_ring/` | Dual-datapack shared memory (`raw_signals` + `confirmed_patterns`), cross-channel Correlator, graph community detection & label propagation |
| Pranjay | `@PranjaySrivastava` | `agents/login/`, `agents/device/`, `agents/transaction/`, `copilot/` | Login, Device, and Transaction detection agents + Analyst Copilot & confirmation feedback |
| Yajas | `@yajas360` | `agents/support_reset/`, `agents/step_up/`, `playbooks/`, `simulator/`, `.github/` | Support & Reset agent, Step-up decision agent, playbooks/rules, attack-trail simulator & CI/CD |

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

1. **No direct commits to `main`**: Create a feature/fix branch (`git checkout -b feat/my-module`).
2. **Push & open a Pull Request** targeting `main`.
3. **Automated checks must pass**: Both `Automated Error Tester` and `CI Pipeline` must succeed.
4. **Code Owner approval required**: The Code Owner assigned to the modified folder(s) must approve the PR before merging, and new commits dismiss stale approvals.

### One-Time GitHub Settings Activation

Run once as repo owner with a GitHub PAT (`repo` or fine-grained `Administration: Read & write` scope):

```powershell
.\.github\scripts\setup-github-protection.ps1 -Token "<YOUR_GITHUB_PAT>"
```
