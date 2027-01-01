# Local Security Gate

A local pre-pipeline security gate for DevSecOps workflows on macOS. It runs **SAST**, **SCA**, and **secret scanning** locally, blocks the Jenkins pipeline if Critical/High/Medium findings or secrets are detected, triggers Jenkins only when the code is clean, emails all reports, and asks for manual approval before deploying to a XAMPP server.

## What it does

1. **Semgrep (SAST)** — static analysis of source code.
2. **Syft + Grype (SCA)** — generates an SBOM with Syft, then scans it for vulnerabilities with Grype.
3. **git-secrets (Secret Scanning)** — scans tracked files for credentials and secrets.
4. **Gate decision** — if any Critical/High/Medium vulnerability or secret is found, the script emails the reports and exits. Jenkins never runs.
5. **Jenkins pipeline** — if the local gate passes, the script triggers the Jenkins job and waits for it to finish.
6. **Email reports** — sends all local reports, the Syft SBOM, git-secrets log, and the Jenkins console log to the configured address.
7. **Manual XAMPP deployment** — after Jenkins succeeds and the email is sent, the script asks for terminal approval (`y/N`) before copying the project to XAMPP's `htdocs`.

## Pipeline flow

```
Local scans (Semgrep + Syft/Grype + git-secrets)
        │
        ├── Critical/High/Medium or secret found ──► email reports ──► exit
        │
        └── Clean ──► trigger Jenkins ──► wait for build
                              │
                              ├── Build failed ──► email reports + console ──► exit
                              │
                              └── Build success ──► email reports
                                                       │
                                                       └── ask "Deploy to XAMPP? [y/N]"
                                                              │
                                                              ├── y ──► rsync to XAMPP htdocs
                                                              └── N ──► exit
```

## Prerequisites

- macOS (Apple Silicon or Intel)
- Homebrew
- Jenkins running locally on `http://localhost:8080`
- Docker Desktop (for the Jenkins pipeline stages)
- Python 3 (for sending email via `smtplib`)
- A Gmail account with **2-Step Verification enabled** and an **App Password** generated

## Installation

```bash
# SAST
brew install semgrep

# SCA
brew install syft
brew tap anchore/grype
brew install grype

# Secret scanning
brew install git-secrets

# JSON parsing
brew install jq
```

## Jenkins setup

1. Create a Jenkins job named `DevSecOpsDemo` (Pipeline script from SCM).
2. Generate a Jenkins API token: **Jenkins → your username → Configure → API Token → Add new Token**.
3. Make sure the job can be triggered via `POST /job/DevSecOpsDemo/build`.

## Gmail App Password

1. Enable 2-Step Verification at `myaccount.google.com/security`.
2. Go to `myaccount.google.com/apppasswords`, create an app password for "Mail".
3. Copy the 16-character password — it is shown only once.

## Configuration

The script reads these environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `SMTP_USER` | — | Gmail address used to send reports |
| `SMTP_PASS` | — | Gmail App Password |
| `EMAIL_FROM` | — | Sender address (usually same as `SMTP_USER`) |
| `EMAIL_TO` | `testvulnerability1778@gmail.com` | Recipient address |
| `JENKINS_TOKEN` | — | Jenkins API token |
| `JENKINS_USER` | `admin` | Jenkins username |
| `JENKINS_URL` | `http://localhost:8080` | Jenkins base URL |
| `JENKINS_JOB` | `DevSecOpsDemo` | Jenkins job name |
| `SEMGREP_RULES` | `p/security-audit p/javascript p/nodejs p/typescript` | Semgrep rulesets |
| `XAMPP_HTDOCS` | `/Applications/XAMPP/xamppfiles/htdocs` | XAMPP web root |
| `DEPLOY_FOLDER` | `online_shopping` | Folder name under `htdocs` |

`SMTP_HOST` (`smtp.gmail.com`) and `SMTP_PORT` (`587`) are fixed in the script.

## Usage

```bash
chmod +x local-security-gate.sh

SMTP_USER="your-gmail@gmail.com" \
SMTP_PASS="your-gmail-app-password" \
EMAIL_FROM="your-gmail@gmail.com" \
JENKINS_TOKEN="your-jenkins-token" \
./local-security-gate.sh /path/to/your/project
```

Example:

```bash
SMTP_USER="testvulnerability1778@gmail.com" \
SMTP_PASS="your-app-password" \
EMAIL_FROM="testvulnerability1778@gmail.com" \
JENKINS_TOKEN="your-jenkins-token" \
./local-security-gate.sh /Users/agrawal/Traininig/Online_shopping_-system
```

## Output

Reports are written to `<project>/security-reports/`:

| File | Description |
|------|-------------|
| `semgrep.json` | Semgrep SAST findings |
| `grype.json` | Grype vulnerability findings |
| `syft-sbom.json` | Syft SBOM |
| `git-secrets-stderr.log` | git-secrets output |
| `jenkins-build-<N>-console.log` | Jenkins console log for the triggered build |

## Deploying to XAMPP

After a clean local gate and a successful Jenkins build, the script prompts:

```
Deploy to XAMPP? [y/N]:
```

Enter `y` to copy the project to `/Applications/XAMPP/xamppfiles/htdocs/online_shopping`. The app is then available at `http://localhost/online_shopping`.

The `rsync` step excludes `security-reports`, `.git`, `node_modules`, `.venv`, and `__pycache__`.

## Security notes

- **Never commit credentials.** `SMTP_PASS` and `JENKINS_TOKEN` should be passed via environment variables, not hardcoded.
- **Revoke exposed tokens immediately.** If a token or app password is pasted anywhere public, delete it and regenerate.
- **Gmail App Password only.** Regular Gmail passwords do not work for SMTP.
- **git-secrets pattern coverage.** `--register-aws` covers AWS patterns only. Add custom patterns with `git secrets --add '<regex>'` for other credentials.
- **Gate thresholds.** Semgrep `ERROR`, Grype `Critical`/`High`/`Medium`, and any git-secrets match block the pipeline. Semgrep `WARNING` is reported but does not block.

## Troubleshooting

| Error | Cause | Fix |
|-------|-------|-----|
| `Semgrep execution failed (rc=7)` | Invalid ruleset (e.g. `p/express` returns 404) | Use `p/expressjs` or drop it; keep `p/security-audit p/javascript p/nodejs p/typescript` |
| `Grype execution failed (rc=127)` | `grype` not in `PATH` | `brew install grype` or add its path to `PATH` |
| `git-secrets: no secrets detected` but expected findings | Only AWS patterns registered | Add custom patterns with `git secrets --add` |
| `KeyError: 'SMTP_HOST'` | Variables not exported to Python | Already fixed by `export SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASS` |
| `attachments[@]: unbound variable` | Old script version under `set -u` | Use `local attachments=()` and `"${attachments[@]:-}"` |
| Jenkins trigger HTTP 400 | Parameterized job | Use `/buildWithParameters` instead of `/build` |
| Jenkins trigger HTTP 401 | Wrong token or username | Regenerate token; verify username with `/whoAmI` |
| ZAP `Network is unreachable` | App not listening on port 3000 or not started | Confirm `curl http://localhost:3000` works before ZAP runs |

## License

MIT
