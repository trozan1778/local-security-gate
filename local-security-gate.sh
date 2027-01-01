#!/usr/bin/env bash
# local-security-gate.sh
# Local SAST + SCA + Secret scanning -> Jenkins pipeline -> email reports -> manual XAMPP deploy

set -uo pipefail

# ---------- Config ----------
PROJECT_DIR="${1:-.}"
REPORT_DIR="${PROJECT_DIR}/security-reports"
SEMGREP_RULES="${SEMGREP_RULES:-p/security-audit p/javascript p/nodejs p/typescript}"
JENKINS_URL="${JENKINS_URL:-http://localhost:8080}"
JENKINS_USER="${JENKINS_USER:-admin}"
JENKINS_TOKEN="${JENKINS_TOKEN:-}"
JENKINS_JOB="${JENKINS_JOB:-DevSecOpsDemo}"

# Email config (SMTP_HOST and SMTP_PORT fixed in script)
EMAIL_TO="${EMAIL_TO:-testvulnerability1778@gmail.com}"
EMAIL_FROM="${EMAIL_FROM:-}"
SMTP_HOST="smtp.gmail.com"
SMTP_PORT="587"
SMTP_USER="${SMTP_USER:-}"
SMTP_PASS="${SMTP_PASS:-}"

# XAMPP deploy config
XAMPP_HTDOCS="${XAMPP_HTDOCS:-/Applications/XAMPP/xamppfiles/htdocs}"
DEPLOY_FOLDER="${DEPLOY_FOLDER:-online_shopping}"

# ---------- Validate input ----------
if [ ! -d "$PROJECT_DIR" ]; then
  echo "ERROR: Project directory does not exist: $PROJECT_DIR"
  echo "Usage: $0 /actual/path/to/project"
  exit 1
fi

mkdir -p "$REPORT_DIR"

echo "==> Scanning project: $PROJECT_DIR"

# ---------- SAST: Semgrep ----------
echo ""
echo "==> [SAST] Running Semgrep..."

SEMGREP_ARGS=""
for rule in $SEMGREP_RULES; do
  SEMGREP_ARGS="$SEMGREP_ARGS --config $rule"
done

semgrep scan \
  $SEMGREP_ARGS \
  --json \
  --output "$REPORT_DIR/semgrep.json" \
  --metrics off \
  "$PROJECT_DIR" 2>"$REPORT_DIR/semgrep-stderr.log"
SEMGREP_RC=$?

if [ "$SEMGREP_RC" -eq 2 ]; then
  echo "ERROR: Semgrep failed (exit code 2). See $REPORT_DIR/semgrep-stderr.log"
  exit 1
elif [ "$SEMGREP_RC" -ne 0 ] && [ "$SEMGREP_RC" -ne 1 ]; then
  echo "Semgrep execution failed (rc=$SEMGREP_RC). Aborting."
  exit 1
fi

SEMGREP_CRITICAL=$(jq '[.results[] | select(.extra.severity == "ERROR")] | length' \
  "$REPORT_DIR/semgrep.json" 2>/dev/null || echo "0")
SEMGREP_WARNING=$(jq '[.results[] | select(.extra.severity == "WARNING")] | length' \
  "$REPORT_DIR/semgrep.json" 2>/dev/null || echo "0")

echo "Semgrep ERROR findings   : $SEMGREP_CRITICAL"
echo "Semgrep WARNING findings : $SEMGREP_WARNING"

# ---------- SCA: Syft + Grype ----------
echo ""
echo "==> [SCA] Generating SBOM with Syft..."
syft scan dir:"$PROJECT_DIR" \
  -o syft-json="$REPORT_DIR/syft-sbom.json" \
  2>"$REPORT_DIR/syft-stderr.log"
SYFT_RC=$?

if [ "$SYFT_RC" -ne 0 ]; then
  echo "Syft failed (rc=$SYFT_RC). See $REPORT_DIR/syft-stderr.log"
  exit 1
fi

echo "SBOM generated: $REPORT_DIR/syft-sbom.json"

echo ""
echo "==> [SCA] Scanning SBOM with Grype..."
grype sbom:"$REPORT_DIR/syft-sbom.json" \
  -o json \
  --file "$REPORT_DIR/grype.json" \
  2>"$REPORT_DIR/grype-stderr.log"
GRYPE_RC=$?

if [ "$GRYPE_RC" -ne 0 ] && [ "$GRYPE_RC" -ne 1 ]; then
  echo "Grype execution failed (rc=$GRYPE_RC). See $REPORT_DIR/grype-stderr.log"
  exit 1
fi

GRYPE_CRITICAL=$(jq '[.matches[]? | select(.vulnerability.severity == "Critical")] | length' \
  "$REPORT_DIR/grype.json" 2>/dev/null || echo "0")
GRYPE_HIGH=$(jq '[.matches[]? | select(.vulnerability.severity == "High")] | length' \
  "$REPORT_DIR/grype.json" 2>/dev/null || echo "0")
GRYPE_MEDIUM=$(jq '[.matches[]? | select(.vulnerability.severity == "Medium")] | length' \
  "$REPORT_DIR/grype.json" 2>/dev/null || echo "0")

echo "Grype Critical findings : $GRYPE_CRITICAL"
echo "Grype High findings     : $GRYPE_HIGH"
echo "Grype Medium findings   : $GRYPE_MEDIUM"

# ---------- Secret Scanning: git-secrets ----------
echo ""
echo "==> [Secret] Running git-secrets..."

cd "$PROJECT_DIR"
git secrets --install >/dev/null 2>&1 || true
git secrets --register-aws >/dev/null 2>&1 || true

git secrets --scan 2>"$REPORT_DIR/git-secrets-stderr.log"
SECRETS_RC=$?

if [ "$SECRETS_RC" -ne 0 ]; then
  echo "git-secrets found potential secrets (rc=$SECRETS_RC)."
  SECRETS_HIGH=1
else
  echo "git-secrets: no secrets detected."
  SECRETS_HIGH=0
fi
cd - >/dev/null

# ---------- Gate Summary ----------
echo ""
echo "==> Local Gate Summary"
echo "  Semgrep ERROR findings   : $SEMGREP_CRITICAL"
echo "  Grype Critical           : $GRYPE_CRITICAL"
echo "  Grype High               : $GRYPE_HIGH"
echo "  Grype Medium             : $GRYPE_MEDIUM"
echo "  git-secrets findings     : $SECRETS_HIGH"

TOTAL_BLOCKING=$((SEMGREP_CRITICAL + GRYPE_CRITICAL + GRYPE_HIGH + GRYPE_MEDIUM + SECRETS_HIGH))

# ---------- Collect report files ----------
collect_reports() {
  local files=()
  for f in \
    "$REPORT_DIR/semgrep.json" \
    "$REPORT_DIR/grype.json" \
    "$REPORT_DIR/syft-sbom.json" \
    "$REPORT_DIR/git-secrets-stderr.log" \
    "$REPORT_DIR/semgrep-stderr.log" \
    "$REPORT_DIR/syft-stderr.log" \
    "$REPORT_DIR/grype-stderr.log" \
    "$JENKINS_CONSOLE"; do
    [ -f "$f" ] && files+=("$f")
  done
  echo "${files[@]:-}"
}

# ---------- Email helper ----------
send_report_email() {
  local subject="$1"
  local body="$2"
  shift 2

  local attachments=()
  if [ "$#" -gt 0 ]; then
    attachments=("$@")
  fi

  if [ -z "$SMTP_USER" ] || [ -z "$SMTP_PASS" ]; then
    echo "SMTP credentials not set. Skipping email."
    return 0
  fi

  echo "Attachments: ${attachments[*]:-none}"

  export SMTP_HOST SMTP_PORT SMTP_USER SMTP_PASS

  python3 - "$EMAIL_TO" "$EMAIL_FROM" "$subject" "$body" "${attachments[@]:-}" <<'PYEOF'
import sys, smtplib, os
from email.message import EmailMessage

to_addr, from_addr, subject, body = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
attachments = sys.argv[5:]

msg = EmailMessage()
msg["Subject"] = subject
msg["From"] = from_addr
msg["To"] = to_addr
msg.set_content(body)

for path in attachments:
    if os.path.isfile(path):
        with open(path, "rb") as f:
            data = f.read()
        msg.add_attachment(data, maintype="application", subtype="octet-stream",
                           filename=os.path.basename(path))

with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.environ["SMTP_PORT"])) as s:
    s.starttls()
    s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
    s.send_message(msg)

print("Email sent to", to_addr)
PYEOF
}

# ---------- Block if local findings ----------
if [ "$TOTAL_BLOCKING" -gt 0 ]; then
  echo ""
  echo "BLOCKED: Critical/High/Medium vulnerabilities or secrets detected locally."
  echo "Sending reports and exiting. Jenkins pipeline will NOT run."

  ATTACH=()
  for f in "$REPORT_DIR/semgrep.json" "$REPORT_DIR/grype.json" \
           "$REPORT_DIR/syft-sbom.json" "$REPORT_DIR/git-secrets-stderr.log" \
           "$REPORT_DIR/semgrep-stderr.log" "$REPORT_DIR/syft-stderr.log" \
           "$REPORT_DIR/grype-stderr.log"; do
    [ -f "$f" ] && ATTACH+=("$f")
  done

  send_report_email \
    "[SECURITY GATE] BLOCKED - Local scan found Critical/High/Medium findings" \
    "Local security gate blocked for project: $PROJECT_DIR

Summary:
- Semgrep ERROR: $SEMGREP_CRITICAL
- Grype Critical: $GRYPE_CRITICAL
- Grype High: $GRYPE_HIGH
- Grype Medium: $GRYPE_MEDIUM
- git-secrets: $SECRETS_HIGH

Reports are attached. Fix the issues before re-running." \
    "${ATTACH[@]:-}"

  exit 1
fi

echo ""
echo "PASSED local gate: No Critical/High/Medium vulnerabilities or secrets."

# ---------- Trigger Jenkins pipeline and wait ----------
echo ""
echo "==> Triggering Jenkins job: $JENKINS_JOB"

if [ -z "$JENKINS_TOKEN" ]; then
  echo "JENKINS_TOKEN is not set. Cannot trigger Jenkins. Exiting."
  exit 1
fi

BEFORE_BUILD=$(curl -s -u "${JENKINS_USER}:${JENKINS_TOKEN}" \
  "${JENKINS_URL}/job/${JENKINS_JOB}/lastBuild/api/json" 2>/dev/null \
  | jq -r '.number // 0' 2>/dev/null || echo "0")

CRUMB=$(curl -s -u "${JENKINS_USER}:${JENKINS_TOKEN}" \
  "${JENKINS_URL}/crumbIssuer/api/xml?xpath=concat(//crumbRequestField,\":\",//crumb)" 2>/dev/null)

if [ -n "$CRUMB" ]; then
  HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
    -u "${JENKINS_USER}:${JENKINS_TOKEN}" \
    -H "$CRUMB" \
    -X POST "${JENKINS_URL}/job/${JENKINS_JOB}/build")
else
  HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
    -u "${JENKINS_USER}:${JENKINS_TOKEN}" \
    -X POST "${JENKINS_URL}/job/${JENKINS_JOB}/build")
fi

echo "Jenkins trigger HTTP: $HTTP_CODE"

if [ "$HTTP_CODE" -ne 201 ] && [ "$HTTP_CODE" -ne 302 ]; then
  echo "ERROR: Jenkins trigger failed (HTTP $HTTP_CODE)."
  exit 1
fi

echo "==> Waiting for Jenkins build to complete..."

BUILD_NUMBER=""
for i in $(seq 1 30); do
  sleep 2
  LATEST=$(curl -s -u "${JENKINS_USER}:${JENKINS_TOKEN}" \
    "${JENKINS_URL}/job/${JENKINS_JOB}/lastBuild/api/json" 2>/dev/null \
    | jq -r '.number // 0' 2>/dev/null || echo "0")
  if [ "$LATEST" -gt "$BEFORE_BUILD" ]; then
    BUILD_NUMBER="$LATEST"
    break
  fi
done

if [ -z "$BUILD_NUMBER" ]; then
  echo "ERROR: New Jenkins build did not start within timeout."
  exit 1
fi

echo "Jenkins build #$BUILD_NUMBER started. Waiting for completion..."

while true; do
  BUILD_JSON=$(curl -s -u "${JENKINS_USER}:${JENKINS_TOKEN}" \
    "${JENKINS_URL}/job/${JENKINS_JOB}/${BUILD_NUMBER}/api/json" 2>/dev/null)

  BUILDING=$(echo "$BUILD_JSON" | jq -r '.building' 2>/dev/null)
  RESULT=$(echo "$BUILD_JSON" | jq -r '.result // "null"' 2>/dev/null)

  if [ "$BUILDING" = "false" ] && [ "$RESULT" != "null" ]; then
    echo "Jenkins build #$BUILD_NUMBER finished with result: $RESULT"
    break
  fi

  echo "  ...build #$BUILD_NUMBER still running ($RESULT)"
  sleep 10
done

JENKINS_CONSOLE="$REPORT_DIR/jenkins-build-${BUILD_NUMBER}-console.log"
curl -s -u "${JENKINS_USER}:${JENKINS_TOKEN}" \
  "${JENKINS_URL}/job/${JENKINS_JOB}/${BUILD_NUMBER}/consoleText" \
  -o "$JENKINS_CONSOLE"

if [ "$RESULT" != "SUCCESS" ]; then
  echo ""
  echo "BLOCKED: Jenkins pipeline failed (result: $RESULT)."
  echo "Sending reports and exiting. No deployment."

  ATTACH=()
  for f in "$REPORT_DIR/semgrep.json" "$REPORT_DIR/grype.json" \
           "$REPORT_DIR/syft-sbom.json" "$REPORT_DIR/git-secrets-stderr.log" \
           "$REPORT_DIR/semgrep-stderr.log" "$REPORT_DIR/syft-stderr.log" \
           "$REPORT_DIR/grype-stderr.log" "$JENKINS_CONSOLE"; do
    [ -f "$f" ] && ATTACH+=("$f")
  done

  send_report_email \
    "[SECURITY GATE] Jenkins pipeline FAILED - $RESULT" \
    "Jenkins build #$BUILD_NUMBER for $JENKINS_JOB finished with result: $RESULT.

Local scans passed, but the Jenkins pipeline failed. See attached console log and local scan reports.
No deployment performed." \
    "${ATTACH[@]:-}"

  exit 1
fi

echo ""
echo "Jenkins pipeline succeeded."

# ---------- Send combined email ----------
echo ""
echo "==> Sending combined security reports email..."

ATTACH=()
for f in "$REPORT_DIR/semgrep.json" "$REPORT_DIR/grype.json" \
         "$REPORT_DIR/syft-sbom.json" "$REPORT_DIR/git-secrets-stderr.log" \
         "$REPORT_DIR/semgrep-stderr.log" "$REPORT_DIR/syft-stderr.log" \
         "$REPORT_DIR/grype-stderr.log" "$JENKINS_CONSOLE"; do
  [ -f "$f" ] && ATTACH+=("$f")
done

send_report_email \
  "[SECURITY GATE] PASSED - Local scans + Jenkins pipeline succeeded (build #$BUILD_NUMBER)" \
  "Security gate passed for project: $PROJECT_DIR

Local scan summary:
- Semgrep ERROR: 0
- Grype Critical/High/Medium: 0
- git-secrets: 0

Jenkins pipeline: build #$BUILD_NUMBER - SUCCESS

Attached: local scan reports, Syft SBOM, git-secrets log, and Jenkins console log.
Awaiting manual approval to deploy to XAMPP." \
  "${ATTACH[@]:-}"

# ---------- Manual approval for XAMPP deployment ----------
echo ""
echo "==> Deployment Approval"
echo "Project: $PROJECT_DIR"
echo "Target:  $XAMPP_HTDOCS/$DEPLOY_FOLDER"

read -r -p "Deploy to XAMPP? [y/N]: " APPROVAL

if [[ ! "$APPROVAL" =~ ^[Yy]$ ]]; then
  echo "Deployment cancelled by user."
  exit 0
fi

# ---------- Deploy to XAMPP ----------
echo ""
echo "==> Deploying to XAMPP..."

if [ ! -d "$XAMPP_HTDOCS" ]; then
  echo "ERROR: XAMPP htdocs not found: $XAMPP_HTDOCS"
  exit 1
fi

TARGET_DIR="$XAMPP_HTDOCS/$DEPLOY_FOLDER"

rm -rf "$TARGET_DIR"
mkdir -p "$TARGET_DIR"

rsync -av \
  --exclude 'security-reports' \
  --exclude '.git' \
  --exclude 'node_modules' \
  --exclude '.venv' \
  --exclude '__pycache__' \
  "$PROJECT_DIR/" "$TARGET_DIR/"

echo "Deployed to: $TARGET_DIR"
echo "Access at: http://localhost/$DEPLOY_FOLDER"