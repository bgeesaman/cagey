#!/usr/bin/env bash
# Automated end-to-end release pipeline for cagey + ../homebrew-tap:
#   1. Validates clean git working trees in cagey & homebrew-tap and semver X.Y.Z
#   2. Runs `make lint test smoke`
#   3. Bumps version in cmd/cagey/main.go & internal/mcpserver/mcpserver.go, commits, tags vX.Y.Z, pushes main + tag
#   4. Creates GitHub Release (if `gh` is authenticated)
#   5. Downloads the GitHub tag tarball, computes SHA-256, updates Formula/cagey.rb in homebrew-tap, commits & pushes
#   6. Upgrades local Homebrew install (`brew upgrade bgeesaman/tap/cagey`) and schedules a detached daemon restart
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

export PATH="/opt/homebrew/bin:/usr/local/bin:${HOME}/.local/bin:${PATH}"
if [[ -z "${SSH_AUTH_SOCK:-}" && -S "${HOME}/.ssh/agent.sock" ]]; then
  export SSH_AUTH_SOCK="${HOME}/.ssh/agent.sock"
fi

CHECK_ONLY=0
COMMIT_ALL=0
SKIP_TESTS=0
SKIP_SMOKE=0
NO_BREW=0
SUMMARY=""
NOTES_FILE=""
TAP_DIR="${TAP_DIR:-${ROOT_DIR}/../homebrew-tap}"
RAW_VERSION=""

usage() {
  cat >&2 <<'EOF'
Usage: ./scripts/release.sh [options] <X.Y.Z>

Options:
  --check              Run preflight git, lint, test, and smoke checks without modifying files or pushing
  --commit-all         Include all current cagey working-tree changes in the Release vX.Y.Z commit (after tests pass)
  --summary <text>     One-line release summary appended to commit title ("Release vX.Y.Z: <text>")
  --notes-file <path>  Optional release notes markdown file for commit body & GitHub Release
  --tap-dir <path>     Path to local homebrew-tap checkout (default: ../homebrew-tap)
  --skip-tests         Skip `make lint test` & smoke during release (use right after `--check` passes)
  --skip-smoke         Skip ./scripts/smoke_e2e.sh during preflight
  --no-brew            Skip local `brew upgrade` and daemon restart after pushing tap
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check)
      CHECK_ONLY=1
      shift
      ;;
    --commit-all)
      COMMIT_ALL=1
      shift
      ;;
    --skip-tests)
      SKIP_TESTS=1
      SKIP_SMOKE=1
      shift
      ;;
    --skip-smoke)
      SKIP_SMOKE=1
      shift
      ;;
    --no-brew)
      NO_BREW=1
      shift
      ;;
    --summary)
      [[ $# -ge 2 ]] || usage
      SUMMARY="$2"
      shift 2
      ;;
    --notes-file)
      [[ $# -ge 2 ]] || usage
      NOTES_FILE="$2"
      shift 2
      ;;
    --tap-dir)
      [[ $# -ge 2 ]] || usage
      TAP_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    -*)
      echo "Unknown option: $1" >&2
      usage
      ;;
    *)
      if [[ -n "${RAW_VERSION}" ]]; then
        echo "Unexpected extra argument: $1" >&2
        usage
      fi
      RAW_VERSION="$1"
      shift
      ;;
  esac
done

[[ -n "${RAW_VERSION}" ]] || usage

VERSION="${RAW_VERSION#v}"
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Error: version '${RAW_VERSION}' must match X.Y.Z (e.g. 0.3.1)" >&2
  exit 1
fi
TAG="v${VERSION}"

if [[ -n "${NOTES_FILE}" && ! -f "${NOTES_FILE}" ]]; then
  echo "Error: --notes-file '${NOTES_FILE}' does not exist" >&2
  exit 1
fi

FORMULA_PATH="${TAP_DIR}/Formula/cagey.rb"
if [[ ! -f "${FORMULA_PATH}" ]]; then
  echo "Error: homebrew-tap formula not found at ${FORMULA_PATH}" >&2
  exit 1
fi

echo "==> [1/6] Preflight git checks for ${TAG}"
BRANCH="$(git rev-parse --abbrev-ref HEAD)"
if [[ "${BRANCH}" != "main" ]]; then
  echo "Error: cagey must be on branch 'main' (currently '${BRANCH}')" >&2
  exit 1
fi
if [[ "${COMMIT_ALL}" -eq 0 && -n "$(git status --porcelain)" ]]; then
  echo "Error: cagey working tree is not clean (pass --commit-all to fold working-tree changes into the release commit):" >&2
  git status -sb >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
  echo "Error: tag ${TAG} already exists locally" >&2
  exit 1
fi
if git ls-remote --exit-code --tags origin "refs/tags/${TAG}" >/dev/null 2>&1; then
  echo "Error: tag ${TAG} already exists on origin" >&2
  exit 1
fi

TAP_BRANCH="$(git -C "${TAP_DIR}" rev-parse --abbrev-ref HEAD)"
if [[ "${TAP_BRANCH}" != "main" ]]; then
  echo "Error: homebrew-tap must be on branch 'main' (currently '${TAP_BRANCH}')" >&2
  exit 1
fi
if [[ -n "$(git -C "${TAP_DIR}" status --porcelain)" ]]; then
  echo "Error: homebrew-tap working tree is not clean:" >&2
  git -C "${TAP_DIR}" status -sb >&2
  exit 1
fi

if [[ "${SKIP_TESTS}" -eq 0 ]]; then
  echo "==> [2/6] Running lint, Go race tests, UI self-test, and smoke suite"
  make lint test
  if [[ "${SKIP_SMOKE}" -eq 0 ]]; then
    ./scripts/smoke_e2e.sh
  fi
else
  echo "==> [2/6] Skipping test & smoke suite (--skip-tests)"
fi

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  echo "Preflight check passed for ${TAG}."
  exit 0
fi

echo "==> [3/6] Bumping version to ${VERSION}"
/usr/bin/python3 - "${VERSION}" <<'PY'
import pathlib, re, sys

ver = sys.argv[1]
targets = [
    (pathlib.Path("cmd/cagey/main.go"), r'(\bversion\s*=\s*")([0-9]+\.[0-9]+\.[0-9]+)(")'),
    (pathlib.Path("internal/mcpserver/mcpserver.go"), r'(\bdefaultServerVersion\s*=\s*")([0-9]+\.[0-9]+\.[0-9]+)(")'),
]
for path, pat in targets:
    src = path.read_text(encoding="utf-8")
    updated, count = re.subn(pat, rf"\g<1>{ver}\g<3>", src, count=1)
    if count != 1:
        raise SystemExit(f"Failed to update version in {path}")
    path.write_text(updated, encoding="utf-8")
PY

make build-go
GOT_VER="$(./bin/cagey --version | awk '{print $2}')"
if [[ "${GOT_VER}" != "${VERSION}" ]]; then
  echo "Error: './bin/cagey --version' reported '${GOT_VER}', expected '${VERSION}'" >&2
  exit 1
fi

COMMIT_TITLE="Release ${TAG}"
if [[ -n "${SUMMARY}" ]]; then
  COMMIT_TITLE="Release ${TAG}: ${SUMMARY}"
fi

notify_hw_key_if_headless() {
  local msg="$1"
  if [[ ! -t 2 ]] && command -v osascript >/dev/null 2>&1; then
    if [[ "$(git config --bool commit.gpgsign 2>/dev/null || echo false)" == "true" ]]; then
      osascript -e "display notification \"${msg}\" with title \"cagey release (${TAG})\"" >/dev/null 2>&1 || true
    fi
  fi
}

echo "==> [4/6] Committing, tagging ${TAG}, and pushing to origin"
if [[ "${COMMIT_ALL}" -eq 1 ]]; then
  git add -A
else
  git add cmd/cagey/main.go internal/mcpserver/mcpserver.go
fi
notify_hw_key_if_headless "Touch your hardware SSH key to sign commit, tag ${TAG}, and push"
if [[ -n "${NOTES_FILE}" ]]; then
  COMMIT_MSG_TMP="$(mktemp "${TMPDIR:-/tmp}/cagey-relmsg.XXXXXX")"
  trap 'rm -f "${COMMIT_MSG_TMP}"' EXIT
  {
    printf '%s\n\n' "${COMMIT_TITLE}"
    cat "${NOTES_FILE}"
  } > "${COMMIT_MSG_TMP}"
  git commit -F "${COMMIT_MSG_TMP}"
  rm -f "${COMMIT_MSG_TMP}"
else
  git commit -m "${COMMIT_TITLE}"
fi

notify_hw_key_if_headless "Touch hardware key (2/4): sign tag ${TAG}"
git tag -a "${TAG}" -m "${COMMIT_TITLE}"
notify_hw_key_if_headless "Touch hardware key (3/4): push cagey ${TAG}"
git push origin main "${TAG}"

if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  echo "==> Creating GitHub Release ${TAG}"
  if [[ -n "${NOTES_FILE}" ]]; then
    gh release create "${TAG}" --verify-tag --title "${COMMIT_TITLE}" --notes-file "${NOTES_FILE}"
  else
    gh release create "${TAG}" --verify-tag --title "${COMMIT_TITLE}" --generate-notes
  fi
fi

TARBALL_URL="https://github.com/bgeesaman/cagey/archive/refs/tags/${TAG}.tar.gz"
echo "==> [5/6] Computing SHA-256 for ${TARBALL_URL} and updating homebrew-tap"
TARBALL_TMP="$(mktemp "${TMPDIR:-/tmp}/cagey-tarball.XXXXXX")"
trap 'rm -f "${TARBALL_TMP}"' EXIT

FETCH_OK=0
for attempt in 1 2 3 4 5; do
  if curl -fsSL --retry 2 -o "${TARBALL_TMP}" "${TARBALL_URL}" && [[ -s "${TARBALL_TMP}" ]]; then
    FETCH_OK=1
    break
  fi
  sleep 2
done
if [[ "${FETCH_OK}" -ne 1 ]]; then
  echo "Error: failed to download ${TARBALL_URL}" >&2
  exit 1
fi

SHA256="$(shasum -a 256 "${TARBALL_TMP}" | awk '{print $1}')"
rm -f "${TARBALL_TMP}"
if [[ ! "${SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "Error: invalid sha256 '${SHA256}'" >&2
  exit 1
fi

git -C "${TAP_DIR}" pull --rebase origin main

/usr/bin/python3 - "${FORMULA_PATH}" "${TARBALL_URL}" "${SHA256}" <<'PY'
import pathlib, re, sys

formula_path = pathlib.Path(sys.argv[1])
url = sys.argv[2]
sha = sys.argv[3]
src = formula_path.read_text(encoding="utf-8")
src, c1 = re.subn(r'(\burl\s+")[^"]+(")', rf'\g<1>{url}\g<2>', src, count=1)
src, c2 = re.subn(r'(\bsha256\s+")[0-9a-fA-F]+(")', rf'\g<1>{sha}\g<2>', src, count=1)
if c1 != 1 or c2 != 1:
    raise SystemExit(f"Failed to update url/sha256 in {formula_path} (url={c1}, sha256={c2})")
formula_path.write_text(src, encoding="utf-8")
PY

git -C "${TAP_DIR}" add Formula/cagey.rb
notify_hw_key_if_headless "Touch hardware key (4/4): sign & push homebrew-tap (${VERSION})"
git -C "${TAP_DIR}" commit -m "cagey ${VERSION}"
git -C "${TAP_DIR}" push origin main

if [[ "${NO_BREW}" -eq 0 ]] && command -v brew >/dev/null 2>&1; then
  echo "==> [6/6] Upgrading local Homebrew package and scheduling daemon restart"
  BREW_PREFIX="$(brew --prefix)"
  for bin_name in cagey cagey-ui; do
    target="${BREW_PREFIX}/bin/${bin_name}"
    if [[ -f "${target}" && ! -L "${target}" ]]; then
      rm -f "${target}"
    fi
  done
  brew update >/dev/null || true
  if brew list --versions cagey >/dev/null 2>&1; then
    brew upgrade bgeesaman/tap/cagey || brew reinstall bgeesaman/tap/cagey
    brew link --overwrite cagey >/dev/null 2>&1 || true
  fi
  if [[ -x "${BREW_PREFIX}/bin/cagey" ]]; then
    (sleep 0.25 && "${BREW_PREFIX}/bin/cagey" daemon restart) >/dev/null 2>&1 </dev/null &
  fi
fi

echo "Released cagey ${TAG} (sha256=${SHA256}) and updated homebrew-tap."
