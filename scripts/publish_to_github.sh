#!/usr/bin/env bash
# one-shot publish: init (if needed), commit, create remote repo, push.
# requires `gh` authenticated locally — run `gh auth login` once before this.
# does NOT run inside this sandbox: gh needs your own github session.
set -euo pipefail

REPO_NAME="${1:-agent-redteam-kit}"
VISIBILITY="${2:-private}"   # private | public

if ! command -v gh >/dev/null 2>&1; then
  echo "gh not found — install from https://cli.github.com/ then re-run" >&2
  exit 1
fi

if ! gh auth status >/dev/null 2>&1; then
  echo "not logged in. run: gh auth login" >&2
  exit 1
fi

if [ ! -d .git ]; then
  git init -q
  git add -A
  git commit -q -m "initial commit"
fi

gh repo create "$REPO_NAME" --"$VISIBILITY" --source=. --remote=origin --push
echo "pushed to: $(gh repo view --json url -q .url)"
