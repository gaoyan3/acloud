#!/usr/bin/env bash
# CI jobs are pinned to GitHub-hosted Ubuntu 24.04. All packages below and
# Playwright's Chromium dependencies are in the Ubuntu package archive.
set -euo pipefail
if [[ "${GITHUB_ACTIONS:-}" != true || "${RUNNER_OS:-}" != Linux ]]; then
  echo "This package configuration is for GitHub's Linux CI runner only." >&2
  exit 1
fi

ubuntu_sources=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s "$ubuntu_sources" ]]; then
  echo "Ubuntu runner package sources missing: $ubuntu_sources" >&2
  exit 1
fi

# Apply the same trusted sources to later apt calls, including Playwright's
# own install-deps invocation. No third-party package feed is required.
sudo tee /etc/apt/apt.conf.d/99-acloud-ubuntu-ci >/dev/null <<'APT'
Dir::Etc::sourcelist "/etc/apt/sources.list.d/ubuntu.sources";
Dir::Etc::sourceparts "-";
APT::Update::Error-Mode "any";
APT

sudo apt-get update
sudo apt-get install -y --no-install-recommends "$@"
