#!/usr/bin/env bash
# Regenerates, or checks, everything that must agree with the code (BLD-4, BLD-5, CFG-1, DOC-1, BLD-13):
# manifest.json, docsource/reference/configuration.md, and the about.carest block of integration-manifest.json,
# which is also validated against Keyfactor's published schema. compatibility.json is checked against the project file.
# README.md is written by Keyfactor's doctool and docsource/configuration.md by hand; neither is touched here.
#
#   tools/generate-manifests.sh           write the files
#   tools/generate-manifests.sh check     fail if a file is stale or a check fails (CI does the same through the build)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

MODE="${1:-generate}"
case "$MODE" in generate|check) ;; *) echo "usage: $0 [generate|check]" >&2; exit 2 ;; esac

dotnet tool restore
dotnet build GCPCAS -c Release --nologo -p:AnycaManifest="$MODE"
