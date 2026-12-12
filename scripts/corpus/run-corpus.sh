#!/usr/bin/env bash
#
# Runs the sast-xss container over every project in a corpus directory,
# one report per project. Used to evaluate the analyzer against real-world
# codebases (the research corpus), not part of the published package.
#
# Usage:
#   scripts/corpus/run-corpus.sh [corpus_dir] [results_dir]
#
# Defaults come from CORPUS_DIR/RESULTS_DIR, then from the paths below.
# Build the image first:
#   podman build -t sast-xss -f Containerfile .
#
# Set EXCLUDES_FILE to a manifest (see vendors.txt) to drop vendored
# libraries and test fixtures from the scan:
#   EXCLUDES_FILE=scripts/corpus/vendors.txt scripts/corpus/run-corpus.sh ...
#
# Deliberately NO `set -e`: the CLI exits 1 whenever it finds something,
# which is the expected outcome for most of the corpus. Aborting there
# would stop the sweep at the first vulnerable project.

CORPUS="${1:-${CORPUS_DIR:-$HOME/xss-analyze-container/xss-tests/corpus}}"
RESULTS="${2:-${RESULTS_DIR:-$HOME/xss-analyze-container/xss-tests/results}}"
IMAGE="${IMAGE:-sast-xss}"

if [ ! -d "$CORPUS" ]; then
  echo "Corpus directory not found: $CORPUS" >&2
  exit 2
fi

if ! podman image exists "$IMAGE"; then
  echo "Image '$IMAGE' not found. Build it first:" >&2
  echo "  podman build -t $IMAGE -f Containerfile ." >&2
  exit 2
fi

# The corpus is untrusted third-party code (some of it deliberately
# vulnerable), so the scan gets no network, no writable filesystem, and
# no capabilities. The target is mounted read-only and the report is
# redirected on the host side — nothing is written from inside the
# container, which is why the results dir is never mounted.
#
# Add ":Z" to the -v flag below on SELinux hosts (Fedora/RHEL).
RUNOPTS=(--rm --network=none --read-only --tmpfs /tmp
         --cap-drop=ALL --security-opt=no-new-privileges)

# Excluded paths are shadowed by an empty read-only bind mount, so the
# analyzer never walks them. `--tmpfs /scan/<path>` does NOT work here:
# podman applies the /scan bind mount afterwards and covers the shadow.
EMPTY_DIR=""
if [ -n "$EXCLUDES_FILE" ]; then
  if [ ! -f "$EXCLUDES_FILE" ]; then
    echo "Excludes manifest not found: $EXCLUDES_FILE" >&2
    exit 2
  fi
  EMPTY_DIR=$(mktemp -d)
  trap 'rmdir "$EMPTY_DIR" 2>/dev/null' EXIT
  echo "Excluding paths listed in $EXCLUDES_FILE"
fi

mkdir -p "$RESULTS"
: > "$RESULTS/run.log"

for proj in "$CORPUS"/*/; do
  name=$(basename "$proj")
  out="$RESULTS/$name"
  mkdir -p "$out"
  : > "$out/stderr.log"

  # Per-project shadow mounts from the manifest. A listed path that does
  # not exist is reported rather than silently ignored — a typo there
  # would quietly leave vendored code in the results.
  excludes=()
  n_excl=0
  if [ -n "$EMPTY_DIR" ]; then
    while read -r p rel; do
      case "$p" in ''|\#*) continue ;; esac
      [ "$p" = "$name" ] || continue
      if [ ! -d "$proj$rel" ]; then
        echo "  [WARN] $name: excluded path does not exist: $rel" >&2
        continue
      fi
      excludes+=(-v "$EMPTY_DIR":"/scan/$rel":ro)
      n_excl=$((n_excl + 1))
    done < "$EXCLUDES_FILE"
  fi

  if [ "$n_excl" -gt 0 ]; then
    echo "==> $name ($n_excl exclusoes)"
  else
    echo "==> $name"
  fi

  # Two passes: --json for aggregation (summarize.js), plain console for
  # the human-readable report with the per-file feed and code excerpts.
  start=$(date +%s)
  podman run "${RUNOPTS[@]}" -v "$proj":/scan:ro "${excludes[@]}" "$IMAGE" . --json \
    > "$out/report.json" 2>> "$out/stderr.log"
  json_exit=$?
  mid=$(date +%s)

  podman run "${RUNOPTS[@]}" -e NO_COLOR=1 -v "$proj":/scan:ro "${excludes[@]}" "$IMAGE" . \
    > "$out/report.txt" 2>> "$out/stderr.log"
  txt_exit=$?
  end=$(date +%s)

  # Exit code carries information the JSON does not: 0 = clean,
  # 1 = findings, 2 = bad path.
  printf '%-12s json_exit=%d (%ds)  txt_exit=%d (%ds)\n' \
    "$name" "$json_exit" "$((mid - start))" "$txt_exit" "$((end - mid))" \
    | tee -a "$RESULTS/run.log"
done

echo "--- done ---"
