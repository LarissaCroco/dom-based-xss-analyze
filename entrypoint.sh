#!/bin/sh
# Wraps the CLI so it can be driven entirely from a GUI (Podman Desktop):
# set the OUTPUT_FILE environment variable + mount a volume that contains
# it, and the report is written there instead of stdout. Without
# OUTPUT_FILE, behaves exactly like `node dist/cli.js` (normal CLI use).
set -e

if [ -n "$OUTPUT_FILE" ]; then
  mkdir -p "$(dirname "$OUTPUT_FILE")"
  node /app/dist/cli.js "$@" > "$OUTPUT_FILE"
  echo "Report written to $OUTPUT_FILE"
else
  exec node /app/dist/cli.js "$@"
fi
