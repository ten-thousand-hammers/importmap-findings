#!/usr/bin/env bash
# Emit one JSONL finding per vulnerable import-map pin.
#
# This script inspects exit codes itself -- an audit that fails is a finding,
# not a reason to abort -- so errexit must stay off, including when a caller
# exports it through SHELLOPTS.
set -uo pipefail
set +e

command_line="${IMPORTMAP_COMMAND:-bin/importmap}"
out="${FINDINGS_OUTPUT:-${RUNNER_TEMP:-/tmp}/findings/importmap.jsonl}"
report="${RUNNER_TEMP:-/tmp}/importmap-audit.txt"
mkdir -p "$(dirname "$out")"
: > "$out"

# shellcheck disable=SC2086
$command_line audit > "$report" 2>&1
code=$?
cat "$report"

finish() {
  {
    echo "count=$(grep -c '' "$out")"
    echo "completed=$1"
  } >> "${GITHUB_OUTPUT:-/dev/null}"
}

# A clean audit exits 0.
if [ "$code" -eq 0 ]; then
  finish true
  echo "No vulnerable pins."
  exit 0
fi

# A vulnerable audit exits 1 having printed a pipe-delimited table. Anything
# else means the command itself broke, which is a finding in its own right: an
# audit that cannot run is not the same as an audit that found nothing.
rows="$(grep '^| ' "$report" | grep -v '^| Package ')"
if [ -z "$rows" ]; then
  jq -cn --arg log "$(tail -30 "$report")" --arg code "$code" '{
    key: "scan/importmap",
    title: "Security scan: importmap audit could not complete",
    body: ("The import map audit exited \($code) without a report, so JavaScript pins are currently unchecked.\n\n```\n\($log)\n```")
  }' >> "$out"
  finish false
  echo "::warning::The import map audit did not complete; reporting the failure as a finding."
  exit 0
fi

# One issue per vulnerable pin: it is repinned once regardless of how many
# advisories name it. importmap-rails emits one row per advisory, so the rows
# are grouped by package -- emitting them as-is would produce duplicate keys.
printf '%s\n' "$rows" \
  | awk -F' *\\| *' '{ print $2 "\t" $3 "\t" $4 "\t" $5 }' \
  | jq -R -s -c '
      split("\n") | map(select(length > 0) | split("\t")
        | { name: .[0], severity: .[1], versions: .[2], vulnerability: .[3] })
      | group_by(.name)
      | .[]
      | {
          key: ("importmap/" + .[0].name),
          title: ("Security: JavaScript pin " + .[0].name
                  + " (" + ([ .[].severity ] | unique | join(", ")) + ")"),
          body: (
            "**Pin:** `" + .[0].name + "`  \n" +
            "**Severity:** " + ([ .[].severity ] | unique | join(", ")) + "\n\n" +
            "### Advisories\n\n" +
            (map("- " + .vulnerability + " — " + .severity
                 + ", affects `" + .versions + "`") | join("\n")) +
            "\n\nRepin with `bin/importmap pin " + .[0].name + "`."
          )
        }' >> "$out"

finish true
echo "$(grep -c '' "$out") vulnerable pin(s)."
