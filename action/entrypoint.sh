#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# entrypoint.sh — find the secrets used by the YAML files a PR changes, run
# keyspan blast-radius for each against the full DB, and post a
# masked-by-default markdown report as a PR comment and to the step summary.
#
# Everything from the PR is untrusted: file names, file contents, secret names.
#
# Env (set by action.yml):
#   KEYSPAN_BIN, KEYSPAN_DB, KEYSPAN_PATH, KEYSPAN_MIN_CONFIDENCE
#   KEYSPAN_SCAN_LOG (the output of the scan that filled KEYSPAN_DB)
#   KEYSPAN_NAME (the name KEYSPAN_DB's scan stored the repo under; node IDs
#   include it, so the scan of the changed files must use it too)
#   KEYSPAN_REVEAL_NAMES, KEYSPAN_INCLUDE_LOCATIONS
#   KEYSPAN_IS_PRIVATE (the repo is treated as public unless this is "true")
#   KEYSPAN_BASE_SHA, KEYSPAN_HEAD_SHA (default HEAD~1, HEAD)
#   GH_TOKEN, GITHUB_REPOSITORY, KEYSPAN_PR_NUMBER (comment is posted only
#   when all three are set), GITHUB_STEP_SUMMARY
set -euo pipefail

KEYSPAN_BIN="${KEYSPAN_BIN:-keyspan}"
KEYSPAN_DB="${KEYSPAN_DB:?KEYSPAN_DB is required}"
KEYSPAN_SCAN_LOG="${KEYSPAN_SCAN_LOG:?KEYSPAN_SCAN_LOG is required}"
KEYSPAN_PATH="${KEYSPAN_PATH:-.}"
KEYSPAN_NAME="${KEYSPAN_NAME:?KEYSPAN_NAME is required}"
KEYSPAN_MIN_CONFIDENCE="${KEYSPAN_MIN_CONFIDENCE:-0.50}"
reveal_names="${KEYSPAN_REVEAL_NAMES:-false}"
include_locations="${KEYSPAN_INCLUDE_LOCATIONS:-false}"
base="${KEYSPAN_BASE_SHA:-HEAD~1}"
head="${KEYSPAN_HEAD_SHA:-HEAD}"
marker="<!-- keyspan -->"

# shellcheck source=action/commands.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/commands.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work" 2> /dev/null || true; allow_commands' EXIT

# --- public-repo guard ----------------------------------------------------
# A blast-radius comment on a public PR can leak infra topology. Force masked
# output and warn (do not fail). Unknown visibility counts as public.
warning=""
if [ "${KEYSPAN_IS_PRIVATE:-}" != "true" ]; then
  if [ "$reveal_names" = "true" ] || [ "$include_locations" = "true" ]; then
    warning="> :warning: This is a **public repository**. Secret names and locations stay hidden despite \`reveal-names\` or \`include-locations\`, to avoid leaking infrastructure topology. Run keyspan locally or on a private mirror to see them."
  fi
  reveal_names="false"
  include_locations="false"
fi

# copy_changed_yaml copies the YAML files the PR adds or modifies under
# KEYSPAN_PATH into $1, keeping their paths relative to KEYSPAN_PATH. It skips
# symlinks, names with control characters and anything resolving outside. It
# sets incomplete when it skips a workflow of KEYSPAN_PATH, and terraform when a
# Terraform file there changed, was renamed or went away.
copy_changed_yaml() {
  local tree="$1" top root path real rel
  top="$(git rev-parse --show-toplevel)"
  root="$(realpath -e -- "$KEYSPAN_PATH")"
  git diff -z --name-only --no-renames "$base...$head" > "$work/changed"
  while IFS= read -r -d '' path; do
    if [[ "$path" == *.tf && "$top/$path" == "$root"/* ]]; then
      terraform="true"
    fi
  done < "$work/changed"
  git diff -z --name-only --diff-filter=d "$base...$head" > "$work/changed"
  while IFS= read -r -d '' path; do
    case "$path" in
      *.[yY][mM][lL] | *.[yY][aA][mM][lL]) ;;
      *) continue ;;
    esac
    if [[ "$path" == *[[:cntrl:]]* ]] || [ -L "$top/$path" ]; then
      if [[ "$top/$path" == "$root"/.github/workflows/* ]]; then
        incomplete="true"
        echo "keyspan: warning: a changed workflow is a symlink or has a control character in its name; not read" >&2
      fi
      continue
    fi
    real="$(realpath -e -- "$top/$path" 2>/dev/null)" || continue
    case "$real" in "$root"/*) ;; *) continue ;; esac
    [ -f "$real" ] || continue
    rel="${real#"$root"/}"
    mkdir -p -- "$tree/$(dirname -- "$rel")"
    cp -- "$real" "$tree/$rel"
  done < "$work/changed"
}

# render_secret prints the markdown section for one blast-radius JSON on stdin.
# Untrusted strings go inside a code span, with the characters that could end
# the span, a table cell or a line removed.
render_secret() {
  jq -r --arg reveal "$reveal_names" --arg locs "$include_locations" '
    def cell: (. // "" | tostring | gsub("[`|[:cntrl:]]"; "")) as $s
      | if $s == "" then "-" else "`" + $s + "`" end;
    def location: (.chain[-1].provenance.locations // [])[0]
      | if . == null then "-"
        elif .line > 0 then "\(.file):\(.line)" | cell
        else .file | cell end;
    def owners: [.owners[]?.name | cell] | if . == [] then "-" else join(", ") end;
    def cols: ["Consumer", "Band"]
      + (if $reveal == "true" then ["Name", "Owners"] else [] end)
      + (if $locs == "true" then ["Location"] else [] end);
    def row: [(.node.attrs.surface // "consumer"), (.band | ascii_upcase[0:1] + .[1:])]
      + (if $reveal == "true" then [(.node.name | cell), owners] else [] end)
      + (if $locs == "true" then [location] else [] end);
    def line: "| " + join(" | ") + " |";
    def environment: .start.attrs.environment // "" | if . == "" then "" else " (environment \(cell))" end;
    (if $reveal == "true" then "### Secret \(.start.name | cell)" + environment else "### secret (masked)" end)
      + " — \(.consumers | length) consumer(s)",
    "",
    (cols | line),
    (cols | map("---") | line),
    (.consumers[] | row | line),
    ""'
}

# --- secrets in the changed files ------------------------------------------
# Scan only the changed files to learn which secrets they use, then query each
# by ID against the full DB so correlations with unchanged files still count.
incomplete="" # set when the report would not show every use of a secret
terraform=""  # set when the PR changes Terraform, which the report leaves out
mkdir "$work/tree"
copy_changed_yaml "$work/tree"
"$KEYSPAN_BIN" --db "$work/touched.db" scan --name "$KEYSPAN_NAME" "$work/tree" > /dev/null 2> "$work/scan.log"
# The report must not look complete when it is not. A changed workflow can hide
# what it uses: every warning about one counts, unlike those about manifests, as
# Helm templates are often not YAML. The full scan can stop at its limit and miss
# other consumers.
if grep -q 'warning: "\.github/workflows' "$work/scan.log" ||
  grep -q 'the rest are ignored' "$KEYSPAN_SCAN_LOG"; then
  incomplete="true"
fi
ids="$("$KEYSPAN_BIN" --db "$work/touched.db" list --format json | jq -r '.[].id')"
# A Terraform file that the full scan skipped can hold readers of these secrets.
if [ -n "$ids" ] && grep -q 'warning: ".*\.tf": ' "$KEYSPAN_SCAN_LOG"; then
  incomplete="true"
fi

loc_flag=()
if [ "$include_locations" = "true" ]; then
  loc_flag=(--include-locations)
fi

# GitHub refuses a comment over 65,536 characters; the rest is for the text
# around the sections.
max_sections=60000
sections=""
consumers=""
left="$(wc -w <<< "$ids")"
for id in $ids; do
  rc=0
  json="$("$KEYSPAN_BIN" --db "$KEYSPAN_DB" --min-confidence "$KEYSPAN_MIN_CONFIDENCE" \
    blast-radius "id:$id" --format json "${loc_flag[@]}")" || rc=$?
  if [ "$rc" -eq 3 ]; then
    left=$((left - 1))
    incomplete="true" # the full scan, which reads the same files, left it out
    continue
  elif [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
  section="$(printf '%s' "$json" | render_secret)"$'\n\n'
  if [ $((${#sections} + ${#section})) -gt "$max_sections" ]; then
    sections+="_$left more secret(s) are not shown, as the report is too long. Run keyspan locally to see them._"$'\n\n'
    break
  fi
  left=$((left - 1))
  sections+="$section"
  consumers+="$(printf '%s' "$json" | jq -r '.consumers[].node.id')"$'\n'
done
total="$(printf '%s' "$consumers" | sort -u | sed '/^$/d' | wc -l | tr -d ' ')"

# --- markdown assembly ----------------------------------------------------
md="$marker"$'\n'"## keyspan — secret blast radius"$'\n\n'
if [ -n "${KEYSPAN_HEAD_SHA:-}" ]; then
  md+="Report for ${KEYSPAN_HEAD_SHA:0:12}"$'\n\n'
fi
if [ -n "$warning" ]; then
  md+="$warning"$'\n\n'
fi
if [ -n "$incomplete" ]; then
  md+="> :warning: **This report is incomplete**: keyspan could not see every use of a secret. The warnings in the log of this job say why."$'\n\n'
fi
if [ -n "$terraform" ]; then
  md+="> :information_source: This pull request changes Terraform files. The report covers only the secrets used by the YAML files it changes."$'\n\n'
fi
if [ -z "$sections$incomplete$terraform" ]; then
  md+="No secret surfaces touched by this PR diff. :white_check_mark:"$'\n'
elif [ -n "$sections" ]; then
  md+="$sections"
  md+="_Total consumers across touched secrets: ${total}_"$'\n'
fi

printf '%s\n' "$md"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  printf '%s\n' "$md" >> "$GITHUB_STEP_SUMMARY"
fi

# --- post to GitHub ---------------------------------------------------------
# post_comment updates this action's earlier comment on the PR, or creates one
# when the PR touches a secret surface. The report goes through a file, as an
# argument has a size limit.
post_comment() {
  local endpoint="repos/$GITHUB_REPOSITORY/issues/$KEYSPAN_PR_NUMBER/comments" ids
  printf '%s' "$md" > "$work/comment.md"
  ids="$(gh api --paginate "$endpoint" --jq ".[] | select(.user.login == \"github-actions[bot]\" and (.body | startswith(\"$marker\"))) | .id")" || return 1
  if [ -n "$ids" ]; then
    gh api --method PATCH "repos/$GITHUB_REPOSITORY/issues/comments/${ids%%$'\n'*}" -F body="@$work/comment.md" > /dev/null
  elif [ -n "$sections$incomplete" ]; then
    gh api --method POST "$endpoint" -F body="@$work/comment.md" > /dev/null
  fi
}

if [ -z "${GH_TOKEN:-}" ] || [ -z "${GITHUB_REPOSITORY:-}" ] || [ -z "${KEYSPAN_PR_NUMBER:-}" ]; then
  echo "keyspan: GH_TOKEN, GITHUB_REPOSITORY or KEYSPAN_PR_NUMBER missing; not posting a comment" >&2
  exit 0
fi
if ! post_comment; then
  allow_commands
  echo "::warning::keyspan could not post the PR comment; the error is above. Pull requests from forks get a read-only token. The report is in the job summary."
fi
