#!/usr/bin/env bash
# AI review of a pull request (REVIEW.md, "When an AI reviews").
#
#   scripts/claude-review.sh shallow <PR>    should it get a full review?
#   scripts/claude-review.sh full <PR>       the full review
#   scripts/claude-review.sh <mode> <PR> <base> <head>
#                                            an earlier state of the PR
#
# Prints the review on stdout and the cost on stderr. Writes nothing to GitHub.
# Each run counts against the allowance of the Claude login it runs with.
#
# A PR is untrusted input, so the reviewer
#   - takes its rules and instructions from main, never from the PR
#   - can only read: no shell, no file changes, no code of the PR is run
#   - reads the web from the hosts in WEB_HOSTS only (full review)
#   - stops at the cost limit
#
# REVIEW_RULES_REF names another source than main for the rules, to try a change
# to them.
set -euo pipefail

REMOTE=origin
RULES_REF=${REVIEW_RULES_REF:-$REMOTE/main}
PROMPT_DIR=.github/claude-review
RULE_FILES=(REVIEW.md CLAUDE.md CONTRIBUTING.md)
WEB_HOSTS=(raw.githubusercontent.com www.rfc-editor.org datatracker.ietf.org)

usage() { sed -n '4,7s/^# \{0,1\}//p' "$0" >&2; exit 2; }

[ $# -eq 2 ] || [ $# -eq 4 ] || usage
mode=$1 pr=$2
[[ $pr =~ ^[0-9]+$ ]] || usage
tools=Read,Grep,Glob
allowed=()
case $mode in
shallow) model=sonnet effort=medium max_usd=0.50 max_secs=300
         first_line='^\*\*Full review: (recommended|not needed)\*\*' ;;
full)    model=opus effort=high max_usd=2.00 max_secs=1500
         first_line='^\*\*Result: ([0-9]+ findings?|no findings)\*\*'
         tools+=,WebFetch
         for h in "${WEB_HOSTS[@]}"; do allowed+=("WebFetch(domain:$h)"); done ;;
*)       usage ;;
esac

cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
git fetch -q "$REMOTE" main
if [ $# -eq 4 ]; then
    base=$3 head=$4
    about="An earlier state of PR $pr. Its description is left out: it describes the current one."
else
    git fetch -q "$REMOTE" "pull/$pr/head"
    base=$REMOTE/main head=$(git rev-parse FETCH_HEAD)
    about=$(gh pr view "$pr" --json title,body --jq '.title + "\n\n" + .body')
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/claude-review.XXXXXX")
mkdir "$work/rules" "$work/pr"
for f in "${RULE_FILES[@]}"; do
    git show "$RULES_REF:$f" > "$work/rules/$f"
done
prompt=$(git show "$RULES_REF:$PROMPT_DIR/$mode.md")
git diff "$base...$head" > "$work/pr.diff"
[ -s "$work/pr.diff" ] || { echo "no changes in $base...$head" >&2; exit 1; }
printf '%s\n' "$about" > "$work/pr.txt"

# The PR's files, for reading. Symbolic links become plain files, so that none
# leads out of the directory, and files Claude Code would take as instructions
# are renamed.
GIT_INDEX_FILE=$work/index git -c core.symlinks=false \
    --work-tree="$work/pr" checkout -q "$head" -- .
find "$work/pr" -depth \( -iname 'CLAUDE*.md' -o -iname 'AGENTS*.md' \
    -o -name '.claude*' -o -name '.mcp.json' \) -exec mv {} {}.under-review \;

cd "$work"
# The session variables are unset so that it also starts from within Claude Code.
if ! env -u GH_TOKEN -u GITHUB_TOKEN -u CLAUDECODE -u CLAUDE_CODE_ENTRYPOINT \
        -u CLAUDE_CODE_SSE_PORT timeout "$max_secs" \
        claude -p --model "$model" --effort "$effort" \
        --max-budget-usd "$max_usd" --tools "$tools" \
        ${allowed[@]+--allowedTools "${allowed[@]}"} \
        --setting-sources project --strict-mcp-config --no-session-persistence \
        --output-format json <<< "$prompt" > "$work/result.json"; then
    echo "the review did not finish (limits: \$$max_usd, $max_secs s): $work" >&2
    exit 1
fi
last='if type == "array" then .[-1] else . end'
jq -r "$last | \"cost: \$\(.total_cost_usd), \(.duration_ms / 1000 | floor) s\"" \
    result.json >&2
jq -r "$last | .result // empty" result.json > review.md
if ! grep -qE "$first_line" review.md; then
    echo "no review in the expected form: $work/result.json" >&2
    exit 1
fi
cat review.md
