# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
#
# commands.sh — source it to keep the runner from taking what a script prints as
# commands. File and secret names come from the pull request, and the runner runs
# "##[command]" anywhere in a line, on stdout and stderr. It takes no command
# until it reads the token, which must stay unknown to the pull request.

exec 2>&1 # one stream, so that no line gets ahead of the token or behind it
commands_token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
echo "::stop-commands::$commands_token"

# allow_commands ends that. Print nothing from the pull request after it.
allow_commands() {
  if [ -n "$commands_token" ]; then
    printf '\n::%s::\n' "$commands_token" # the last line may have no end
  fi
  commands_token=""
}
trap allow_commands EXIT
trap 'exit 143' TERM HUP INT # waits for what still prints, as EXIT alone does not
