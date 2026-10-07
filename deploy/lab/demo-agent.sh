#!/usr/bin/env bash
# Runs the demo agent: an instrumented agent runtime and tool gateway that
# together produce one chain. Prints the ids of what it recorded and saves
# them in run.env, so the next command can use $tool_call_event and the rest.
#
#   ./demo-agent.sh                      one run with one tool call
#   ./demo-agent.sh --deny               policy denies the tool call
#   ./demo-agent.sh --tools 2            two tool calls: two branches
#   ./demo-agent.sh --agent-id <id>      another run by an agent already registered
#   ./demo-agent.sh --repeat 50          many runs
#   ./demo-agent.sh --integration <name> the tool calls go to this system (default salesforce)
#   ./demo-agent.sh --tool <name>        the agent calls this tool (default crm.update)
#   ./demo-agent.sh --vendor echo        the mock system of record logs the change and keeps the request id
#   ./demo-agent.sh --vendor silent      it logs the change with only who and when
#   ./demo-agent.sh --vendor silent --competing 5   five other runs by the same agent first
. "$(dirname "$0")/lib.sh"

if [ ! -f "$LAB_ENV_OUT" ]; then
  fail "the lab is not seeded. Run seed.sh first."
  exit 1
fi
# shellcheck disable=SC1090
. "$LAB_ENV_OUT"

out="$("$LAB_BIN/audit-sample" agent "$@")" || { printf '%s\n' "$out"; exit 1; }
printf '%s\n' "$out"
printf '%s\n' "$out" > "$LAB_DIR/run.env"
say "saved in run.env; load it with: source run.env"
