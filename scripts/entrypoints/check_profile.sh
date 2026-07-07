#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
PROFILE="${1:-${S2E_PROFILE:-default}}"
PROFILE_DIR="$ROOT_DIR/profiles/$PROFILE"
PROFILE_ENV="$PROFILE_DIR/profile.env"
PROFILE_LOCAL_ENV="$PROFILE_DIR/profile.local.env"
RUNTIME_ENV="$PROFILE_DIR/runtime.env"
RUNTIME_WRAPPER="$PROFILE_DIR/generated/runtime_overrides.env"
LUA_BIN="${S2E_LUA_BIN:-$ROOT_DIR/../../build/lua-5.4.6/src/lua}"

fail() {
  echo "[fail] $*" >&2
  exit 1
}

ok() {
  echo "[ok] $*"
}

[ -d "$PROFILE_DIR" ] || fail "profile directory not found: $PROFILE_DIR"
[ -f "$PROFILE_ENV" ] || fail "profile.env not found: $PROFILE_ENV"
[ -f "$RUNTIME_ENV" ] || fail "runtime.env not found: $RUNTIME_ENV"
[ -f "$RUNTIME_WRAPPER" ] || fail "generated/runtime_overrides.env not found: $RUNTIME_WRAPPER"

bash -n "$PROFILE_ENV"
ok "profile.env syntax"
if [ -f "$PROFILE_LOCAL_ENV" ]; then
  bash -n "$PROFILE_LOCAL_ENV"
  ok "profile.local.env syntax"
  if grep -E '^[[:space:]]*(export[[:space:]]+)?(S2E_C2_SCENARIO|S2E_C2_SCENARIO_FILE|S2E_C2_PROFILE_HOOKS|S2E_C2_EXTRA_HOOKS|S2E_C2_MAIN_RECV_RVA_|S2E_C2_MAIN_PKT_|S2E_C2_PARSER_CTX_RVA|S2E_C2_GATE_|S2E_C2_FORCE_GATE_|S2E_C2_FORCE_CTX_|S2E_C2_DISPATCHER_CMD_|S2E_C2_INST_SELFTEST|S2E_C2_BRANCH_SYMBOLIC_)' "$PROFILE_LOCAL_ENV"; then
    fail "profile.local.env contains reproducible replay/runtime knobs; move them to profile.env or runtime.env"
  fi
  ok "profile.local.env has no required replay/runtime knobs"
fi
bash -n "$RUNTIME_ENV"
ok "runtime.env syntax"
bash -n "$RUNTIME_WRAPPER"
ok "runtime_overrides.env syntax"

if ! grep -q "runtime.env" "$RUNTIME_WRAPPER"; then
  fail "runtime_overrides.env should source ../runtime.env"
fi
ok "runtime wrapper points at runtime.env"

set -a
# shellcheck disable=SC1090
. "$PROFILE_ENV"
if [ -f "$PROFILE_LOCAL_ENV" ]; then
  # shellcheck disable=SC1090
  . "$PROFILE_LOCAL_ENV"
fi
# shellcheck disable=SC1090
. "$RUNTIME_WRAPPER"
set +a

if [ -n "${S2E_C2_PROFILE_HOOKS:-}" ]; then
  hook_path="$S2E_C2_PROFILE_HOOKS"
  if [[ "$hook_path" != /* ]]; then
    hook_path="$ROOT_DIR/$hook_path"
  fi
  [ -f "$hook_path" ] || fail "profile hook file not found: $hook_path"
  "$LUA_BIN" -e "assert(loadfile('$hook_path'))"
  ok "profile hook loads: $S2E_C2_PROFILE_HOOKS"
else
  ok "no profile hook configured"
fi

if [ -n "${S2E_C2_SCENARIO_FILE:-}" ]; then
  scenario_path="$S2E_C2_SCENARIO_FILE"
  if [[ "$scenario_path" != /* ]]; then
    scenario_path="$ROOT_DIR/$scenario_path"
  fi
  [ -f "$scenario_path" ] || fail "scenario file not found: $scenario_path"
  "$LUA_BIN" -e "assert(loadfile('$scenario_path'))(); assert(C2_SCENARIOS ~= nil and C2_SCENARIOS['${S2E_C2_SCENARIO:-default}'] ~= nil)"
  ok "scenario loads: ${S2E_C2_SCENARIO:-default} from $S2E_C2_SCENARIO_FILE"
fi

if [ -n "${S2E_C2_SYMBOLIC_SITES_FILE:-}" ]; then
  symbolic_sites_path="$S2E_C2_SYMBOLIC_SITES_FILE"
  if [[ "$symbolic_sites_path" != /* ]]; then
    symbolic_sites_path="$ROOT_DIR/$symbolic_sites_path"
  fi
  [ -f "$symbolic_sites_path" ] || fail "symbolic-sites file not found: $symbolic_sites_path"
  "$LUA_BIN" -e "local sites=assert(loadfile('$symbolic_sites_path'))(); assert(type(sites)=='table')"
  ok "symbolic sites load: $S2E_C2_SYMBOLIC_SITES_FILE"
fi

"$LUA_BIN" -e "assert(loadfile('$ROOT_DIR/c2pid/targets/exe/exe_hooks.lua'))"
ok "generic exe hooks load"
"$LUA_BIN" -e "assert(loadfile('$ROOT_DIR/c2pid/core/config.lua'))"
ok "config.lua loads"
"$LUA_BIN" -e "assert(loadfile('$ROOT_DIR/c2pid/core/build_hooks.lua'))"
ok "build_hooks.lua loads"
"$LUA_BIN" -e "assert(loadfile('$ROOT_DIR/c2-hooks-pid.lua'))"
ok "top-level c2-hooks-pid.lua loads"

if rg -n "404150|405d80|401000|40497d|404989|404995|4049a4|0x423404|0x23404|0x14bc|hook_enter_sub_|hook_gate_" \
    "$ROOT_DIR/c2pid" "$ROOT_DIR/c2-hooks-pid.lua" "$ROOT_DIR/s2e-config.lua" "$ROOT_DIR/library.lua" >/tmp/c2pid_generic_leaks.$$; then
  cat /tmp/c2pid_generic_leaks.$$
  rm -f /tmp/c2pid_generic_leaks.$$
  fail "sample-specific rat_staged markers found in generic runtime files"
fi
rm -f /tmp/c2pid_generic_leaks.$$
ok "no rat_staged markers in generic runtime files"

printf '[summary] profile=%s target=%s module=%s runtime=%s hooks=%s\n' \
  "$PROFILE" \
  "${S2E_TARGET_FILE:-}" \
  "${S2E_TARGET_MODULE:-}" \
  "$RUNTIME_ENV" \
  "${S2E_C2_PROFILE_HOOKS:-}"
