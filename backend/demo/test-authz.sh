#!/usr/bin/env bash
#
# SMART-E DLT Gateway — authorization test matrix (Mohsen's requested cases).
#
# Proves the action-level policy check: /api/authorization/keystone reads
# iot_action + site_id + the board's project from the target and answers plain
# "True" only if the user's permit grants that action for that project and site.
#
# Covers, per Mohsen's email:
#   - one allowed + one refused action for each role
#     (admin_iot_project, manager_iot_project, user_iot, twin_operator)
#   - a user with no permit            -> False
#   - a wrong site                     -> False
#   - a role removed                   -> the next action is refused
#   - twin audit records (twin.*) are stored and anchored like board actions
#
#   bash backend/demo/test-authz.sh
#   DLT_ENFORCE=1 bash backend/demo/test-authz.sh   # (compose already enforces)
#
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
API="http://localhost:5000"
MONGO="smarte-mongo"
BACKEND="smarte-aaa"

B=$'\033[1m'; DIM=$'\033[2m'; R=$'\033[0m'
CY=$'\033[36m'; GR=$'\033[32m'; RD=$'\033[31m'
section(){ echo; echo "${B}${CY}━━━ $* ━━━${R}"; }
step(){ echo "${DIM}→ $*${R}"; }
pub(){ node "$SCRIPT_DIR/publish.mjs" "$@"; }
mq(){ docker exec "$MONGO" mongosh factory_db --quiet --eval "$1"; }

PASS=0; FAIL=0
RUN="azt$RANDOM"

# expect <site> <project> <action> <user> <True|False> "<label>"
expect(){
  local site="$1" proj="$2" act="$3" user="$4" want="$5" label="$6"
  local got
  got=$(curl -s -X POST "$API/api/authorization/keystone" \
        -d "site_id=$site&board_project=$proj&iot_action=$act&user_id=$user")
  if [ "$got" = "$want" ]; then
    echo "  ${GR}✓${R} $label  ${DIM}($act → $got)${R}"; PASS=$((PASS+1))
  else
    echo "  ${RD}✗${R} $label  ${DIM}($act → got '$got', expected '$want')${R}"; FAIL=$((FAIL+1))
  fi
}

assign(){ # user project role
  pub keystone identity.user.created "{\"target\":{\"id\":\"$1\"}}" >/dev/null
  sleep 0.4
  pub keystone identity.role_assignment.created "{\"user\":\"$1\",\"project\":\"$2\",\"role\":\"$3\"}" >/dev/null
  sleep 1.0
}

# =====================================================================
section "0 · stack up + role→action table (item 7)"
cd "$ROOT" || exit 1
docker compose up -d --build >/dev/null 2>&1
for i in $(seq 1 40); do [ "$(curl -s -o /dev/null -w '%{http_code}' $API/health 2>/dev/null)" = "200" ] && break; sleep 2; done
for i in $(seq 1 20); do docker compose logs $BACKEND 2>&1 | grep -q "consuming 'gateway.keystone" && break; sleep 2; done
step "effective role map (built-ins + any ROLE_ACTION_MAP override), live in the gateway:"
docker exec $BACKEND node --input-type=module -e "
import {knownRoles, actionsForRole, allActions} from './config/roleMap.js';
for (const r of knownRoles()) console.log('  '+r.padEnd(20)+' ('+actionsForRole(r).length+') → '+actionsForRole(r).join(', '));
console.log('  known action names: '+allActions().length);
" 2>/dev/null

# =====================================================================
section "1 · admin_iot_project — allowed + refused"
A="$RUN-admin"; AP="$RUN-adminproj"
assign "$A" "$AP" admin_iot_project
expect default "$AP" BoardDelete  "$A" True  "admin allowed: BoardDelete"
expect default "$AP" BogusAction  "$A" False "admin refused: unknown action"

section "2 · manager_iot_project — allowed + refused"
M="$RUN-mgr"; MP="$RUN-mgrproj"
assign "$M" "$MP" manager_iot_project
expect default "$MP" PluginStart "$M" True  "manager allowed: PluginStart"
expect default "$MP" BoardDelete "$M" False "manager refused: BoardDelete (board action)"

section "3 · user_iot — allowed + refused"
U="$RUN-user"; UP="$RUN-userproj"
assign "$U" "$UP" user_iot
expect default "$UP" PluginStatus "$U" True  "user_iot allowed: PluginStatus"
expect default "$UP" PluginInject "$U" False "user_iot refused: PluginInject"

section "4 · twin_operator — allowed twin + refused board"
T="$RUN-twin"; TP="$RUN-twinproj"
assign "$T" "$TP" twin_operator
expect default "$TP" TwinSetDesired "$T" True  "twin_operator allowed: TwinSetDesired"
expect default "$TP" BoardDelete    "$T" False "twin_operator refused: BoardDelete"

section "5 · user with NO permit"
expect default "$AP" PluginStatus "$RUN-ghost" False "no-permit user refused"

section "6 · wrong site"
# $A has an admin permit under site 'default'; the same action under another site must fail.
expect vm2 "$AP" BoardDelete "$A" False "wrong site refused (permit is site=default)"

section "7 · role removed → next action refused"
step "revoke admin role for $A"
pub keystone identity.role_assignment.deleted "{\"user\":\"$A\",\"project\":\"$AP\",\"role\":\"admin_iot_project\"}" >/dev/null
sleep 1.0
expect default "$AP" BoardDelete "$A" False "refused immediately after role removal"

section "8 · twin audit records stored + anchored (twin.*)"
step "publish twin.* audit records to s4t.audit (desired.set, desired.clear, prediction.write, twin.update)"
pub s4ttwin "$RUN-twinaudit" >/dev/null
sleep 2
stored=$(curl -s "$API/api/audit/all" | python3 -c "import sys,json,base64;rows=json.load(sys.stdin);print(sum(1 for r in rows if r.get('source')=='s4t.audit' and r.get('rawPayload') and '$RUN-twinaudit' in base64.b64decode(r['rawPayload']).decode('utf8','ignore')))" 2>/dev/null)
if [ "${stored:-0}" -ge 3 ]; then
  echo "  ${GR}✓${R} twin audit records stored for anchoring ${DIM}($stored)${R}"; PASS=$((PASS+1))
else
  echo "  ${RD}✗${R} twin audit records not stored"; FAIL=$((FAIL+1))
fi

# =====================================================================
section "result"
echo "  ${GR}PASS=$PASS${R}   ${RD}FAIL=$FAIL${R}"
[ "$FAIL" -eq 0 ] && { echo "  ${GR}all authorization cases pass${R}"; exit 0; } || { echo "  ${RD}some cases failed${R}"; exit 1; }
