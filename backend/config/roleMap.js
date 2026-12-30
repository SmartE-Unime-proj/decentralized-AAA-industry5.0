/*
 * Keystone role  →  IoTronic / Twin action mapping   (spec item 7)
 * ----------------------------------------------------------------
 * Real action names, confirmed by Mohsen (Stack4Things side):
 *   Plugin : PluginInject, PluginStart, PluginStop, PluginCall, PluginRemove,
 *            PluginReboot, PluginStatus
 *   Service: ServiceEnable, ServiceDisable, ServiceRestore
 *   Device : DeviceReboot, DeviceRestartLR, DevicePing, DeviceEcho
 *   Board  : BoardUpdate, BoardDelete
 *   Twin   : TwinSetDesired, TwinClearDesired        (digital-twin actions)
 *
 * IoTronic never sends start/stop/call/status — it sends PluginStart/Stop/Call/Status.
 *
 * Roles (built-in defaults):
 *   admin_iot_project    = all 15 IoTronic board actions
 *   manager_iot_project  = all plugin + all service actions + DeviceReboot
 *   user_iot             = PluginStart, PluginStop, PluginCall, PluginStatus
 *   twin_operator        = TwinSetDesired, TwinClearDesired  (no board actions)
 *                          — used by Mansur's smart-glasses client.
 *
 * ── Extensible without code changes (Mohsen's request) ──────────────────────
 * The env var ROLE_ACTION_MAP (JSON `{ "<role>": ["Action", ...] }`) overrides or
 * extends this table at startup: a listed role REPLACES its built-in action set, a
 * new role name is added, and any action name that appears there automatically
 * becomes a "known" action. So new action names (e.g. TwinWritePrediction) or new
 * roles are added by editing that env var and restarting — no edit to this file.
 */
import crypto from "crypto";
import { ROLE_ACTION_MAP } from "./env.js";

export const IOT_ACTION_GROUPS = {
    plugin:  ["PluginInject", "PluginStart", "PluginStop", "PluginCall", "PluginRemove", "PluginReboot", "PluginStatus"],
    service: ["ServiceEnable", "ServiceDisable", "ServiceRestore"],
    device:  ["DeviceReboot", "DeviceRestartLR", "DevicePing", "DeviceEcho"],
    board:   ["BoardUpdate", "BoardDelete"],
    twin:    ["TwinSetDesired", "TwinClearDesired"]
};

const dedupe = (arr) => [...new Set(arr)];

// Built-in action set per role (explicit — clearer than group math for the mixed
// cases). The env ROLE_ACTION_MAP is layered on top of this at module load.
const BUILTIN_ROLE_ACTIONS = {
    admin_iot_project: dedupe([
        ...IOT_ACTION_GROUPS.plugin,
        ...IOT_ACTION_GROUPS.service,
        ...IOT_ACTION_GROUPS.device,
        ...IOT_ACTION_GROUPS.board
    ]),
    manager_iot_project: dedupe([
        ...IOT_ACTION_GROUPS.plugin,
        ...IOT_ACTION_GROUPS.service,
        "DeviceReboot"
    ]),
    user_iot: ["PluginStart", "PluginStop", "PluginCall", "PluginStatus"],
    twin_operator: [...IOT_ACTION_GROUPS.twin]
};

// Effective map = built-ins with the env override merged on top. For each role the
// env lists, its action array replaces the built-in one (a sanitised string array);
// new roles are added. Invalid entries are ignored with a warning.
const ROLE_ACTIONS = (() => {
    const eff = { ...BUILTIN_ROLE_ACTIONS };
    for (const [role, actions] of Object.entries(ROLE_ACTION_MAP || {})) {
        if (Array.isArray(actions)) {
            eff[role] = dedupe(actions.filter((a) => typeof a === "string" && a.trim()));
        } else {
            console.warn(`[roleMap] ROLE_ACTION_MAP["${role}"] is not an array — ignoring.`);
        }
    }
    return eff;
})();

// Every action name the gateway knows about = the built-in groups PLUS every action
// that appears in the effective role map (so env-added names count as known).
export const allActions = () =>
    dedupe([
        ...Object.values(IOT_ACTION_GROUPS).flat(),
        ...Object.values(ROLE_ACTIONS).flat()
    ]);

// The action names granted by a role, or [] for an unknown role.
export const actionsForRole = (role) => {
    const actions = ROLE_ACTIONS[role];
    return actions ? [...actions] : [];
};

// Union of actions granted by a set of roles (a user may hold several).
export const actionsForRoles = (roles = []) =>
    dedupe((roles || []).flatMap((r) => actionsForRole(r)));

export const knownRoles = () => Object.keys(ROLE_ACTIONS);

export const isKnownRole = (role) => Object.prototype.hasOwnProperty.call(ROLE_ACTIONS, role);

// The effective role->action map in a CANONICAL form (role names sorted, each
// action list sorted) so its JSON serialization is deterministic — the same
// ruleset always hashes to the same value, across restarts and across nodes.
export const effectiveRuleset = () => {
    const roles = {};
    for (const role of Object.keys(ROLE_ACTIONS).sort()) {
        roles[role] = [...ROLE_ACTIONS[role]].sort();
    }
    return roles;
};

// sha256 of the canonical ruleset. A given set of role->action rules always
// produces this same hash; it changes only when the rules themselves change.
export const rulesetHash = () =>
    crypto.createHash("sha256").update(JSON.stringify(effectiveRuleset())).digest("hex");
