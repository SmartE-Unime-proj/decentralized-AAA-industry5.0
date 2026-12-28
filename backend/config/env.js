import dotenv from "dotenv";

dotenv.config();

export const PORT = process.env.PORT || 3000;

export const RPC = process.env.RPC;

export const PRIVATE_KEY = process.env.PRIVATE_KEY;

export const CONTRACT_ADDRESS = process.env.CONTRACT_ADDRESS;

export const NETWORK_INCIDENT_CONTRACT_ADDRESS = process.env.NETWORK_INCIDENT_CONTRACT_ADDRESS;

export const ADMIN_WALLET_ADDRESS = (
    process.env.ADMIN_WALLET_ADDRESS || ""
).toLowerCase();

export const MONGO_URI =
    process.env.MONGO_URI || "mongodb://localhost:27017/factory_db";

export const BATCH_SIZE =
    Number(process.env.BATCH_SIZE) || 10;

// RabbitMQ connection (Mohsen fix 3): use THEIR broker — host rabbitmq, port 5672,
// vhost /, no TLS, credentials from env. s4t.audit and the Keystone notifications
// are on the same broker. A full RABBITMQ_URL overrides the assembled one.
const RABBITMQ_HOST = process.env.RABBITMQ_HOST || "rabbitmq";
const RABBITMQ_PORT = process.env.RABBITMQ_PORT || "5672";
const RABBITMQ_USER = process.env.RABBITMQ_USER || "guest";
const RABBITMQ_PASSWORD = process.env.RABBITMQ_PASSWORD || "guest";
const RABBITMQ_VHOST = process.env.RABBITMQ_VHOST || "/";

// vhost "/" is the default: omit the path (a trailing "/" would mean the empty
// vhost). Any other vhost is appended url-encoded.
const vhostPath = RABBITMQ_VHOST === "/" ? "" : `/${encodeURIComponent(RABBITMQ_VHOST)}`;

export const RABBITMQ_URL =
    process.env.RABBITMQ_URL ||
    `amqp://${encodeURIComponent(RABBITMQ_USER)}:${encodeURIComponent(RABBITMQ_PASSWORD)}` +
    `@${RABBITMQ_HOST}:${RABBITMQ_PORT}${vhostPath}`;

// Shared admin token guarding privileged endpoints. The guard middleware reads
// process.env directly (so it also works if this module is unavailable), but we
// surface it here for visibility. Empty => guard disabled (local dev).
export const KEYSTONE_ADMIN_TOKEN = process.env.KEYSTONE_ADMIN_TOKEN || "";

// --- Automatic batching (item 3): close a batch every N ms OR every M events ---
export const BATCH_INTERVAL_MS = Number(process.env.BATCH_INTERVAL_MS) || 60000; // 60s
export const BATCH_MAX_SIZE = Number(process.env.BATCH_MAX_SIZE) || 100;         // 100 events

// --- item 2: s4t.audit queue ---
export const S4T_AUDIT_QUEUE = process.env.S4T_AUDIT_QUEUE || "s4t.audit";

// --- item 4: Keystone notifications ---
export const KEYSTONE_EXCHANGE = process.env.KEYSTONE_EXCHANGE || "keystone";
export const KEYSTONE_ROUTING_KEY = process.env.KEYSTONE_ROUTING_KEY || "notifications.info";

// Production flag — when set, the gateway refuses to start with empty security
// (no admin token / no network ACL) instead of running open (Mohsen fix 4).
export const DLT_PRODUCTION =
    process.env.DLT_PRODUCTION === "1" || process.env.NODE_ENV === "production";

// --- item 5: POST /api/authorization/keystone ---
// DLT_ENFORCE=0 => test mode: always reply "True" but log the real decision.
// Any other value (default) => reply the real decision.
export const DLT_ENFORCE = process.env.DLT_ENFORCE !== "0";

// Network ACL for the authz endpoint ("only our network may call item 5").
// Comma-separated IPv4 CIDRs / exact IPs. Empty => allow all (local dev) + warn.
export const AUTHZ_ALLOWED_CIDRS = (process.env.AUTHZ_ALLOWED_CIDRS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

// --- Multi-site (Mohsen): two Stack4Things sites, one gateway ---
// SITES is a JSON array; each entry is one site with its own RabbitMQ + Keystone:
//   [{ "site_id":"vm1",
//      "rabbitmq_url":"amqp://openstack:pass@10.198.0.3:5672",
//      "keystone_url":"http://10.198.0.3:5000/v3",
//      "keystone_user":"dlt-svc","keystone_password":"...","keystone_project":"service" }]
// If SITES is empty, we fall back to a single "default" site built from the legacy
// RABBITMQ_URL / KEYSTONE_AUTH_URL so local dev + the demo keep working.
export const SITES = (() => {
    let sites = [];
    try {
        sites = JSON.parse(process.env.SITES || "[]");
    } catch {
        console.warn("[env] SITES is not valid JSON — ignoring.");
        sites = [];
    }
    if (!Array.isArray(sites) || sites.length === 0) {
        return [{
            site_id: process.env.SITE_ID || "default",
            rabbitmq_url: RABBITMQ_URL,   // legacy single-broker URL (assembled above)
            keystone_url: process.env.KEYSTONE_AUTH_URL || "",
            keystone_user: process.env.KEYSTONE_SVC_USERNAME || "",
            keystone_password: process.env.KEYSTONE_SVC_PASSWORD || "",
            keystone_project: process.env.KEYSTONE_SVC_PROJECT || ""
        }];
    }
    return sites;
})();

// --- Keystone API (Mohsen fix 6): service account for dynamic role ID->name
// resolution (GET /v3/roles) and the reconcile source (GET /v3/role_assignments).
// All dormant until KEYSTONE_AUTH_URL is set.
export const KEYSTONE_AUTH_URL = process.env.KEYSTONE_AUTH_URL || "";
export const KEYSTONE_SVC_USERNAME = process.env.KEYSTONE_SVC_USERNAME || "";
export const KEYSTONE_SVC_PASSWORD = process.env.KEYSTONE_SVC_PASSWORD || "";
export const KEYSTONE_SVC_PROJECT = process.env.KEYSTONE_SVC_PROJECT || "";
export const KEYSTONE_SVC_USER_DOMAIN = process.env.KEYSTONE_SVC_USER_DOMAIN || "Default";
export const KEYSTONE_SVC_PROJECT_DOMAIN = process.env.KEYSTONE_SVC_PROJECT_DOMAIN || "Default";

// --- item 6: nightly reconcile ---
// Hour of day (0-23, server local time) to run the Keystone<->permits reconcile.
export const RECONCILE_HOUR = Number.isInteger(Number(process.env.RECONCILE_HOUR))
    ? Number(process.env.RECONCILE_HOUR)
    : 3;

// Optional JSON map of Keystone role IDs -> role names (admin_iot_project, ...).
// Keystone role_assignment notifications carry the role ID, not the name. If your
// deployment sends IDs, set this so permits resolve to the right action set.
// Example: KEYSTONE_ROLE_ID_MAP='{"<uuid>":"admin_iot_project"}'
export const KEYSTONE_ROLE_ID_MAP = (() => {
    try {
        return JSON.parse(process.env.KEYSTONE_ROLE_ID_MAP || "{}");
    } catch {
        console.warn("[env] KEYSTONE_ROLE_ID_MAP is not valid JSON — ignoring.");
        return {};
    }
})();

// --- item 7: role -> IoTronic/Twin action map, overridable WITHOUT code changes
// (Mohsen: "design the role map so new action names can be added without code
// changes"). JSON object of { "<roleName>": ["Action1", "Action2", ...] }. Each
// role listed here REPLACES that role's built-in action set (and a brand-new role
// name simply adds it); any action name that appears here automatically becomes a
// "known" action. So new roles (e.g. twin_operator variants) or new action names
// (e.g. TwinWritePrediction, once the professor confirms the role) are added by
// editing this env var and restarting — no code edit.
//   ROLE_ACTION_MAP='{"twin_operator":["TwinSetDesired","TwinClearDesired","TwinWritePrediction"]}'
export const ROLE_ACTION_MAP = (() => {
    try {
        const m = JSON.parse(process.env.ROLE_ACTION_MAP || "{}");
        if (m && typeof m === "object" && !Array.isArray(m)) return m;
        console.warn("[env] ROLE_ACTION_MAP must be a JSON object — ignoring.");
        return {};
    } catch {
        console.warn("[env] ROLE_ACTION_MAP is not valid JSON — ignoring.");
        return {};
    }
})();