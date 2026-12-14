import { SITES } from "../config/env.js";

/*
 * Keystone API client — PER SITE (Mohsen: two sites, one service account each).
 * ---------------------------------------------------------------------------
 * For each site, uses that site's Keystone URL + service account to:
 *   - resolve role ID -> name via GET /v3/roles (IDs differ per install), and
 *   - provide the reconcile source via GET /v3/role_assignments.
 *
 * Dormant per-site until that site's keystone_url + service creds are set, so the
 * gateway runs the same locally. Untested against a live Keystone yet (needs the
 * service accounts); follows standard Keystone v3 password auth + API shapes.
 */

const ROLE_TTL_MS = 10 * 60 * 1000;
const state = new Map(); // site_id -> { token, tokenExpiresAt, roleMap, roleMapAt }

const siteCfg = (siteId) => SITES.find((s) => s.site_id === siteId);

const isConfigured = (site) =>
    Boolean(site && site.keystone_url && site.keystone_user && site.keystone_password && site.keystone_project);

export const isKeystoneApiConfigured = (siteId) => isConfigured(siteCfg(siteId));

const st = (siteId) => {
    if (!state.has(siteId)) state.set(siteId, { token: null, tokenExpiresAt: 0, roleMap: null, roleMapAt: 0 });
    return state.get(siteId);
};

const base = (site) => site.keystone_url.replace(/\/+$/, "");

const getToken = async (site) => {
    const s = st(site.site_id);
    if (s.token && Date.now() < s.tokenExpiresAt - 30000) return s.token;

    const body = {
        auth: {
            identity: {
                methods: ["password"],
                password: {
                    user: {
                        name: site.keystone_user,
                        domain: { name: site.keystone_user_domain || "Default" },
                        password: site.keystone_password
                    }
                }
            },
            scope: {
                project: {
                    name: site.keystone_project,
                    domain: { name: site.keystone_project_domain || "Default" }
                }
            }
        }
    };

    const res = await fetch(`${base(site)}/auth/tokens`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body)
    });
    if (!res.ok) throw new Error(`Keystone auth failed (${site.site_id}): ${res.status}`);

    s.token = res.headers.get("X-Subject-Token");
    const data = await res.json().catch(() => ({}));
    s.tokenExpiresAt = data?.token?.expires_at ? Date.parse(data.token.expires_at) : Date.now() + 30 * 60 * 1000;
    return s.token;
};

const apiGet = async (site, path) => {
    const token = await getToken(site);
    const res = await fetch(`${base(site)}${path}`, { headers: { "X-Auth-Token": token } });
    if (!res.ok) throw new Error(`Keystone GET ${path} failed (${site.site_id}): ${res.status}`);
    return res.json();
};

// role ID -> name map for a site (cached), from GET /v3/roles.
export const getRoleIdNameMap = async (siteId) => {
    const site = siteCfg(siteId);
    if (!isConfigured(site)) return {};
    const s = st(siteId);
    if (s.roleMap && Date.now() - s.roleMapAt < ROLE_TTL_MS) return s.roleMap;
    const data = await apiGet(site, "/roles");
    s.roleMap = Object.fromEntries((data.roles || []).map((r) => [r.id, r.name]));
    s.roleMapAt = Date.now();
    return s.roleMap;
};

// Resolve one role ID to its name for a site, or null.
export const resolveRoleNameApi = async (siteId, roleId) => {
    if (!isKeystoneApiConfigured(siteId)) return null;
    try {
        const map = await getRoleIdNameMap(siteId);
        return map[roleId] || null;
    } catch (err) {
        console.warn(`[keystoneApi:${siteId}] role resolve failed: ${err.message}`);
        return null;
    }
};

// Current role assignments for a site as [{ siteId, keystoneUserId, projectId, role }].
// Returns null if that site's Keystone API is not configured.
export const fetchRoleAssignmentsApi = async (siteId) => {
    const site = siteCfg(siteId);
    if (!isConfigured(site)) return null;
    const [assignmentsData, map] = await Promise.all([
        apiGet(site, "/role_assignments"),
        getRoleIdNameMap(siteId)
    ]);
    const out = [];
    for (const a of assignmentsData.role_assignments || []) {
        const keystoneUserId = a.user?.id;
        const projectId = a.scope?.project?.id;
        const roleName = map[a.role?.id];
        if (keystoneUserId && projectId && roleName) {
            out.push({ siteId, keystoneUserId, projectId, role: roleName });
        }
    }
    return out;
};
