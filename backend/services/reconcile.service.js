import { listPermits, issuePermit, revokePermit } from "./keystonePermit.service.js";
import { fetchRoleAssignmentsApi } from "./keystoneApi.service.js";
import { SITES } from "../config/env.js";

/*
 * Nightly reconcile   (spec item 6, multi-site)
 * ---------------------------------------------
 * "Every night, compare Keystone roles with your permits and fix any difference."
 * Done PER SITE: each site's Keystone role assignments are diffed against that
 * site's active permits, in both directions (revoke stale, issue missing).
 *
 * Immediate revocation on role removal is handled by the CADF handler; this is
 * the drift safety-net. Keystone assignments come from each site's service
 * account (keystoneApi); pure diff logic is testable with a provided snapshot.
 */

const keyOf = (userId, projectId, role) => `${userId}|${projectId}|${role}`;

/*
 * Reconcile ONE site against a snapshot of its ACTIVE role assignments.
 * assignments: [{ keystoneUserId, projectId, role }] (role already name-resolved)
 */
export const reconcileSite = async (siteId, assignments = []) => {
    const desired = new Map();
    for (const a of assignments) {
        if (!a?.keystoneUserId || !a?.projectId || !a?.role) continue;
        desired.set(keyOf(a.keystoneUserId, a.projectId, a.role), a);
    }

    const active = await listPermits({ siteId, status: "active" });
    const activeKeys = new Set(active.map((p) => keyOf(p.keystoneUserId, p.projectId, p.role)));

    let revoked = 0;
    let issued = 0;

    for (const p of active) {
        if (!desired.has(keyOf(p.keystoneUserId, p.projectId, p.role))) {
            await revokePermit({
                siteId,
                keystoneUserId: p.keystoneUserId,
                projectId: p.projectId,
                role: p.role,
                reason: "reconcile.not_in_keystone"
            });
            revoked++;
        }
    }

    for (const [k, a] of desired) {
        if (!activeKeys.has(k)) {
            try {
                await issuePermit({ siteId, keystoneUserId: a.keystoneUserId, projectId: a.projectId, role: a.role });
                issued++;
            } catch (err) {
                console.warn(`[reconcile:${siteId}] could not issue ${k}: ${err.message}`);
            }
        }
    }

    return { siteId, keystoneDesired: desired.size, activeBefore: active.length, revoked, issued };
};

/*
 * Run a reconcile. With a provided snapshot (tests/manual), entries are grouped
 * by their siteId and each site reconciled. Otherwise every configured site is
 * fetched from its Keystone and reconciled; sites with no API configured skip.
 */
export const runReconcile = async (providedAssignments = null) => {
    const results = [];

    if (Array.isArray(providedAssignments)) {
        const bySite = new Map();
        for (const a of providedAssignments) {
            if (!a?.siteId) continue;
            if (!bySite.has(a.siteId)) bySite.set(a.siteId, []);
            bySite.get(a.siteId).push(a);
        }
        for (const [siteId, list] of bySite) results.push(await reconcileSite(siteId, list));
        if (results.length === 0) return { skipped: true, reason: "no siteId in provided assignments" };
    } else {
        let anyFetched = false;
        for (const site of SITES) {
            const assignments = await fetchRoleAssignmentsApi(site.site_id);
            if (!assignments) continue; // API not configured for this site
            anyFetched = true;
            results.push(await reconcileSite(site.site_id, assignments));
        }
        if (!anyFetched) {
            console.warn("[reconcile] no site Keystone API configured — skipping (CADF revocation still active).");
            return { skipped: true };
        }
    }

    for (const r of results) {
        console.log(`[reconcile:${r.siteId}] desired=${r.keystoneDesired} revoked=${r.revoked} issued=${r.issued}`);
    }
    return { sites: results };
};
