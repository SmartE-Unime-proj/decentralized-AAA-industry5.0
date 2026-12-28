import { effectiveRuleset, rulesetHash } from "../config/roleMap.js";
import { createPolicyRulesetEvent } from "./audit.service.js";
import { SITES } from "../config/env.js";

/*
 * Anchor the authorization RULESET so the policy in force is provable on-chain
 * (Mansur's accountability point).
 *
 * Called once at startup. For each site this node serves it emits a deterministic
 * snapshot { kind, site_id, ruleset_hash, roles } into the audit pipeline. The leaf
 * is sha256 of that snapshot, which has NO timestamp, so:
 *   - same ruleset on restart        -> same leaf -> deduped (INSERT OR IGNORE),
 *   - ruleset changed (env edit etc.) -> new leaf -> one new record, carried by the
 *     normal Merkle batch -> root -> Sepolia anchoring (no separate transaction),
 *   - divergent sites                 -> different anchored hashes (visible).
 *
 * Never throws into startup — accountability logging must not stop the gateway.
 */
export const anchorRulesetSnapshot = async () => {
    try {
        const roles = effectiveRuleset();
        const hash = rulesetHash();

        for (const site of SITES) {
            const siteId = site.site_id;

            // Deterministic: fixed key order + canonical (sorted) roles, no timestamp.
            const snapshot = {
                kind: "policy.ruleset",
                site_id: siteId,
                ruleset_hash: hash,
                roles
            };
            const rawBuffer = Buffer.from(JSON.stringify(snapshot), "utf8");

            const { inserted } = await createPolicyRulesetEvent({ siteId, rawBuffer });

            console.log(
                `[policy] ruleset ${hash.slice(0, 12)}… site=${siteId} ` +
                (inserted
                    ? "recorded — will be anchored in the next batch"
                    : "unchanged (already anchored) — skipped")
            );
        }
    } catch (err) {
        console.error(`[policy] could not record ruleset snapshot: ${err.message}`);
    }
};
