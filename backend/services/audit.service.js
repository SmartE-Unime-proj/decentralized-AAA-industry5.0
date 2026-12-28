import crypto from "crypto";
import { getDB } from "../database/sqlite.js";


const sha256Hex = (buf) =>
    crypto.createHash("sha256").update(buf).digest("hex");


/*
 * item 2: ingest one raw message from the s4t.audit queue.
 * - The message bytes are stored EXACTLY as they arrive (base64), never rebuilt.
 * - The Merkle leaf is sha256(raw bytes).
 * - Idempotent: INSERT OR IGNORE on the UNIQUE leafHash means the same message
 *   twice yields one event, not two.
 * Returns { inserted, leafHash }.
 */
const ingestRawAuditEvent = async (rawBuffer, siteId = null) => {
    const db = getDB();

    const leafHash = sha256Hex(rawBuffer);  // dedup/record key = sha256(raw bytes)
    const rawB64 = Buffer.from(rawBuffer).toString("base64");
    const timestamp = new Date().toISOString();

    const result = await db.run(
        `
        INSERT OR IGNORE INTO events
            (rawPayload, leafHash, source, timestamp, status, site_id)
        VALUES
            (?, ?, 's4t.audit', ?, 'PENDING', ?)
        `,
        [rawB64, leafHash, timestamp, siteId]
    );

    return { inserted: result.changes > 0, leafHash };
};


/*
 * item 4: record a Keystone login (identity.authenticate) as an audit event.
 * Stored structured (so it is still anchored via batching), and made idempotent
 * by deriving the leaf from the raw notification bytes.
 * Returns { inserted, leafHash }.
 */
const createAuthenticateEvent = async ({ userId, outcome, rawBuffer, siteId = null }) => {
    const db = getDB();

    const leafHash = rawBuffer ? sha256Hex(rawBuffer) : null;
    const rawB64 = rawBuffer ? Buffer.from(rawBuffer).toString("base64") : null;
    const timestamp = new Date().toISOString();

    const result = await db.run(
        `
        INSERT OR IGNORE INTO events
            (operatorDid, action, timestamp, status, source, rawPayload, leafHash, site_id)
        VALUES
            (?, ?, ?, 'PENDING', 'keystone.authenticate', ?, ?, ?)
        `,
        [
            userId || null,
            `authenticate.${outcome || "unknown"}`,
            timestamp,
            rawB64,
            leafHash,
            siteId
        ]
    );

    return { inserted: result.changes > 0, leafHash };
};


/*
 * Accountability for the AUTHORIZATION RULESET itself (Mansur's point): record the
 * effective role->action map so it is anchored on-chain like every other audit
 * record. The leaf is sha256(rawBuffer) where rawBuffer is a DETERMINISTIC snapshot
 * (site_id + ruleset hash + canonical rules — no timestamp), so:
 *   - an unchanged ruleset at every restart yields the SAME leafHash => INSERT OR
 *     IGNORE dedups it (no spam, no extra Sepolia tx),
 *   - a changed ruleset yields a new leaf => one new record, carried by the normal
 *     Merkle batch -> root -> Sepolia pipeline (no per-change transaction),
 *   - each site records under its own site_id, so a divergence between sites shows
 *     up as different anchored hashes.
 * Returns { inserted, leafHash }.
 */
const createPolicyRulesetEvent = async ({ siteId, rawBuffer }) => {
    const db = getDB();

    const leafHash = sha256Hex(rawBuffer);
    const rawB64 = Buffer.from(rawBuffer).toString("base64");
    const timestamp = new Date().toISOString();

    const result = await db.run(
        `
        INSERT OR IGNORE INTO events
            (action, timestamp, status, source, rawPayload, leafHash, site_id)
        VALUES
            ('policy.ruleset', ?, 'PENDING', 'gateway.policy', ?, ?, ?)
        `,
        [timestamp, rawB64, leafHash, siteId]
    );

    return { inserted: result.changes > 0, leafHash };
};


const createAuditEvent = async ({
    operatorDid,
    deviceDid,
    action
}) => {


    const db = getDB();


    const timestamp =
        new Date().toISOString();



    const result = await db.run(

        `
        INSERT INTO events
        (
            operatorDid,
            deviceDid,
            action,
            timestamp,
            status
        )

        VALUES
        (?, ?, ?, ?, ?)

        `,

        [
            operatorDid,
            deviceDid,
            action,
            timestamp,
            "PENDING"
        ]

    );


    return {

        id: result.lastID,

        operatorDid,

        deviceDid,

        action,

        timestamp,

        status:"PENDING"

    };

};



const getPendingEvents = async()=>{


    const db = getDB();


    const events =
        await db.all(

        `
        SELECT *
        FROM events
        WHERE status='PENDING'
        ORDER BY id ASC
        `

    );


    return events;

};



const getAllEvents = async () => {
    const db = getDB();
    return db.all(`SELECT * FROM events ORDER BY id DESC LIMIT 200`);
};

export {
    createAuditEvent,
    ingestRawAuditEvent,
    createAuthenticateEvent,
    createPolicyRulesetEvent,
    getPendingEvents,
    getAllEvents
};