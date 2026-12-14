import crypto from "crypto";

/*
 * Merkle tree — RFC-6962 style, over RAW bytes (confirmed by Mohsen).
 * ------------------------------------------------------------------
 *   leaf  = sha256( 0x00 || entry_bytes )
 *   node  = sha256( 0x01 || left || right )   (left/right = raw 32-byte hashes)
 *   dedup/record key = sha256( raw bytes )     (no prefix — idempotency only)
 *
 * Odd number of nodes at a level: the last node is promoted by hashing it with
 * ITSELF, i.e. node = sha256(0x01 || last || last). (Documented per Mohsen.)
 *
 * Hex strings are only the storage/wire form; all hashing is done on raw bytes.
 */

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);

const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest();
const sha256hex = (buf) => sha256(buf).toString("hex");

// Record/dedup hash = sha256(raw bytes), no domain prefix.
export const recordHash = (buf) => sha256hex(buf);

// The entry bytes hashed into a leaf: the raw audit/notification message when we
// stored it, else a stable serialization of a structured (legacy) event — never
// the volatile row fields (id/status/batchId) so the leaf is identical at
// batch-close time and at proof time.
const entryBytes = (event) => {
    if (event && event.rawPayload) return Buffer.from(event.rawPayload, "base64");
    const {
        operatorDid = null, deviceDid = null, action = null,
        timestamp = null, source = null
    } = event || {};
    return Buffer.from(JSON.stringify({ operatorDid, deviceDid, action, timestamp, source }));
};

// RFC-6962 leaf: sha256(0x00 || entry).
export const leafOf = (event) =>
    sha256hex(Buffer.concat([LEAF_PREFIX, entryBytes(event)]));

// RFC-6962 internal node: sha256(0x01 || left || right) over raw 32-byte hashes.
const hashPair = (leftHex, rightHex) =>
    sha256hex(Buffer.concat([
        NODE_PREFIX,
        Buffer.from(leftHex, "hex"),
        Buffer.from(rightHex, "hex")
    ]));

export const generateMerkleRoot = (events) => {
    let level = events.map(leafOf);
    if (level.length === 0) return null;
    while (level.length > 1) {
        const next = [];
        for (let i = 0; i < level.length; i += 2) {
            const left = level[i];
            const right = level[i + 1] || left; // odd -> hash last with itself
            next.push(hashPair(left, right));
        }
        level = next;
    }
    return level[0];
};

// Inclusion proof for `leaves[index]`: siblings from the leaf level up to the root.
export const generateMerkleProof = (leaves, index) => {
    const proof = [];
    let idx = index;
    let level = [...leaves];
    while (level.length > 1) {
        const isRight = idx % 2 === 1;
        const siblingIdx = isRight ? idx - 1 : idx + 1;
        const sibling = siblingIdx < level.length ? level[siblingIdx] : level[idx];
        proof.push({ position: isRight ? "left" : "right", hash: sibling });

        const next = [];
        for (let i = 0; i < level.length; i += 2) {
            const left = level[i];
            const right = level[i + 1] || left;
            next.push(hashPair(left, right));
        }
        idx = Math.floor(idx / 2);
        level = next;
    }
    return proof;
};

// Recompute the root from a leaf + its proof (same hashing as above).
export const verifyProof = (leaf, proof, root) => {
    let h = leaf;
    for (const p of proof) {
        h = p.position === "left" ? hashPair(p.hash, h) : hashPair(h, p.hash);
    }
    return h === root;
};
