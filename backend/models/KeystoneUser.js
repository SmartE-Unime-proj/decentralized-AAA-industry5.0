import mongoose from "mongoose";

/*
 * Keystone user  ->  operator DID mapping   (spec item 4)
 * -------------------------------------------------------
 * identity.user.created           -> create a row here (status active)
 * identity.user.deleted/disabled  -> status stopped (DID no longer usable)
 *
 * The DID itself lives in the Veramo store; this collection is just the
 * Keystone-user-id → DID index the gateway needs to resolve a user quickly.
 */
const keystoneUserSchema = new mongoose.Schema(
    {
        // Stack4Things site — user IDs are only unique within one Keystone.
        siteId: {
            type: String,
            required: true,
            index: true
        },

        keystoneUserId: {
            type: String,
            required: true,
            index: true
        },

        did: {
            type: String,
            required: true
        },

        status: {
            type: String,
            enum: ["active", "stopped"],
            default: "active",
            index: true
        },

        stoppedAt: {
            type: Date,
            default: null
        }
    },
    { timestamps: true }
);

// One DID per (site, user).
keystoneUserSchema.index({ siteId: 1, keystoneUserId: 1 }, { unique: true });

export default mongoose.model("KeystoneUser", keystoneUserSchema);
