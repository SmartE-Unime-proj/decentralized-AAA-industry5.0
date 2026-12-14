import amqp from "amqplib";
import { SITES } from "../config/env.js";

/*
 * Multi-site RabbitMQ layer (Mohsen: two sites, one gateway).
 * ----------------------------------------------------------
 * The gateway connects to EVERY site's broker (SITES in config) and runs each
 * registered consumer once per site. A consumed message carries its site_id,
 * taken from the broker it arrived on (Keystone notifications don't carry one).
 *
 * - One connection per site, auto-reconnecting with a fixed backoff; a broker
 *   being down never crashes startup and the other sites keep working.
 * - setup(channel, site) asserts/binds what the consumer needs (queue names are
 *   per-broker, so the same name on two sites is fine) and returns the queue.
 *
 * Consumer shape:
 *   { name, setup: async (ch, site) => queueName,
 *     onMessage: async (msg, { siteId, channel }) => {},
 *     prefetch?, requeueOnError? }
 */

const RETRY_MS = 5000;

const consumers = [];
const connections = new Map();   // site_id -> connection
const connecting = new Set();    // site_ids mid-connect

const attachConsumer = async (site, conn, c) => {
    try {
        const channel = await conn.createChannel();
        await channel.prefetch(c.prefetch || 10);

        const queue = await c.setup(channel, site);

        await channel.consume(queue, async (msg) => {
            if (!msg) return;
            try {
                await c.onMessage(msg, { siteId: site.site_id, channel });
                channel.ack(msg);
            } catch (err) {
                console.error(`[amqp:${site.site_id}:${c.name}] handler error: ${err.message}`);
                channel.nack(msg, false, Boolean(c.requeueOnError));
            }
        });

        console.log(`[amqp:${site.site_id}:${c.name}] consuming '${queue}'`);
    } catch (err) {
        console.error(`[amqp:${site.site_id}:${c.name}] attach failed: ${err.message}`);
    }
};

const establishSite = async (site) => {
    if (connecting.has(site.site_id) || connections.has(site.site_id)) return;
    if (!site.rabbitmq_url) {
        console.warn(`[amqp:${site.site_id}] no rabbitmq_url configured — skipping`);
        return;
    }
    connecting.add(site.site_id);
    try {
        const conn = await amqp.connect(site.rabbitmq_url);

        conn.on("error", (e) => console.error(`[amqp:${site.site_id}] connection error: ${e.message}`));
        conn.on("close", () => {
            console.warn(`[amqp:${site.site_id}] connection closed — reconnecting in ${RETRY_MS}ms`);
            connections.delete(site.site_id);
            setTimeout(() => establishSite(site), RETRY_MS);
        });

        connections.set(site.site_id, conn);
        console.log(`[amqp:${site.site_id}] connected`);

        for (const c of consumers) await attachConsumer(site, conn, c);
    } catch (err) {
        console.warn(`[amqp:${site.site_id}] connect failed (${err.message}) — retrying in ${RETRY_MS}ms`);
        connections.delete(site.site_id);
        setTimeout(() => establishSite(site), RETRY_MS);
    } finally {
        connecting.delete(site.site_id);
    }
};

export const registerConsumer = (consumer) => {
    consumers.push(consumer);
};

// Connect to every configured site (non-blocking; retries in the background).
export const startAmqp = () => {
    for (const site of SITES) establishSite(site);
};

export const connectedSites = () => [...connections.keys()];
