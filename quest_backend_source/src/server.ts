import Fastify from 'fastify';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import websocket from '@fastify/websocket';
import fs from 'node:fs';
import path from 'node:path';
import { ZodError } from 'zod';
import { config } from './config';
import { q } from './db';
import { initPush } from './push';
import { authRoutes } from './routes/auth';
import { keyRoutes } from './routes/keys';
import { conversationRoutes } from './routes/conversations';
import { messageRoutes } from './routes/messages';
import { fileRoutes } from './routes/files';
import { eventRoutes } from './routes/events';
import { adminRoutes } from './routes/admin';
import { browserRoutes } from './routes/browser';

async function cleanup() {
  try {
    await q(`DELETE FROM messages WHERE created_at < now() - interval '14 days'`);
    const old = await q<{ id: string }>(`DELETE FROM files WHERE created_at < now() - interval '7 days' RETURNING id`);
    for (const f of old) await fs.promises.rm(path.join(config.fileDir, f.id), { force: true });
    await q(`DELETE FROM sessions WHERE expires_at < now()`);
  } catch (e: any) {
    console.error('[cleanup] failed:', e?.message);
  }
}

async function main() {
  const app = Fastify({
    // Default request logging records method+url only, never bodies. Keep it that way.
    logger: { level: 'info', redact: ['req.headers.authorization'] },
    trustProxy: process.env.TRUST_PROXY === 'true',
    bodyLimit: 1_048_576,
  });

  await app.register(cors, { origin: config.corsOrigins });
  await app.register(rateLimit, { global: true, max: 300, timeWindow: '1 minute' });
  await app.register(websocket, { options: { maxPayload: 1_048_576 } });

  app.setErrorHandler((err: any, req, reply) => {
    if (err instanceof ZodError) {
      return reply.code(400).send({
        error: 'bad_request',
        issues: err.issues.map((i) => ({ path: i.path, message: i.message })),
      });
    }
    if (err.statusCode && err.statusCode < 500) return reply.send(err);
    req.log.error({ err: err.message }, 'unhandled error');
    return reply.code(500).send({ error: 'internal' });
  });

  app.get('/health', async (req, reply) => {
    try {
      await q('SELECT 1 FROM users LIMIT 1');
      return { ok: true };
    } catch {
      req.log.warn('Quest database is unavailable or has not been migrated');
      return reply.code(503).send({ ok: false, error: 'database_unavailable' });
    }
  });

  await app.register(authRoutes);
  await app.register(keyRoutes);
  await app.register(conversationRoutes);
  await app.register(messageRoutes);
  await app.register(fileRoutes);
  await app.register(eventRoutes);
  await app.register(adminRoutes);

  await app.register(browserRoutes);

  await initPush();
  setInterval(cleanup, 60 * 60 * 1000);
  await app.listen({ port: config.port, host: '0.0.0.0' });
}

main().catch((e) => { console.error(e); process.exit(1); });
