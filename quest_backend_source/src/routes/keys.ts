import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { q } from '../db';
import { requireUser } from '../auth';

export async function keyRoutes(app: FastifyInstance) {
  app.post('/keys/upload', { preHandler: requireUser }, async (req) => {
    const body = z.object({
      oneTimeKeys: z.array(z.object({
        keyId: z.string().min(1).max(64),
        key: z.string().min(20).max(200),
      })).min(1).max(100),
    }).parse(req.body);
    const deviceId = req.user!.deviceId;
    for (const k of body.oneTimeKeys) {
      await q(
        `INSERT INTO one_time_keys(device_id, key_id, public_key) VALUES ($1,$2,$3)
         ON CONFLICT (device_id, key_id) DO NOTHING`,
        [deviceId, k.keyId, k.key]);
    }
    return { ok: true };
  });

  // Client uses this to decide when to replenish one-time keys.
  app.get('/keys/count', { preHandler: requireUser }, async (req) => {
    const r = await q<{ c: string }>('SELECT count(*) AS c FROM one_time_keys WHERE device_id=$1',
      [req.user!.deviceId]);
    return { count: Number(r[0].c) };
  });

  // Returns every device of the target user with one claimed one-time key each.
  app.get('/keys/bundle/:userId',
    { preHandler: requireUser, config: { rateLimit: { max: 60, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const { userId } = z.object({ userId: z.string().uuid() }).parse(req.params);
      const devices = await q<{ id: string; identity_key: string; signing_key: string }>(
        'SELECT id, identity_key, signing_key FROM devices WHERE user_id=$1', [userId]);
      if (devices.length === 0) return reply.code(404).send({ error: 'user_not_found' });
      const out = [];
      for (const d of devices) {
        const otk = await q<{ key_id: string; public_key: string }>(
          `DELETE FROM one_time_keys WHERE id = (
             SELECT id FROM one_time_keys WHERE device_id=$1 ORDER BY id LIMIT 1 FOR UPDATE SKIP LOCKED
           ) RETURNING key_id, public_key`, [d.id]);
        out.push({
          deviceId: d.id,
          identityKey: d.identity_key,
          signingKey: d.signing_key,
          oneTimeKey: otk[0] ? { keyId: otk[0].key_id, key: otk[0].public_key } : null,
        });
      }
      return { userId, devices: out };
    });
}
