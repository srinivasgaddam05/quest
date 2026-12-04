import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import argon2 from 'argon2';
import crypto from 'node:crypto';
import { q } from '../db';
import { signUser } from '../auth';
import { evaluateLogin, raiseLoginAnomaly, ipPrefix } from '../anomaly';
import { sha256 } from '../util';

const deviceSchema = z.object({
  fingerprint: z.string().min(8).max(128),
  identityKey: z.string().min(20).max(200),
  signingKey: z.string().min(20).max(200),
  fcmToken: z.string().max(4096).optional(),
});

async function newSession(userId: string, deviceId: string) {
  const refreshToken = crypto.randomBytes(32).toString('hex');
  await q(
    `INSERT INTO sessions(user_id, device_id, token_hash, expires_at)
     VALUES ($1,$2,$3, now() + interval '30 days')`,
    [userId, deviceId, sha256(refreshToken)],
  );
  return { accessToken: signUser(userId, deviceId), refreshToken };
}

export async function authRoutes(app: FastifyInstance) {
  app.post('/auth/register',
    { config: { rateLimit: { max: 10, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const body = z.object({
        username: z.string().regex(/^[a-z0-9_]{3,32}$/),
        password: z.string().min(8).max(128),
        device: deviceSchema,
      }).parse(req.body);

      const hash = await argon2.hash(body.password, { type: argon2.argon2id });
      let userId: string;
      try {
        const r = await q<{ id: string }>(
          'INSERT INTO users(username, password_hash) VALUES ($1,$2) RETURNING id',
          [body.username, hash]);
        userId = r[0].id;
      } catch (e: any) {
        if (e.code === '23505') return reply.code(409).send({ error: 'username_taken' });
        throw e;
      }
      const d = await q<{ id: string }>(
        `INSERT INTO devices(user_id, fingerprint, identity_key, signing_key, fcm_token)
         VALUES ($1,$2,$3,$4,$5) RETURNING id`,
        [userId, body.device.fingerprint, body.device.identityKey, body.device.signingKey,
         body.device.fcmToken ?? null]);
      const deviceId = d[0].id;
      await q(
        `INSERT INTO login_attempts(username, user_id, success, ip_prefix, fingerprint)
         VALUES ($1,$2,true,$3,$4)`,
        [body.username, userId, ipPrefix(req.ip), body.device.fingerprint]);
      const s = await newSession(userId, deviceId);
      return { userId, deviceId, ...s };
    });

  app.post('/auth/login',
    { config: { rateLimit: { max: 20, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const body = z.object({
        username: z.string().min(3).max(32),
        password: z.string().min(1).max(128),
        device: deviceSchema,
      }).parse(req.body);
      const prefix = ipPrefix(req.ip);

      const users = await q<{ id: string; password_hash: string }>(
        'SELECT id, password_hash FROM users WHERE username=$1', [body.username]);
      const user = users[0];
      const ok = user ? await argon2.verify(user.password_hash, body.password) : false;

      const att = await q<{ id: string }>(
        `INSERT INTO login_attempts(username, user_id, success, ip_prefix, fingerprint)
         VALUES ($1,$2,$3,$4,$5) RETURNING id`,
        [body.username, user?.id ?? null, ok, prefix, body.device.fingerprint]);
      const attemptId = Number(att[0].id);

      if (!ok || !user) {
        if (user) {
          const signals = await evaluateLogin({
            attemptId, username: body.username, userId: user.id, success: false,
            ipPrefix: prefix, isNewDevice: false,
          });
          if (signals.length) await raiseLoginAnomaly(user.id, body.device.fingerprint, prefix, signals);
        }
        return reply.code(401).send({ error: 'invalid_credentials' });
      }

      let deviceId: string;
      let isNewDevice = false;
      const existing = await q<{ id: string }>(
        'SELECT id FROM devices WHERE user_id=$1 AND fingerprint=$2', [user.id, body.device.fingerprint]);
      if (existing[0]) {
        deviceId = existing[0].id;
        await q('UPDATE devices SET last_seen=now(), fcm_token=COALESCE($2, fcm_token) WHERE id=$1',
          [deviceId, body.device.fcmToken ?? null]);
      } else {
        const others = await q<{ c: string }>('SELECT count(*) AS c FROM devices WHERE user_id=$1', [user.id]);
        isNewDevice = Number(others[0].c) > 0;
        const d = await q<{ id: string }>(
          `INSERT INTO devices(user_id, fingerprint, identity_key, signing_key, fcm_token)
           VALUES ($1,$2,$3,$4,$5) RETURNING id`,
          [user.id, body.device.fingerprint, body.device.identityKey, body.device.signingKey,
           body.device.fcmToken ?? null]);
        deviceId = d[0].id;
      }

      const signals = await evaluateLogin({
        attemptId, username: body.username, userId: user.id, success: true,
        ipPrefix: prefix, isNewDevice,
      });
      if (signals.length) await raiseLoginAnomaly(user.id, body.device.fingerprint, prefix, signals);

      const s = await newSession(user.id, deviceId);
      return { userId: user.id, deviceId, ...s };
    });

  app.post('/auth/refresh', async (req, reply) => {
    const { refreshToken } = z.object({ refreshToken: z.string().length(64) }).parse(req.body);
    const rows = await q<{ id: string; user_id: string; device_id: string }>(
      `DELETE FROM sessions WHERE token_hash=$1 AND expires_at > now()
       RETURNING id, user_id, device_id`, [sha256(refreshToken)]);
    if (!rows[0]) return reply.code(401).send({ error: 'invalid_refresh' });
    const s = await newSession(rows[0].user_id, rows[0].device_id);
    return { userId: rows[0].user_id, deviceId: rows[0].device_id, ...s };
  });
}
