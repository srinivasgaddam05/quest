import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { q } from '../db';
import { requireUser } from '../auth';
import { isActiveMember } from '../util';
import { pushToUsers } from '../hub';

const MAX_GROUP = 50;
const uuid = z.string().uuid();

async function activeMemberIds(conversationId: string): Promise<string[]> {
  const r = await q<{ user_id: string }>(
    'SELECT user_id FROM conversation_members WHERE conversation_id=$1 AND removed_at IS NULL',
    [conversationId]);
  return r.map((x) => x.user_id);
}

export async function conversationRoutes(app: FastifyInstance) {
  app.get('/users/search', { preHandler: requireUser }, async (req) => {
    const { q: term } = z.object({ q: z.string().regex(/^[a-z0-9_]{1,32}$/) }).parse(req.query);
    return q<{ id: string; username: string }>(
      'SELECT id, username FROM users WHERE username LIKE $1 AND id<>$2 ORDER BY username LIMIT 10',
      [term + '%', req.user!.userId]);
  });

  app.post('/conversations/direct', { preHandler: requireUser }, async (req, reply) => {
    const { userId } = z.object({ userId: uuid }).parse(req.body);
    const me = req.user!.userId;
    if (userId === me) return reply.code(400).send({ error: 'cannot_chat_with_self' });
    const exists = await q('SELECT 1 FROM users WHERE id=$1', [userId]);
    if (!exists[0]) return reply.code(404).send({ error: 'user_not_found' });

    const found = await q<{ id: string }>(
      `SELECT c.id FROM conversations c
       WHERE c.type='direct'
         AND EXISTS (SELECT 1 FROM conversation_members m WHERE m.conversation_id=c.id AND m.user_id=$1)
         AND EXISTS (SELECT 1 FROM conversation_members m WHERE m.conversation_id=c.id AND m.user_id=$2)
       LIMIT 1`, [me, userId]);
    if (found[0]) return { conversationId: found[0].id };

    const c = await q<{ id: string }>(
      `INSERT INTO conversations(type, created_by) VALUES ('direct',$1) RETURNING id`, [me]);
    await q('INSERT INTO conversation_members(conversation_id, user_id) VALUES ($1,$2),($1,$3)',
      [c[0].id, me, userId]);
    return { conversationId: c[0].id };
  });

  app.post('/groups', { preHandler: requireUser }, async (req, reply) => {
    const body = z.object({
      name: z.string().min(1).max(64),
      memberIds: z.array(uuid).max(MAX_GROUP - 1),
    }).parse(req.body);
    const me = req.user!.userId;
    const ids = Array.from(new Set([me, ...body.memberIds]));
    const valid = await q('SELECT id FROM users WHERE id = ANY($1::uuid[])', [ids]);
    if (valid.length !== ids.length) return reply.code(400).send({ error: 'unknown_member' });

    const c = await q<{ id: string }>(
      `INSERT INTO conversations(type, name, created_by) VALUES ('group',$1,$2) RETURNING id`,
      [body.name, me]);
    for (const id of ids) {
      await q('INSERT INTO conversation_members(conversation_id, user_id) VALUES ($1,$2)', [c[0].id, id]);
    }
    await pushToUsers(ids, { t: 'membership', conversationId: c[0].id, action: 'created' });
    return { conversationId: c[0].id };
  });

  app.get('/conversations', { preHandler: requireUser }, async (req) => {
    return q(
      `SELECT c.id, c.type, c.name, c.created_by AS "createdBy",
              (SELECT json_agg(json_build_object('userId', u.id, 'username', u.username))
               FROM conversation_members m2 JOIN users u ON u.id=m2.user_id
               WHERE m2.conversation_id=c.id AND m2.removed_at IS NULL) AS members
       FROM conversations c
       JOIN conversation_members m ON m.conversation_id=c.id AND m.user_id=$1 AND m.removed_at IS NULL
       ORDER BY c.created_at DESC`, [req.user!.userId]);
  });

  // Group creator adds a member. Clients then share the current Megolm session with them.
  app.post('/groups/:id/members', { preHandler: requireUser }, async (req, reply) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    const { userId } = z.object({ userId: uuid }).parse(req.body);
    const conv = await q<{ created_by: string; type: string }>(
      'SELECT created_by, type FROM conversations WHERE id=$1', [id]);
    if (!conv[0] || conv[0].type !== 'group') return reply.code(404).send({ error: 'not_found' });
    if (conv[0].created_by !== req.user!.userId) return reply.code(403).send({ error: 'forbidden' });
    const exists = await q('SELECT 1 FROM users WHERE id=$1', [userId]);
    if (!exists[0]) return reply.code(404).send({ error: 'user_not_found' });
    if ((await activeMemberIds(id)).length >= MAX_GROUP) return reply.code(400).send({ error: 'group_full' });

    await q(
      `INSERT INTO conversation_members(conversation_id, user_id) VALUES ($1,$2)
       ON CONFLICT (conversation_id, user_id) DO UPDATE SET removed_at=NULL, joined_at=now()`,
      [id, userId]);
    await pushToUsers(await activeMemberIds(id), {
      t: 'membership', conversationId: id, action: 'added', userId });
    return { ok: true };
  });

  // Creator removes anyone; a member may remove themselves. Remaining clients MUST rotate the Megolm session.
  app.delete('/groups/:id/members/:userId', { preHandler: requireUser }, async (req, reply) => {
    const { id, userId } = z.object({ id: uuid, userId: uuid }).parse(req.params);
    const conv = await q<{ created_by: string; type: string }>(
      'SELECT created_by, type FROM conversations WHERE id=$1', [id]);
    if (!conv[0] || conv[0].type !== 'group') return reply.code(404).send({ error: 'not_found' });
    const me = req.user!.userId;
    if (conv[0].created_by !== me && userId !== me) return reply.code(403).send({ error: 'forbidden' });

    const before = await activeMemberIds(id);
    await q('UPDATE conversation_members SET removed_at=now() WHERE conversation_id=$1 AND user_id=$2',
      [id, userId]);
    await pushToUsers(before, { t: 'membership', conversationId: id, action: 'removed', userId });
    return { ok: true };
  });

  // All devices of active members: the client fans out ciphertext to these.
  app.get('/conversations/:id/devices', { preHandler: requireUser }, async (req, reply) => {
    const { id } = z.object({ id: uuid }).parse(req.params);
    if (!(await isActiveMember(id, req.user!.userId))) return reply.code(403).send({ error: 'forbidden' });
    return q(
      `SELECT d.user_id AS "userId", d.id AS "deviceId",
              d.identity_key AS "identityKey", d.signing_key AS "signingKey"
       FROM devices d
       JOIN conversation_members m ON m.user_id=d.user_id AND m.conversation_id=$1 AND m.removed_at IS NULL`,
      [id]);
  });
}
