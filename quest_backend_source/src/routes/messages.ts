import type { FastifyInstance } from 'fastify';
import type { WebSocket } from 'ws';
import { z, ZodError } from 'zod';
import { q } from '../db';
import { requireUser, verifyUser } from '../auth';
import { isActiveMember } from '../util';
import * as hub from '../hub';

const sendSchema = z.object({
  t: z.literal('send'),
  clientMsgId: z.string().max(64),
  conversationId: z.string().uuid(),
  kind: z.enum(['olm', 'megolm', 'keyshare']),
  recipients: z.array(z.object({
    deviceId: z.string().uuid(),
    type: z.number().int().min(0).max(1).optional(), // Olm message type (0 = prekey, 1 = normal)
    ciphertext: z.string().min(1).max(200_000),
  })).min(1).max(500),
});

interface MsgRow {
  id: string; conversation_id: string; sender_user_id: string; sender_device_id: string;
  kind: string; msg_type: number | null; ciphertext: string; created_at: Date;
}

const toFrame = (r: MsgRow) => ({
  t: 'msg', id: r.id, conversationId: r.conversation_id, senderUserId: r.sender_user_id,
  senderDeviceId: r.sender_device_id, kind: r.kind, type: r.msg_type,
  ciphertext: r.ciphertext, ts: r.created_at,
});

async function pending(deviceId: string, limit = 500): Promise<MsgRow[]> {
  return q<MsgRow>(
    `SELECT id, conversation_id, sender_user_id, sender_device_id, kind, msg_type, ciphertext, created_at
     FROM messages WHERE recipient_device_id=$1 ORDER BY created_at LIMIT $2`, [deviceId, limit]);
}

// Retention: ciphertext is deleted as soon as the recipient device acknowledges it (blueprint D-10).
async function ackMessages(deviceId: string, ids: string[]) {
  const clean = z.array(z.string().uuid()).max(1000).parse(ids);
  if (clean.length === 0) return;
  await q('DELETE FROM messages WHERE recipient_device_id=$1 AND id = ANY($2::uuid[])', [deviceId, clean]);
}

async function handleSend(auth: { userId: string; deviceId: string }, raw: unknown, ws: WebSocket) {
  const m = sendSchema.parse(raw);
  if (!(await isActiveMember(m.conversationId, auth.userId))) throw new Error('forbidden');

  const ids = Array.from(new Set(m.recipients.map((r) => r.deviceId)));
  const valid = await q<{ id: string }>(
    `SELECT d.id FROM devices d
     JOIN conversation_members cm ON cm.user_id=d.user_id AND cm.conversation_id=$1 AND cm.removed_at IS NULL
     WHERE d.id = ANY($2::uuid[])`, [m.conversationId, ids]);
  if (valid.length !== ids.length) throw new Error('bad_recipient');

  for (const r of m.recipients) {
    const rows = await q<MsgRow>(
      `INSERT INTO messages(conversation_id, sender_user_id, sender_device_id, recipient_device_id,
                            kind, msg_type, ciphertext)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       RETURNING id, conversation_id, sender_user_id, sender_device_id, kind, msg_type, ciphertext, created_at`,
      [m.conversationId, auth.userId, auth.deviceId, r.deviceId, m.kind, r.type ?? null, r.ciphertext]);
    hub.pushToDevice(r.deviceId, toFrame(rows[0]));
  }
  ws.send(JSON.stringify({ t: 'sent', clientMsgId: m.clientMsgId }));
}

export async function messageRoutes(app: FastifyInstance) {
  // WebSocket. Auth is sent as the first frame (not in the URL) so tokens never reach access logs.
  app.get('/ws', { websocket: true }, (connection) => {
    const ws = (connection as any).socket as WebSocket;
    let auth: { userId: string; deviceId: string } | null = null;
    let alive = true;

    const authTimer = setTimeout(() => { if (!auth) ws.close(4001, 'auth timeout'); }, 10_000);
    const pinger = setInterval(() => {
      if (!alive) { ws.terminate(); return; }
      alive = false;
      ws.ping();
    }, 30_000);
    ws.on('pong', () => { alive = true; });

    ws.on('message', async (raw) => {
      try {
        const msg = JSON.parse(raw.toString());
        if (!auth) {
          if (msg.t !== 'auth') { ws.close(4001, 'auth required'); return; }
          auth = verifyUser(String(msg.token));
          hub.register(auth.deviceId, ws);
          ws.send(JSON.stringify({ t: 'ready' }));
          for (const r of await pending(auth.deviceId, 1000)) ws.send(JSON.stringify(toFrame(r)));
          return;
        }
        if (msg.t === 'send') await handleSend(auth, msg, ws);
        else if (msg.t === 'ack') await ackMessages(auth.deviceId, msg.ids ?? []);
      } catch (err) {
        if (!auth) { ws.close(4001, 'unauthorized'); return; }
        const code = err instanceof ZodError ? 'bad_request' : (err as Error).message || 'failed';
        ws.send(JSON.stringify({ t: 'error', error: code }));
      }
    });

    ws.on('close', () => {
      clearTimeout(authTimer);
      clearInterval(pinger);
      if (auth) hub.unregister(auth.deviceId, ws);
    });
  });

  // Fallback path when the socket was down (push wake-up -> pull).
  app.get('/messages/pending', { preHandler: requireUser }, async (req) => {
    return (await pending(req.user!.deviceId)).map(toFrame);
  });

  app.post('/messages/ack', { preHandler: requireUser }, async (req) => {
    const { ids } = z.object({ ids: z.array(z.string().uuid()).max(1000) }).parse(req.body);
    await ackMessages(req.user!.deviceId, ids);
    return { ok: true };
  });
}
