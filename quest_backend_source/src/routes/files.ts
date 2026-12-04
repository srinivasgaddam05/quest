import type { FastifyInstance } from 'fastify';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { z } from 'zod';
import { q } from '../db';
import { config } from '../config';
import { requireUser } from '../auth';
import { isActiveMember } from '../util';
import { evaluateTransfer } from '../anomaly';

// Files are encrypted client-side; the file key travels inside an E2EE message.
// The server only ever sees an opaque blob plus its size (metadata).
export async function fileRoutes(app: FastifyInstance) {
  app.addContentTypeParser(
    'application/octet-stream',
    { parseAs: 'buffer', bodyLimit: config.maxFileBytes },
    (_req, body, done) => done(null, body),
  );

  app.post('/files', { preHandler: requireUser }, async (req, reply) => {
    const convId = z.string().uuid().parse(req.headers['x-conversation-id']);
    const me = req.user!.userId;
    if (!(await isActiveMember(convId, me))) return reply.code(403).send({ error: 'forbidden' });
    const body = req.body;
    if (!Buffer.isBuffer(body) || body.length === 0) return reply.code(400).send({ error: 'empty_body' });

    const id = crypto.randomUUID();
    await fs.promises.mkdir(config.fileDir, { recursive: true });
    await fs.promises.writeFile(path.join(config.fileDir, id), body);
    await q('INSERT INTO files(id, conversation_id, uploader_id, size_bytes) VALUES ($1,$2,$3,$4)',
      [id, convId, me, body.length]);
    await q('INSERT INTO transfers(user_id, conversation_id, size_bytes) VALUES ($1,$2,$3)',
      [me, convId, body.length]);
    evaluateTransfer(me, convId).catch((e) => req.log.error({ err: e?.message }, 'transfer eval failed'));
    return { fileId: id, size: body.length };
  });

  app.get('/files/:id', { preHandler: requireUser }, async (req, reply) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const rows = await q<{ conversation_id: string }>('SELECT conversation_id FROM files WHERE id=$1', [id]);
    if (!rows[0] || !(await isActiveMember(rows[0].conversation_id, req.user!.userId))) {
      return reply.code(404).send({ error: 'not_found' });
    }
    const p = path.join(config.fileDir, id);
    if (!fs.existsSync(p)) return reply.code(404).send({ error: 'not_found' });
    reply.header('content-type', 'application/octet-stream');
    return reply.send(fs.createReadStream(p));
  });
}
