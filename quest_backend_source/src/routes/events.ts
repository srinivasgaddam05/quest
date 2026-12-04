import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { q } from '../db';
import { requireUser } from '../auth';
import { createSecurityEvent, PHISHING_ATTACK_TYPES, TEXT_CATEGORIES } from '../events';
import { isActiveMember } from '../util';

const base = {
  conversationId: z.string().uuid().optional(),
  senderUserId: z.string().uuid().optional(),
  detectorVersion: z.string().min(1).max(32),
  score: z.number().min(0).max(1),
};

// .strict() rejects unknown keys, so a client can never smuggle raw text into an event.
const eventSchema = z.discriminatedUnion('type', [
  z.object({
    ...base,
    type: z.literal('LINK_FLAG'),
    url: z.string().min(1).max(2048),
    reasons: z.array(z.string().max(64)).max(20),
    attackType: z.enum(PHISHING_ATTACK_TYPES).optional(),
    mlScore: z.number().min(0).max(1).optional(),
  }).strict(),
  z.object({
    ...base,
    type: z.literal('TEXT_FLAG'),
    category: z.enum(TEXT_CATEGORIES),
    attackType: z.enum(PHISHING_ATTACK_TYPES).optional(),
    mlScore: z.number().min(0).max(1).optional(),
    heuristicScore: z.number().min(0).max(1).optional(),
  }).strict(),
  z.object({
    type: z.literal('OPEN_ANYWAY_OVERRIDE'),
    refEventId: z.string().uuid(),
    detectorVersion: z.string().min(1).max(32),
  }).strict(),
]);

export async function eventRoutes(app: FastifyInstance) {
  app.post('/events',
    { preHandler: requireUser, config: { rateLimit: { max: 120, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const e = eventSchema.parse(req.body);
      const me = req.user!.userId;

      if (e.type === 'OPEN_ANYWAY_OVERRIDE') {
        const ref = await q<{ conversation_id: string | null }>(
          `SELECT conversation_id FROM security_events
           WHERE event_id=$1 AND affected_user_id=$2 AND event_type IN ('LINK_FLAG','TEXT_FLAG')`,
          [e.refEventId, me]);
        if (!ref[0]) return reply.code(404).send({ error: 'ref_not_found' });
        const eventId = await createSecurityEvent({
          type: 'OPEN_ANYWAY_OVERRIDE', affectedUserId: me, refEventId: e.refEventId,
          conversationId: ref[0].conversation_id ?? undefined,
          detectorVersion: e.detectorVersion, score: 0, payload: {},
        });
        return { eventId };
      }

      if (e.conversationId && !(await isActiveMember(e.conversationId, me))) {
        return reply.code(403).send({ error: 'forbidden' });
      }
      if (e.senderUserId &&
          (!e.conversationId || !(await isActiveMember(e.conversationId, e.senderUserId)))) {
        return reply.code(400).send({ error: 'bad_sender' });
      }

      const payload = e.type === 'LINK_FLAG'
        ? { url: e.url, reasons: e.reasons, mlScore: e.mlScore, attackType: e.attackType }
        : { category: e.category, mlScore: e.mlScore, heuristicScore: e.heuristicScore, attackType: e.attackType };

      const eventId = await createSecurityEvent({
        type: e.type, affectedUserId: me, relatedUserId: e.senderUserId,
        conversationId: e.conversationId, detectorVersion: e.detectorVersion,
        score: e.score, payload,
      });
      return { eventId };
    });

  // Domains on the admin global allowlist (the only true bypass). Clients cache this.
  app.get('/allowlist', { preHandler: requireUser }, async () => {
    const rows = await q<{ domain: string }>('SELECT domain FROM allowlist_entries ORDER BY domain');
    return { domains: rows.map((r) => r.domain) };
  });
}
