import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import argon2 from 'argon2';
import { q } from '../db';
import { requireAdmin, signAdmin } from '../auth';
import { EVENT_TYPES, PHISHING_ATTACK_TYPES } from '../events';

const eventSelect = (additional = '') => `
  SELECT e.event_id AS "eventId", e.event_type AS "type", e.ts, e.detector_version AS "detectorVersion",
         e.internal_risk_score AS "riskScore", e.conversation_id AS "conversationId",
         e.ref_event_id AS "refEventId", e.payload,
         au.username AS "affectedUsername", ru.username AS "relatedUsername"${additional}
  FROM security_events e
  LEFT JOIN users au ON au.id = e.affected_user_id
  LEFT JOIN users ru ON ru.id = e.related_user_id`;
const EVENT_SELECT = eventSelect();

const PHISHING_TYPES = ['Email Phishing', 'Spear Phishing', 'Whaling', 'Clone Phishing', 'Smishing (SMS Phishing)', 'Vishing (Voice Phishing)', 'Website Phishing'] as const;
type PhishingType = typeof PHISHING_TYPES[number];
const PHISHING_CASE = `CASE e.payload->>'attackType'
  WHEN 'EMAIL_PHISHING' THEN 'Email Phishing'
  WHEN 'SPEAR_PHISHING' THEN 'Spear Phishing'
  WHEN 'WHALING' THEN 'Whaling'
  WHEN 'CLONE_PHISHING' THEN 'Clone Phishing'
  WHEN 'SMISHING' THEN 'Smishing (SMS Phishing)'
  WHEN 'VISHING' THEN 'Vishing (Voice Phishing)'
  WHEN 'WEBSITE_PHISHING' THEN 'Website Phishing'
  ELSE CASE WHEN e.event_type='LINK_FLAG' THEN 'Website Phishing' ELSE NULL END END`;

function phishingSummary(rows: { kind: PhishingType | null; count: number }[]) {
  const counts = Object.fromEntries(PHISHING_TYPES.map((name) => [name, 0])) as Record<PhishingType, number>;
  let unclassifiedReports = 0;
  for (const { kind, count } of rows) {
    if (kind === null) unclassifiedReports += count;
    else counts[kind] += count;
  }
  const classifiedReports = Object.values(counts).reduce((a, b) => a + b, 0);
  const detectedTypes = Object.values(counts).filter((count) => count > 0).length;
  return { totalReports: classifiedReports + unclassifiedReports, classifiedReports, unclassifiedReports, detectedTypes, counts };
}

const PHISHING_WHERE = `WHERE e.event_type IN ('LINK_FLAG','TEXT_FLAG')`;
const PHISHING_SELECT = eventSelect(`, ${PHISHING_CASE} AS "attackType"`);

async function audit(adminId: string | null, action: string, detail: Record<string, unknown> = {}) {
  await q('INSERT INTO admin_audit_log(admin_id, action, detail) VALUES ($1,$2,$3::jsonb)',
    [adminId, action, JSON.stringify(detail)]);
}

export async function adminRoutes(app: FastifyInstance) {
  app.post('/admin/auth/login',
    { config: { rateLimit: { max: 5, timeWindow: '1 minute' } } },
    async (req, reply) => {
      const { username, password } = z.object({
        username: z.string().min(1).max(64), password: z.string().min(1).max(128),
      }).parse(req.body);
      const rows = await q<{ id: string; password_hash: string }>(
        'SELECT id, password_hash FROM admin_users WHERE username=$1', [username]);
      const ok = rows[0] ? await argon2.verify(rows[0].password_hash, password) : false;
      if (!ok || !rows[0]) {
        await audit(null, 'ADMIN_LOGIN_FAILED', { username });
        return reply.code(401).send({ error: 'invalid_credentials' });
      }
      await audit(rows[0].id, 'ADMIN_LOGIN');
      return { accessToken: signAdmin(rows[0].id) };
    });

  app.get('/admin/events', { preHandler: requireAdmin }, async (req) => {
    const f = z.object({
      type: z.enum(EVENT_TYPES).optional(),
      username: z.string().max(32).optional(),
      before: z.string().datetime().optional(),
      limit: z.coerce.number().int().min(1).max(200).default(50),
    }).parse(req.query);

    const where: string[] = [];
    const params: any[] = [];
    if (f.type) { params.push(f.type); where.push(`e.event_type = $${params.length}`); }
    if (f.username) { params.push(f.username); where.push(`au.username = $${params.length}`); }
    if (f.before) { params.push(f.before); where.push(`e.ts < $${params.length}`); }
    params.push(f.limit);
    return q(`${EVENT_SELECT} ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
              ORDER BY e.ts DESC LIMIT $${params.length}`, params);
  });

  app.get('/admin/phishing-stats', { preHandler: requireAdmin }, async () => {
    const grouped = await q<{ kind: PhishingType | null; count: string }>(
      `SELECT ${PHISHING_CASE} AS kind, count(*)::text AS count
       FROM security_events e ${PHISHING_WHERE} GROUP BY kind`);
    const recent = await q(`${PHISHING_SELECT} ${PHISHING_WHERE} ORDER BY e.ts DESC LIMIT 8`);
    return { ...phishingSummary(grouped.map(({ kind, count }) => ({ kind, count: Number(count) }))), recent };
  });

  // This endpoint is admin-authenticated and audited. It supplies the full
  // report dataset for an authority export without transmitting it externally.
  app.get('/admin/phishing-report', { preHandler: requireAdmin }, async (req, reply) => {
    const { adminId } = req.admin!;
    const rows = await q<{ attackType: PhishingType | null }>(`${PHISHING_SELECT} ${PHISHING_WHERE} ORDER BY e.ts DESC`);
    const summary = phishingSummary(rows.map((row) => ({ kind: row.attackType, count: 1 })));
    await audit(adminId, 'PHISHING_REPORT_EXPORTED', { reports: rows.length });
    reply.header('Cache-Control', 'no-store');
    return { generatedAt: new Date().toISOString(), ...summary, events: rows };
  });

  // Event detail + activity trail (the flag, its overrides, and anything linked to it).
  app.get('/admin/events/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const ev = await q(`${EVENT_SELECT} WHERE e.event_id = $1`, [id]);
    if (!ev[0]) return reply.code(404).send({ error: 'not_found' });
    const trail = await q(
      `${EVENT_SELECT}
       WHERE e.event_id = $1 OR e.ref_event_id = $1
          OR e.event_id = (SELECT ref_event_id FROM security_events WHERE event_id = $1)
          OR e.ref_event_id = (SELECT ref_event_id FROM security_events WHERE event_id = $1)
       ORDER BY e.ts`, [id]);
    return { event: ev[0], trail };
  });

  app.patch('/admin/events/:id/attack-type', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = z.object({ id: z.string().uuid() }).parse(req.params);
    const { attackType } = z.object({ attackType: z.enum(PHISHING_ATTACK_TYPES).nullable() }).parse(req.body);
    const updated = await q<{ event_id: string; payload: Record<string, unknown> }>(
      `UPDATE security_events SET payload = CASE
         WHEN $1::text IS NULL THEN payload - 'attackType'
         ELSE jsonb_set(payload, '{attackType}', to_jsonb($1::text), true)
       END
       WHERE event_id=$2 AND event_type IN ('LINK_FLAG','TEXT_FLAG')
       RETURNING event_id, payload`, [attackType, id]);
    if (!updated[0]) return reply.code(404).send({ error: 'phishing_event_not_found' });
    await audit(req.admin!.adminId, 'PHISHING_TYPE_CLASSIFIED', { eventId: id, attackType });
    return { eventId: updated[0].event_id, payload: updated[0].payload };
  });

  app.get('/admin/allowlist', { preHandler: requireAdmin }, async () => {
    return q(`SELECT a.id, a.domain, a.note, a.added_at AS "addedAt", u.username AS "addedBy"
              FROM allowlist_entries a LEFT JOIN admin_users u ON u.id = a.added_by
              ORDER BY a.domain`);
  });

  app.post('/admin/allowlist', { preHandler: requireAdmin }, async (req, reply) => {
    const body = z.object({
      domain: z.string().toLowerCase().regex(/^([a-z0-9-]+\.)+[a-z0-9-]{2,}$/),
      note: z.string().max(200).optional(),
    }).parse(req.body);
    try {
      const r = await q<{ id: string }>(
        'INSERT INTO allowlist_entries(domain, note, added_by) VALUES ($1,$2,$3) RETURNING id',
        [body.domain, body.note ?? null, req.admin!.adminId]);
      await audit(req.admin!.adminId, 'ALLOWLIST_ADD', { domain: body.domain, note: body.note });
      return { id: r[0].id };
    } catch (e: any) {
      if (e.code === '23505') return reply.code(409).send({ error: 'already_exists' });
      throw e;
    }
  });

  app.delete('/admin/allowlist/:id', { preHandler: requireAdmin }, async (req, reply) => {
    const { id } = z.object({ id: z.coerce.number().int().positive() }).parse(req.params);
    const r = await q<{ domain: string }>('DELETE FROM allowlist_entries WHERE id=$1 RETURNING domain', [id]);
    if (!r[0]) return reply.code(404).send({ error: 'not_found' });
    await audit(req.admin!.adminId, 'ALLOWLIST_REMOVE', { domain: r[0].domain });
    return { ok: true };
  });

  app.get('/admin/audit', { preHandler: requireAdmin }, async (req) => {
    const { limit } = z.object({ limit: z.coerce.number().int().min(1).max(500).default(100) }).parse(req.query);
    return q(`SELECT l.id, l.action, l.detail, l.created_at AS "createdAt", u.username AS "admin"
              FROM admin_audit_log l LEFT JOIN admin_users u ON u.id = l.admin_id
              ORDER BY l.created_at DESC LIMIT $1`, [limit]);
  });
}
