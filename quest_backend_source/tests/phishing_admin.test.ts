import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import Fastify from 'fastify';
import { pool } from '../src/db';
import { signAdmin } from '../src/auth';
import { adminRoutes } from '../src/routes/admin';

after(() => pool.end());

test('admin phishing dashboard classifies, counts, and exports detections', async () => {
  const admins = await pool.query('SELECT id FROM admin_users ORDER BY created_at LIMIT 1');
  assert.ok(admins.rows[0], 'seed an admin account before running this integration test');
  const app = Fastify();
  await app.register(adminRoutes);
  await app.ready();
  const headers = { authorization: `Bearer ${signAdmin(admins.rows[0].id)}` };
  const denied = await app.inject({ method: 'GET', url: '/admin/phishing-stats' });
  assert.equal(denied.statusCode, 401);
  const event = await pool.query(
    `INSERT INTO security_events(event_type, detector_version, internal_risk_score, payload)
     VALUES ('LINK_FLAG','test',0.88,'{"url":"https://test-phishing.example/login","reasons":["test"]}')
     RETURNING event_id`);
  const id = event.rows[0].event_id as string;

  try {
    const overview = await app.inject({ method: 'GET', url: '/admin/phishing-stats', headers });
    assert.equal(overview.statusCode, 200, overview.body);
    const initial = overview.json();
    const detected = initial.recent.find((row: any) => row.eventId === id);
    assert.equal(detected.attackType, 'Website Phishing');
    assert.equal(detected.payload.url, 'https://test-phishing.example/login');
    assert.equal(Object.keys(initial.counts).length, 7);
    assert.equal(initial.detectedTypes, Object.values(initial.counts).filter((count) => Number(count) > 0).length);
    assert.equal(initial.totalReports, initial.classifiedReports + initial.unclassifiedReports);

    const classify = await app.inject({
      method: 'PATCH', url: `/admin/events/${id}/attack-type`, headers,
      payload: { attackType: 'WHALING' },
    });
    assert.equal(classify.statusCode, 200, classify.body);
    const classified = await app.inject({ method: 'GET', url: '/admin/phishing-stats', headers });
    assert.equal(classified.statusCode, 200, classified.body);
    assert.equal(classified.json().counts.Whaling, initial.counts.Whaling + 1);

    const report = await app.inject({ method: 'GET', url: '/admin/phishing-report', headers });
    assert.equal(report.statusCode, 200, report.body);
    assert.equal(report.headers['cache-control'], 'no-store');
    const exported = report.json();
    assert.ok(exported.generatedAt);
    assert.equal(exported.totalReports, exported.events.length);
    assert.equal(exported.detectedTypes, Object.values(exported.counts).filter((count) => Number(count) > 0).length);
    assert.equal(exported.events.find((row: any) => row.eventId === id).attackType, 'Whaling');
  } finally {
    await pool.query(`DELETE FROM admin_audit_log WHERE detail->>'eventId'=$1`, [id]);
    await pool.query('DELETE FROM security_events WHERE event_id=$1', [id]);
    await app.close();
  }
});
