import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { pool } from '../src/db';

after(() => pool.end());

test('messages table has no plaintext column', async () => {
  const r = await pool.query(
    `SELECT column_name FROM information_schema.columns WHERE table_name='messages'`);
  const cols = r.rows.map((x: any) => x.column_name).sort();
  assert.deepEqual(cols, [
    'ciphertext', 'conversation_id', 'created_at', 'id', 'kind', 'msg_type',
    'recipient_device_id', 'sender_device_id', 'sender_user_id',
  ].sort());
});

test('TEXT_FLAG rejects free text at the schema level', async () => {
  await assert.rejects(pool.query(
    `INSERT INTO security_events(event_type, detector_version, payload)
     VALUES ('TEXT_FLAG','t','{"category":"OTP_SCAM","snippet":"your otp is 1234"}')`));
  await assert.rejects(pool.query(
    `INSERT INTO security_events(event_type, detector_version, payload)
     VALUES ('TEXT_FLAG','t','{"category":"some free text"}')`));
  await assert.rejects(pool.query(
    `INSERT INTO security_events(event_type, detector_version, payload)
     VALUES ('TEXT_FLAG','t','{}')`));
});

test('TEXT_FLAG accepts enum category', async () => {
  const r = await pool.query(
    `INSERT INTO security_events(event_type, detector_version, payload)
     VALUES ('TEXT_FLAG','t','{"category":"OTP_SCAM","mlScore":0.9}') RETURNING event_id`);
  await pool.query('DELETE FROM security_events WHERE event_id=$1', [r.rows[0].event_id]);
});
