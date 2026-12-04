import argon2 from 'argon2';
import { pool } from '../src/db';

(async () => {
  const [username, password] = process.argv.slice(2);
  if (!username || !password || password.length < 10) {
    console.error('Usage: npm run seed:admin -- <username> <password (min 10 chars)>');
    process.exit(1);
  }
  const hash = await argon2.hash(password, { type: argon2.argon2id });
  await pool.query(
    `INSERT INTO admin_users(username, password_hash) VALUES ($1,$2)
     ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash`,
    [username, hash]);
  console.log(`Admin '${username}' created/updated.`);
  await pool.end();
})().catch((e) => { console.error(e); process.exit(1); });
