import 'dotenv/config';

function env(key: string, fallback?: string): string {
  const v = process.env[key] ?? fallback;
  if (v === undefined || v === '') throw new Error(`Missing required env var: ${key}`);
  return v;
}

export const config = {
  port: Number(env('PORT', '8080')),
  databaseUrl: env('DATABASE_URL'),
  userJwtSecret: env('USER_JWT_SECRET'),
  adminJwtSecret: env('ADMIN_JWT_SECRET'),
  fileDir: env('FILE_DIR', './data/files'),
  maxFileBytes: Number(env('MAX_FILE_BYTES', String(10 * 1024 * 1024))),
  corsOrigins: env('CORS_ORIGINS', 'http://localhost:5173').split(','),
  firebaseServiceAccountPath: process.env.FIREBASE_SERVICE_ACCOUNT_PATH || '',
};

if (config.userJwtSecret === config.adminJwtSecret) {
  throw new Error('USER_JWT_SECRET and ADMIN_JWT_SECRET must be different');
}
