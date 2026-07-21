import request from 'supertest';
import fs from 'fs';
import path from 'path';

// Use an isolated throwaway DB for tests.
const TEST_DB = path.join(__dirname, 'test.db');
process.env.ATTACKMAP_DB = TEST_DB;
process.env.JWT_SECRET = 'test-secret';

import { createApp } from '../src/server';

const app = createApp();

afterAll(() => {
  for (const ext of ['', '-wal', '-shm']) {
    const f = TEST_DB + ext;
    if (fs.existsSync(f)) fs.unlinkSync(f);
  }
});

describe('health', () => {
  it('returns ok', async () => {
    const res = await request(app).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body.status).toBe('ok');
  });
});

describe('auth + validation', () => {
  it('rejects registration with a weak password', async () => {
    const res = await request(app).post('/api/auth/register').send({ email: 'a@b.com', password: 'short' });
    expect(res.status).toBe(400);
  });

  it('registers a valid user and returns a token', async () => {
    const res = await request(app).post('/api/auth/register').send({ email: 'user@test.com', password: 'strongpass123' });
    expect(res.status).toBe(201);
    expect(res.body.token).toBeDefined();
    expect(res.body.user.role).toBe('analyst');
  });

  it('rejects a duplicate email', async () => {
    const res = await request(app).post('/api/auth/register').send({ email: 'user@test.com', password: 'strongpass123' });
    expect(res.status).toBe(409);
  });

  it('rejects login with a wrong password', async () => {
    const res = await request(app).post('/api/auth/login').send({ email: 'user@test.com', password: 'wrongpassword' });
    expect(res.status).toBe(401);
  });

  it('logs in with correct credentials', async () => {
    const res = await request(app).post('/api/auth/login').send({ email: 'user@test.com', password: 'strongpass123' });
    expect(res.status).toBe(200);
    expect(res.body.token).toBeDefined();
  });
});

describe('input validation on threat search', () => {
  it('rejects an injection-style query', async () => {
    const res = await request(app).get('/api/threats/search').query({ q: "'; DROP TABLE users;--" });
    expect(res.status).toBe(400);
  });

  it('rejects a malformed CVE id', async () => {
    const res = await request(app).get('/api/threats/cve/not-a-cve');
    expect(res.status).toBe(400);
  });
});

describe('RBAC', () => {
  it('blocks the admin-only audit route without a token', async () => {
    const res = await request(app).get('/api/threats/audit');
    expect(res.status).toBe(401);
  });

  it('blocks the audit route for a non-admin user', async () => {
    const login = await request(app).post('/api/auth/login').send({ email: 'user@test.com', password: 'strongpass123' });
    const res = await request(app).get('/api/threats/audit').set('Authorization', `Bearer ${login.body.token}`);
    expect(res.status).toBe(403);
  });
});
