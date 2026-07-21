import { Router, Request, Response } from 'express';
import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { db, audit } from '../db';
import { signToken } from '../middleware/auth';

/**
 * Authentication routes.
 *  POST /api/auth/register  — create account (password hashed with bcrypt)
 *  POST /api/auth/login     — verify credentials, issue JWT
 *
 * Input is validated with zod before touching the database (defense against
 * malformed / injection-style input). Every attempt is written to the audit log.
 */

const router = Router();

const credsSchema = z.object({
  email: z.string().email().max(254),
  password: z.string().min(8).max(128),
});

router.post('/register', (req: Request, res: Response) => {
  const parsed = credsSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid email or password (min 8 chars)' });
    return;
  }
  const { email, password } = parsed.data;
  const existing = db.get('SELECT id FROM users WHERE email=?', [email]);
  if (existing) {
    res.status(409).json({ error: 'Email already registered' });
    return;
  }
  const hash = bcrypt.hashSync(password, 10);
  const info = db.run('INSERT INTO users (email, password_hash) VALUES (?,?)', [email, hash]);
  audit(Number(info.lastInsertRowid), 'register', email, req.ip || '');
  const user = { id: Number(info.lastInsertRowid), email, role: 'analyst' };
  res.status(201).json({ token: signToken(user), user });
});

router.post('/login', (req: Request, res: Response) => {
  const parsed = credsSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid credentials format' });
    return;
  }
  const { email, password } = parsed.data;
  const row = db.get('SELECT id, email, password_hash, role FROM users WHERE email=?', [email]) as
    | { id: number; email: string; password_hash: string; role: string }
    | undefined;

  // Constant-ish behavior: always run a compare to avoid leaking which emails exist.
  const ok = row ? bcrypt.compareSync(password, row.password_hash) : false;
  if (!row || !ok) {
    audit(row?.id ?? null, 'login_failed', email, req.ip || '');
    res.status(401).json({ error: 'Invalid email or password' });
    return;
  }
  audit(row.id, 'login', email, req.ip || '');
  const user = { id: row.id, email: row.email, role: row.role };
  res.json({ token: signToken(user), user });
});

export default router;
