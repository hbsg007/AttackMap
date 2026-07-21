import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import rateLimit from 'express-rate-limit';
import dotenv from 'dotenv';
import { initDb } from './db';
import authRoutes from './routes/auth';
import threatRoutes from './routes/threats';

dotenv.config();

export function createApp() {
  initDb();
  const app = express();

  app.use(cors());
  app.use(express.json({ limit: '64kb' })); // cap body size — basic abuse protection

  // Lightweight request logger (security/audit visibility).
  app.use((req: Request, _res: Response, next: NextFunction) => {
    console.log(`${new Date().toISOString()} ${req.method} ${req.path}`);
    next();
  });

  // Global rate limit: protects the API and the upstream NVD quota from abuse.
  const limiter = rateLimit({
    windowMs: 60 * 1000,
    max: 60,                       // 60 requests/min/IP
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests — please slow down.' },
  });
  app.use('/api/', limiter);

  // Stricter limiter on auth to blunt credential-stuffing / brute force.
  const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20 });
  app.use('/api/auth/', authLimiter);

  app.get('/api/health', (_req, res) => res.json({ status: 'ok' }));
  app.use('/api/auth', authRoutes);
  app.use('/api/threats', threatRoutes);

  return app;
}

// Only listen when run directly (tests import createApp without binding a port).
if (require.main === module) {
  const PORT = Number(process.env.PORT) || 4000;
  createApp().listen(PORT, () => console.log(`AttackMap API on http://localhost:${PORT}`));
}
