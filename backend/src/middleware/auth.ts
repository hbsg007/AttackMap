import { Request, Response, NextFunction } from 'express';
import jwt from 'jsonwebtoken';

/**
 * Security middleware: authentication + role-based access control (RBAC).
 *
 * - requireAuth   : verifies a JWT bearer token, attaches the user to req.
 * - requireRole   : gates a route to a specific role (e.g. 'admin').
 *
 * JWT secret comes from env; a dev default is provided but the README instructs
 * setting JWT_SECRET in production.
 */

const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-insecure-secret-change-me';

export interface AuthedUser {
  id: number;
  email: string;
  role: string;
}

// Express request augmented with the authenticated user.
export interface AuthedRequest extends Request {
  user?: AuthedUser;
}

export function signToken(user: AuthedUser): string {
  return jwt.sign(user, JWT_SECRET, { expiresIn: '12h' });
}

export function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Missing or malformed Authorization header' });
    return;
  }
  const token = header.slice('Bearer '.length);
  try {
    const payload = jwt.verify(token, JWT_SECRET) as AuthedUser;
    req.user = { id: payload.id, email: payload.email, role: payload.role };
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

export function requireRole(role: string) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }
    if (req.user.role !== role) {
      res.status(403).json({ error: `Forbidden: requires ${role} role` });
      return;
    }
    next();
  };
}
