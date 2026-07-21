import { Database } from 'node-sqlite3-wasm';
import path from 'path';
import fs from 'fs';

/**
 * Database layer.
 *
 * Uses node-sqlite3-wasm — a pure-WebAssembly SQLite build that requires NO
 * native compilation, so it installs cleanly on any Node version / platform.
 *
 * The schema is standard SQL and ports directly to PostgreSQL for production
 * (AUTOINCREMENT -> SERIAL, datetime('now') -> now(), TEXT timestamps -> TIMESTAMPTZ).
 */

const DB_PATH = process.env.ATTACKMAP_DB || path.join(__dirname, '..', '..', 'data', 'attackmap.db');

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

export const db = new Database(DB_PATH);

export function initDb(): void {
  db.run(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'analyst',
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`);
  db.run(`CREATE TABLE IF NOT EXISTS cve_cache (
      cache_key TEXT PRIMARY KEY,
      payload TEXT NOT NULL,
      fetched_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`);
  db.run(`CREATE TABLE IF NOT EXISTS watchlist (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      term TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(user_id, term)
    )`);
  db.run(`CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      action TEXT NOT NULL,
      detail TEXT,
      ip TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    )`);
  db.run('CREATE INDEX IF NOT EXISTS idx_watchlist_user ON watchlist(user_id)');
  db.run('CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id, created_at DESC)');
}

export function audit(userId: number | null, action: string, detail: string, ip: string): void {
  db.run('INSERT INTO audit_log (user_id, action, detail, ip) VALUES (?,?,?,?)', [userId, action, detail, ip]);
}
