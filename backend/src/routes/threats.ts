import { Router, Response } from 'express';
import { z } from 'zod';
import { searchCves, getCve, severityBreakdown, vendorLeaderboard, timeline } from '../services/threatIntel';
import { summarizeCve } from '../services/aiInsight';
import { requireAuth, requireRole, AuthedRequest } from '../middleware/auth';
import { db, audit } from '../db';

const router = Router();

// Validate the search keyword: alphanumeric, dots, dashes, spaces only.
const searchSchema = z.object({
  q: z.string().min(2).max(60).regex(/^[\w.\- ]+$/, 'Invalid characters in query'),
  limit: z.coerce.number().int().min(1).max(40).optional(),
});

const cveIdSchema = z.object({
  id: z.string().regex(/^CVE-\d{4}-\d{4,7}$/i, 'Not a valid CVE id'),
});

/** GET /api/threats/search?q=fastapi — live CVE search + severity analytics. */
router.get('/search', async (req: AuthedRequest, res: Response) => {
  const parsed = searchSchema.safeParse(req.query);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0].message });
    return;
  }
  try {
    const cves = await searchCves(parsed.data.q, parsed.data.limit ?? 20);
    res.json({
      query: parsed.data.q,
      count: cves.length,
      breakdown: severityBreakdown(cves),
      vendors: vendorLeaderboard(cves),
      timeline: timeline(cves),
      cves,
    });
  } catch (e) {
    res.status(502).json({ error: 'Upstream NVD request failed', detail: (e as Error).message });
  }
});

/** GET /api/threats/cve/:id — single CVE with AI plain-language summary. */
router.get('/cve/:id', async (req: AuthedRequest, res: Response) => {
  const parsed = cveIdSchema.safeParse({ id: req.params.id });
  if (!parsed.success) {
    res.status(400).json({ error: 'Invalid CVE id format (expected CVE-YYYY-NNNN)' });
    return;
  }
  try {
    const cve = await getCve(parsed.data.id);
    if (!cve) {
      res.status(404).json({ error: 'CVE not found' });
      return;
    }
    const summary = await summarizeCve(cve);
    res.json({ cve, summary });
  } catch (e) {
    res.status(502).json({ error: 'Upstream NVD request failed', detail: (e as Error).message });
  }
});

/** GET /api/threats/compare?ids=CVE-..,CVE-.. — side-by-side comparison. */
router.get('/compare', async (req: AuthedRequest, res: Response) => {
  const raw = String(req.query.ids || '');
  const ids = raw.split(',').map(s => s.trim()).filter(Boolean).slice(0, 3);
  if (ids.length < 2) {
    res.status(400).json({ error: 'Provide 2-3 comma-separated CVE ids' });
    return;
  }
  for (const id of ids) {
    if (!/^CVE-\d{4}-\d{4,7}$/i.test(id)) {
      res.status(400).json({ error: `Invalid CVE id: ${id}` });
      return;
    }
  }
  try {
    const results = await Promise.all(ids.map(id => getCve(id)));
    res.json({ cves: results.filter(Boolean) });
  } catch (e) {
    res.status(502).json({ error: 'Upstream NVD request failed', detail: (e as Error).message });
  }
});

/** Watchlist (requires auth) — personalized dashboard. */
router.get('/watchlist', requireAuth, (req: AuthedRequest, res: Response) => {
  const rows = db.all('SELECT term, created_at FROM watchlist WHERE user_id=? ORDER BY created_at DESC', [req.user!.id]);
  res.json({ watchlist: rows });
});

router.post('/watchlist', requireAuth, (req: AuthedRequest, res: Response) => {
  const term = z.string().min(2).max(60).safeParse(req.body?.term);
  if (!term.success) {
    res.status(400).json({ error: 'Invalid term' });
    return;
  }
  try {
    db.run('INSERT OR IGNORE INTO watchlist (user_id, term) VALUES (?,?)', [req.user!.id, term.data]);
    audit(req.user!.id, 'watch_add', term.data, req.ip || '');
    res.status(201).json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'Could not save term' });
  }
});

/** Admin-only: view the security audit log (RBAC demonstration). */
router.get('/audit', requireAuth, requireRole('admin'), (_req: AuthedRequest, res: Response) => {
  const rows = db.all('SELECT user_id, action, detail, ip, created_at FROM audit_log ORDER BY created_at DESC LIMIT 100');
  res.json({ audit: rows });
});

export default router;
