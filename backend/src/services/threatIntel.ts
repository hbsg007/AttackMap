import axios from 'axios';
import { db } from '../db';

/**
 * Threat intelligence service.
 *
 * Wraps the live NVD (National Vulnerability Database) REST API — real,
 * authoritative CVE data, free, no key required. Responses are cached in
 * SQLite to respect NVD's rate limits (5 req / 30s unauthenticated) and to
 * keep the dashboard fast.
 */

const NVD_BASE = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const CACHE_TTL_MS = 1000 * 60 * 30; // 30 minutes
const UA = { 'User-Agent': 'attackmap/1.0' };

export interface NormalizedCve {
  id: string;
  published: string;
  lastModified: string;
  description: string;
  severity: string;          // CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
  score: number | null;      // CVSS base score 0-10
  vector: string | null;
  references: string[];
  exploitability: ExploitProfile;
}

/**
 * Exploitability profile, decoded from the real CVSS vector string NVD returns.
 * This is genuine threat context — how easy a vulnerability is to actually
 * exploit — not a made-up number.
 */
export interface ExploitProfile {
  attackVector: string;      // NETWORK | ADJACENT | LOCAL | PHYSICAL
  complexity: string;        // LOW | HIGH
  privilegesRequired: string;// NONE | LOW | HIGH
  userInteraction: string;   // NONE | REQUIRED
  rating: string;            // 'Critical exposure' | 'High' | 'Moderate' | 'Limited'
}

const AV_MAP: Record<string, string> = { N: 'NETWORK', A: 'ADJACENT', L: 'LOCAL', P: 'PHYSICAL' };
const LH_MAP: Record<string, string> = { L: 'LOW', H: 'HIGH' };
const PR_MAP: Record<string, string> = { N: 'NONE', L: 'LOW', H: 'HIGH' };
const UI_MAP: Record<string, string> = { N: 'NONE', R: 'REQUIRED' };

function decodeExploitability(vector: string | null): ExploitProfile {
  // Parse CVSS v3 vector e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/...
  const parts: Record<string, string> = {};
  if (vector) {
    for (const seg of vector.split('/')) {
      const [k, v] = seg.split(':');
      if (k && v) parts[k] = v;
    }
  }
  const av = AV_MAP[parts.AV] || 'UNKNOWN';
  const ac = LH_MAP[parts.AC] || 'UNKNOWN';
  const pr = PR_MAP[parts.PR] || 'UNKNOWN';
  const ui = UI_MAP[parts.UI] || 'UNKNOWN';

  // "Most exploitable" = remotely reachable, low complexity, no privileges, no user interaction.
  let rating = 'Limited';
  if (av === 'NETWORK' && ac === 'LOW' && pr === 'NONE' && ui === 'NONE') rating = 'Critical exposure';
  else if (av === 'NETWORK' && (pr === 'NONE' || ac === 'LOW')) rating = 'High';
  else if (av === 'NETWORK' || av === 'ADJACENT') rating = 'Moderate';

  return { attackVector: av, complexity: ac, privilegesRequired: pr, userInteraction: ui, rating };
}

function readCache(key: string): any | null {
  const row = db.get('SELECT payload, fetched_at FROM cve_cache WHERE cache_key=?', [key]) as
    | { payload: string; fetched_at: string }
    | undefined;
  if (!row) return null;
  const age = Date.now() - new Date(row.fetched_at + 'Z').getTime();
  if (age > CACHE_TTL_MS) return null;
  return JSON.parse(row.payload);
}

function writeCache(key: string, payload: any): void {
  db.run(
    `INSERT INTO cve_cache (cache_key, payload, fetched_at) VALUES (?,?,datetime('now'))
     ON CONFLICT(cache_key) DO UPDATE SET payload=excluded.payload, fetched_at=excluded.fetched_at`,
    [key, JSON.stringify(payload)]
  );
}

function normalize(item: any): NormalizedCve {
  const cve = item.cve;
  const metrics = cve.metrics || {};
  // Prefer CVSS v3.1, fall back to v3.0, then v2.
  const metricArr =
    metrics.cvssMetricV31 || metrics.cvssMetricV30 || metrics.cvssMetricV2 || [];
  const m = metricArr[0]?.cvssData;
  const severity = m?.baseSeverity || metricArr[0]?.baseSeverity || 'UNKNOWN';
  const enDesc =
    (cve.descriptions || []).find((d: any) => d.lang === 'en')?.value || 'No description available.';
  return {
    id: cve.id,
    published: cve.published,
    lastModified: cve.lastModified,
    description: enDesc,
    severity: (severity || 'UNKNOWN').toUpperCase(),
    score: m?.baseScore ?? null,
    vector: m?.vectorString ?? null,
    references: (cve.references || []).slice(0, 5).map((r: any) => r.url),
    exploitability: decodeExploitability(m?.vectorString ?? null),
  };
}

/** Aggregate top affected vendors from CVE descriptions (real text from NVD). */
export function vendorLeaderboard(cves: NormalizedCve[], topN = 8): { vendor: string; count: number }[] {
  // Common vendor/product tokens to detect in descriptions — extend as needed.
  const known = [
    'Microsoft', 'Apple', 'Google', 'Adobe', 'Oracle', 'Cisco', 'Apache', 'Linux',
    'IBM', 'VMware', 'WordPress', 'OpenSSL', 'Mozilla', 'Samsung', 'Intel', 'Dell',
    'Fortinet', 'Atlassian', 'Jenkins', 'Drupal', 'PHP', 'Node.js', 'Django',
  ];
  const counts: Record<string, number> = {};
  for (const c of cves) {
    const text = (c.id + ' ' + c.description).toLowerCase();
    for (const v of known) {
      if (text.includes(v.toLowerCase())) counts[v] = (counts[v] || 0) + 1;
    }
  }
  return Object.entries(counts)
    .map(([vendor, count]) => ({ vendor, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, topN);
}

/** Group CVEs by publication year for a real "vulnerabilities over time" view. */
export function timeline(cves: NormalizedCve[]): { year: string; count: number }[] {
  const byYear: Record<string, number> = {};
  for (const c of cves) {
    const year = c.published.slice(0, 4);
    if (year) byYear[year] = (byYear[year] || 0) + 1;
  }
  return Object.entries(byYear)
    .map(([year, count]) => ({ year, count }))
    .sort((a, b) => a.year.localeCompare(b.year));
}

export async function searchCves(keyword: string, limit = 20): Promise<NormalizedCve[]> {
  const key = `search:${keyword.toLowerCase()}:${limit}`;
  const cached = readCache(key);
  if (cached) return cached;

  const res = await axios.get(NVD_BASE, {
    params: { keywordSearch: keyword, resultsPerPage: limit },
    headers: UA,
    timeout: 25000,
  });
  const items = (res.data.vulnerabilities || []).map(normalize);
  writeCache(key, items);
  return items;
}

export async function getCve(id: string): Promise<NormalizedCve | null> {
  const key = `cve:${id.toUpperCase()}`;
  const cached = readCache(key);
  if (cached) return cached;

  const res = await axios.get(NVD_BASE, {
    params: { cveId: id.toUpperCase() },
    headers: UA,
    timeout: 25000,
  });
  const items = res.data.vulnerabilities || [];
  if (items.length === 0) return null;
  const normalized = normalize(items[0]);
  writeCache(key, normalized);
  return normalized;
}

/** Aggregate severity counts for the dashboard analytics view. */
export function severityBreakdown(cves: NormalizedCve[]): Record<string, number> {
  const counts: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
  for (const c of cves) counts[c.severity] = (counts[c.severity] || 0) + 1;
  return counts;
}
