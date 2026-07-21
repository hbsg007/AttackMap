export interface ExploitProfile {
  attackVector: string;
  complexity: string;
  privilegesRequired: string;
  userInteraction: string;
  rating: string;
}

export interface Cve {
  id: string;
  published: string;
  lastModified: string;
  description: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  score: number | null;
  vector: string | null;
  references: string[];
  exploitability: ExploitProfile;
}

export interface SearchResponse {
  query: string;
  count: number;
  breakdown: Record<string, number>;
  vendors: { vendor: string; count: number }[];
  timeline: { year: string; count: number }[];
  cves: Cve[];
}

export interface ThreatSummary {
  plain: string;
  risk: string;
  action: string;
  source: string;
}

export interface CveDetail {
  cve: Cve;
  summary: ThreatSummary;
}

export interface AuthUser { id: number; email: string; role: string; }
