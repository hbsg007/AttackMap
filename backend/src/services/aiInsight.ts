import axios from 'axios';
import { NormalizedCve } from './threatIntel';

/**
 * AI insight service.
 *
 * Turns a structured CVE record into a plain-language explanation for
 * non-technical readers. Uses OpenAI when OPENAI_API_KEY is set; otherwise a
 * deterministic rule-based generator that reads the SAME structured fields,
 * so the feature works fully offline and is safe to demo.
 *
 * It analyzes structured threat data — it is not a free-form chatbot.
 */

export interface ThreatSummary {
  plain: string;       // non-technical explanation
  risk: string;        // one-line risk framing
  action: string;      // recommended action
  source: string;      // 'openai' | 'rule-based'
}

export async function summarizeCve(cve: NormalizedCve): Promise<ThreatSummary> {
  if (process.env.OPENAI_API_KEY) {
    try {
      return await llmSummary(cve);
    } catch (e) {
      // fall through to rule-based on any failure
      console.warn('[ai] LLM failed, using rule-based summary:', (e as Error).message);
    }
  }
  return ruleSummary(cve);
}

async function llmSummary(cve: NormalizedCve): Promise<ThreatSummary> {
  const prompt =
    `You are a security analyst writing for non-technical readers. Using ONLY this ` +
    `structured CVE data, explain in 2 plain sentences what the vulnerability is and why ` +
    `it matters, then give a one-line risk level and a one-line recommended action. ` +
    `Do not invent details.\n\nDATA: ${JSON.stringify(cve)}\n\n` +
    `Respond as JSON: {"plain":"...","risk":"...","action":"..."}`;

  const res = await axios.post(
    'https://api.openai.com/v1/chat/completions',
    {
      model: 'gpt-4o-mini',
      messages: [{ role: 'user', content: prompt }],
      temperature: 0.3,
      response_format: { type: 'json_object' },
    },
    {
      headers: {
        Authorization: `Bearer ${process.env.OPENAI_API_KEY}`,
        'Content-Type': 'application/json',
      },
      timeout: 20000,
    }
  );
  const parsed = JSON.parse(res.data.choices[0].message.content);
  return { ...parsed, source: 'openai' };
}

function ruleSummary(cve: NormalizedCve): ThreatSummary {
  const score = cve.score ?? 0;
  const sev = cve.severity;

  const riskLine =
    sev === 'CRITICAL'
      ? `Critical risk (CVSS ${score}) — exploitation could fully compromise affected systems.`
      : sev === 'HIGH'
      ? `High risk (CVSS ${score}) — could lead to serious data exposure or system compromise.`
      : sev === 'MEDIUM'
      ? `Moderate risk (CVSS ${score}) — exploitable under some conditions.`
      : sev === 'LOW'
      ? `Low risk (CVSS ${score}) — limited impact.`
      : `Risk not yet scored — treat with caution until analyzed.`;

  // Pull a short, human-readable gist from the technical description.
  const firstSentence = cve.description.split(/(?<=\.)\s/)[0];
  const plain =
    `${cve.id} is a security vulnerability published ${cve.published.slice(0, 10)}. ` +
    `In plain terms: ${firstSentence} ` +
    `It is rated ${sev}${cve.score !== null ? ` with a severity score of ${cve.score} out of 10` : ''}.`;

  const action =
    sev === 'CRITICAL' || sev === 'HIGH'
      ? 'Patch or update affected software immediately and check vendor advisories in the references.'
      : sev === 'UNKNOWN'
      ? 'Monitor the CVE for an official severity score and vendor guidance before acting.'
      : 'Apply the vendor patch during your normal update cycle and monitor for changes.';

  return { plain, risk: riskLine, action, source: 'rule-based' };
}
