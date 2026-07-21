import { useEffect, useState } from 'react'
import type { CveDetail } from './types'

const SEV_COLOR: Record<string, string> = {
  CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--med)', LOW: 'var(--low)', UNKNOWN: 'var(--unknown)',
}
const RATING_CLASS: Record<string, string> = {
  'Critical exposure': 'crit', 'High': 'high', 'Moderate': 'mod', 'Limited': 'lim',
}

export default function CveModal({ id, onClose }: { id: string; onClose: () => void }) {
  const [data, setData] = useState<CveDetail | null>(null)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)

  useEffect(() => {
    let alive = true
    setLoading(true)
    fetch(`/api/threats/cve/${id}`)
      .then(r => r.ok ? r.json() : Promise.reject(new Error('not found')))
      .then(d => { if (alive) { setData(d); setLoading(false) } })
      .catch(() => { if (alive) { setErr('Could not load this CVE.'); setLoading(false) } })
    return () => { alive = false }
  }, [id])

  return (
    <div className="overlay" onClick={onClose}>
      <div className="modal" onClick={e => e.stopPropagation()}>
        <button className="x" onClick={onClose} aria-label="Close">✕</button>
        {loading && <div className="empty"><span className="spin" />Analyzing {id}…</div>}
        {err && <div className="empty">{err}</div>}
        {data && (
          <>
            <div className="mid">{data.cve.id}</div>
            <div className="meta">
              Published {data.cve.published.slice(0, 10)}
              <span className="scoreband" style={{ background: 'rgba(255,255,255,.06)', color: SEV_COLOR[data.cve.severity] }}>
                {data.cve.severity}{data.cve.score !== null ? ` · CVSS ${data.cve.score}` : ''}
              </span>
            </div>

            <div className="sect">Exploitability profile</div>
            <div className="expo-grid">
              <div className="expo-cell"><div className="k">Attack vector</div><div className="v">{data.cve.exploitability.attackVector}</div></div>
              <div className="expo-cell"><div className="k">Complexity</div><div className="v">{data.cve.exploitability.complexity}</div></div>
              <div className="expo-cell"><div className="k">Privileges</div><div className="v">{data.cve.exploitability.privilegesRequired}</div></div>
              <div className="expo-cell"><div className="k">User interaction</div><div className="v">{data.cve.exploitability.userInteraction}</div></div>
              <div className={`expo-rating ${RATING_CLASS[data.cve.exploitability.rating] || 'lim'}`}>
                {data.cve.exploitability.rating}
              </div>
            </div>

            <div className="ai-box">
              <div className="lbl">AI threat summary ({data.summary.source})</div>
              <p>{data.summary.plain}</p>
              <p className="risk">⚠ {data.summary.risk}</p>
              <p className="action">→ {data.summary.action}</p>
            </div>

            <div className="sect">Technical description</div>
            <div className="desc-full">{data.cve.description}</div>

            {data.cve.vector && (<><div className="sect">CVSS vector</div>
              <div className="mono" style={{ fontSize: 12, color: 'var(--muted)' }}>{data.cve.vector}</div></>)}

            {data.cve.references.length > 0 && (<><div className="sect">References</div>
              <div className="refs">{data.cve.references.map(r => <a key={r} href={r} target="_blank" rel="noreferrer">{r}</a>)}</div></>)}
          </>
        )}
      </div>
    </div>
  )
}
