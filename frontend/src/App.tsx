import { useState } from 'react'
import type { SearchResponse, Cve, AuthUser } from './types'
import CveModal from './CveModal'

const EXAMPLES = ['log4j', 'openssl', 'kubernetes', 'wordpress', 'chrome']
type View = 'search' | 'compare' | 'vendors' | 'timeline' | 'watchlist'

export default function App() {
  const [view, setView] = useState<View>('search')
  const [data, setData] = useState<SearchResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const [compareIds, setCompareIds] = useState<string[]>([])
  const [token, setToken] = useState<string | null>(null)
  const [user, setUser] = useState<AuthUser | null>(null)

  async function runSearch(term: string) {
    const q = term.trim()
    if (q.length < 2) return
    setLoading(true); setError(null); setView('search')
    try {
      const res = await fetch(`/api/threats/search?q=${encodeURIComponent(q)}&limit=40`)
      if (!res.ok) { const b = await res.json().catch(() => ({})); throw new Error(b.error || 'Search failed') }
      setData(await res.json())
    } catch (e) { setError((e as Error).message); setData(null) }
    finally { setLoading(false) }
  }

  function toggleCompare(id: string, e: React.MouseEvent) {
    e.stopPropagation()
    setCompareIds(prev => prev.includes(id) ? prev.filter(x => x !== id) : prev.length < 3 ? [...prev, id] : prev)
  }

  const navItems: [View, string][] = [
    ['search', 'Search'],
    ['compare', `Compare${compareIds.length ? ` (${compareIds.length})` : ''}`],
    ['vendors', 'Top vendors'],
    ['timeline', 'Timeline'],
    ['watchlist', 'Watchlist'],
  ]

  return (
    <div className="shell">
      <nav className="rail">
        <div className="mark">
          <span className="orb" />
          <span className="name">Attack<b>Map</b></span>
        </div>
        {navItems.map(([v, label]) => (
          <button key={v} className={`navbtn ${view === v ? 'active' : ''}`} onClick={() => setView(v)}>
            <span className="dot" />{label}
          </button>
        ))}
        <div className="rail-foot">
          {user ? (
            <>
              <div className="rail-user">Signed in as <b>{user.email}</b></div>
              <button className="link-btn" onClick={() => { setUser(null); setToken(null) }}>Sign out</button>
            </>
          ) : <div className="rail-user">Not signed in</div>}
          <div style={{ marginTop: 10 }}>Live data · NVD</div>
        </div>
      </nav>

      <main className="work">
        {view === 'search' && (
          <SearchView data={data} loading={loading} error={error} runSearch={runSearch}
            setSelected={setSelected} compareIds={compareIds} toggleCompare={toggleCompare} />
        )}
        {view === 'compare' && <CompareView ids={compareIds} clear={() => setCompareIds([])} />}
        {view === 'vendors' && <VendorsView data={data} onSearch={runSearch} />}
        {view === 'timeline' && <TimelineView data={data} onSearch={runSearch} />}
        {view === 'watchlist' && (
          <WatchlistView token={token} user={user}
            onAuth={(t: string, u: AuthUser) => { setToken(t); setUser(u) }} openCve={setSelected} />
        )}
      </main>

      {selected && <CveModal id={selected} onClose={() => setSelected(null)} />}
    </div>
  )
}

interface SearchViewProps {
  data: SearchResponse | null; loading: boolean; error: string | null;
  runSearch: (q: string) => void; setSelected: (id: string) => void;
  compareIds: string[]; toggleCompare: (id: string, e: React.MouseEvent) => void;
}

function SearchView({ data, loading, error, runSearch, setSelected, compareIds, toggleCompare }: SearchViewProps) {
  const [query, setQuery] = useState('')
  const breakdown = data?.breakdown || {}
  return (
    <>
      <div className="view-head">
        <div className="eyebrow">Threat Intelligence</div>
        <div className="view-title">Vulnerability Search</div>
        <div className="view-sub">Query the live U.S. National Vulnerability Database by product, vendor, or technology.</div>
      </div>

      <div className="searchbar">
        <input value={query} onChange={e => setQuery(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && runSearch(query)}
          placeholder="e.g. openssl, kubernetes, log4j" />
        <button className="btn" onClick={() => runSearch(query)} disabled={loading || query.trim().length < 2}>
          {loading ? 'Scanning' : 'Search'}
        </button>
      </div>
      <div className="chips">
        {EXAMPLES.map(ex => <span key={ex} className="chip" onClick={() => { setQuery(ex); runSearch(ex) }}>{ex}</span>)}
      </div>

      {error && <div className="errbar">{error}</div>}
      {!data && !loading && !error && (
        <div className="empty"><div className="big">No active query</div>Search a technology to pull live CVE data.</div>
      )}
      {loading && <div className="empty"><span className="spin" />Querying live NVD threat feed…</div>}

      {data && !loading && (
        <>
          <div className="kpis">
            <div className="kpi t"><div className="label">Total CVEs</div><div className="value mono">{data.count}</div></div>
            <div className="kpi c"><div className="label">Critical</div><div className="value mono">{breakdown.CRITICAL || 0}</div></div>
            <div className="kpi h"><div className="label">High</div><div className="value mono">{breakdown.HIGH || 0}</div></div>
            <div className="kpi m"><div className="label">Medium</div><div className="value mono">{breakdown.MEDIUM || 0}</div></div>
            <div className="kpi l"><div className="label">Low</div><div className="value mono">{breakdown.LOW || 0}</div></div>
          </div>

          <div className="card">
            <h3>Vulnerabilities for "{data.query}" <span className="tiny">select up to 3 to compare</span></h3>
            <div className="cve-list">
              {data.cves.map((c: Cve) => (
                <div key={c.id} className="cve-row" onClick={() => setSelected(c.id)}>
                  <button className="chip checkbtn" onClick={e => toggleCompare(c.id, e)}
                    style={{ borderColor: compareIds.includes(c.id) ? 'var(--violet)' : undefined,
                      color: compareIds.includes(c.id) ? 'var(--violet-soft)' : undefined }}>
                    {compareIds.includes(c.id) ? '✓ added' : '+ compare'}
                  </button>
                  <div className="top">
                    <span className="cve-id">{c.id}</span>
                    <span className={`sev ${c.severity}`}>{c.severity}{c.score !== null ? ` ${c.score}` : ''}</span>
                  </div>
                  <div className="cve-desc">{c.description.slice(0, 140)}{c.description.length > 140 ? '…' : ''}</div>
                  <div className="cve-meta">
                    <span className="pill expo">{c.exploitability.rating}</span>
                    <span className="pill">{c.exploitability.attackVector}</span>
                    <span className="pill">{c.published.slice(0, 4)}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </>
  )
}

function CompareView({ ids, clear }: { ids: string[]; clear: () => void }) {
  const [cves, setCves] = useState<Cve[] | null>(null)
  const [loading, setLoading] = useState(false)

  async function load() {
    if (ids.length < 2) return
    setLoading(true)
    try {
      const res = await fetch(`/api/threats/compare?ids=${ids.join(',')}`)
      const d = await res.json()
      setCves(d.cves || [])
    } finally { setLoading(false) }
  }

  return (
    <>
      <div className="view-head">
        <div className="eyebrow">Side by side</div>
        <div className="view-title">Compare CVEs</div>
        <div className="view-sub">Add 2–3 CVEs from the search view, then compare severity and exploitability.</div>
      </div>
      {ids.length < 2 ? (
        <div className="empty"><div className="big">Nothing to compare yet</div>Go to Search and tap "+ compare" on 2–3 vulnerabilities.</div>
      ) : (
        <>
          <div className="searchbar">
            <div className="mono" style={{ flex: 1, color: 'var(--muted)', alignSelf: 'center' }}>{ids.join('  ·  ')}</div>
            <button className="btn" onClick={load} disabled={loading}>{loading ? 'Loading' : 'Compare'}</button>
            <button className="btn ghost" onClick={() => { clear(); setCves(null) }}>Clear</button>
          </div>
          {cves && (
            <div className={`cmp-grid cmp-${cves.length}`}>
              {cves.map(c => (
                <div key={c.id} className="cmp-col">
                  <div className="cid">{c.id}</div>
                  <div className="cmp-attr"><span className="k">Severity</span><span className="v"><span className={`sev ${c.severity}`}>{c.severity}</span></span></div>
                  <div className="cmp-attr"><span className="k">CVSS</span><span className="v">{c.score ?? '—'}</span></div>
                  <div className="cmp-attr"><span className="k">Exploit</span><span className="v">{c.exploitability.rating}</span></div>
                  <div className="cmp-attr"><span className="k">Vector</span><span className="v">{c.exploitability.attackVector}</span></div>
                  <div className="cmp-attr"><span className="k">Complexity</span><span className="v">{c.exploitability.complexity}</span></div>
                  <div className="cmp-attr"><span className="k">Privileges</span><span className="v">{c.exploitability.privilegesRequired}</span></div>
                  <div className="cmp-attr"><span className="k">Published</span><span className="v">{c.published.slice(0, 10)}</span></div>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </>
  )
}

function VendorsView({ data, onSearch }: { data: SearchResponse | null; onSearch: (q: string) => void }) {
  const vendors = data?.vendors || []
  const max = vendors.length ? vendors[0].count : 1
  return (
    <>
      <div className="view-head">
        <div className="eyebrow">Exposure ranking</div>
        <div className="view-title">Top Affected Vendors</div>
        <div className="view-sub">Vendors most frequently named in the current results{data ? ` for "${data.query}"` : ''}.</div>
      </div>
      {!data ? (
        <div className="empty"><div className="big">Run a search first</div>
          <button className="btn" style={{ marginTop: 14, padding: '10px 20px' }} onClick={() => onSearch('apache')}>Try "apache"</button></div>
      ) : vendors.length === 0 ? (
        <div className="empty">No known vendors detected in these results.</div>
      ) : (
        <div className="card">
          <h3>Vendor frequency</h3>
          {vendors.map(v => (
            <div key={v.vendor} className="vbar-row">
              <span className="vbar-name">{v.vendor}</span>
              <span className="vbar-track"><span className="vbar-fill" style={{ width: `${(v.count / max) * 100}%` }} /></span>
              <span className="vbar-count">{v.count}</span>
            </div>
          ))}
        </div>
      )}
    </>
  )
}

function TimelineView({ data, onSearch }: { data: SearchResponse | null; onSearch: (q: string) => void }) {
  const tl = data?.timeline || []
  const max = tl.reduce((m, t) => Math.max(m, t.count), 1)
  return (
    <>
      <div className="view-head">
        <div className="eyebrow">Disclosure history</div>
        <div className="view-title">Vulnerabilities Over Time</div>
        <div className="view-sub">CVE disclosures grouped by publication year{data ? ` for "${data.query}"` : ''}.</div>
      </div>
      {!data ? (
        <div className="empty"><div className="big">Run a search first</div>
          <button className="btn" style={{ marginTop: 14, padding: '10px 20px' }} onClick={() => onSearch('openssl')}>Try "openssl"</button></div>
      ) : tl.length === 0 ? (
        <div className="empty">No dated CVEs to chart.</div>
      ) : (
        <div className="card">
          <h3>By publication year</h3>
          <div style={{ display: 'flex', alignItems: 'flex-end', gap: 10, height: 220, padding: '10px 0' }}>
            {tl.map(t => (
              <div key={t.year} style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 7 }}>
                <span className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>{t.count}</span>
                <div style={{ width: '70%', height: `${(t.count / max) * 160}px`,
                  background: 'linear-gradient(180deg, var(--violet), #5a3fd6)', borderRadius: '5px 5px 0 0',
                  boxShadow: '0 0 14px rgba(124,92,255,.35)' }} />
                <span className="mono" style={{ fontSize: 10.5, color: 'var(--dim)' }}>{t.year}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </>
  )
}

interface WatchProps { token: string | null; user: AuthUser | null; onAuth: (t: string, u: AuthUser) => void; openCve: (id: string) => void; }

function WatchlistView({ token, user, onAuth, openCve }: WatchProps) {
  const [email, setEmail] = useState(''); const [password, setPassword] = useState('')
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [err, setErr] = useState<string | null>(null)
  const [items, setItems] = useState<{ term: string }[]>([])
  const [term, setTerm] = useState('')

  async function submit() {
    setErr(null)
    try {
      const res = await fetch(`/api/auth/${mode}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      })
      const d = await res.json()
      if (!res.ok) throw new Error(d.error || 'Failed')
      onAuth(d.token, d.user)
    } catch (e) { setErr((e as Error).message) }
  }

  async function loadList(t: string) {
    const res = await fetch('/api/threats/watchlist', { headers: { Authorization: `Bearer ${t}` } })
    if (res.ok) setItems((await res.json()).watchlist)
  }
  async function addTerm() {
    if (term.trim().length < 2 || !token) return
    await fetch('/api/threats/watchlist', {
      method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ term: term.trim() }),
    })
    setTerm(''); loadList(token)
  }

  return (
    <>
      <div className="view-head">
        <div className="eyebrow">Personalized</div>
        <div className="view-title">My Watchlist</div>
        <div className="view-sub">Sign in to save technologies and CVEs you want to track.</div>
      </div>

      {!user ? (
        <div className="card auth-card">
          <h3>{mode === 'login' ? 'Sign in' : 'Create account'}</h3>
          {err && <div className="errbar">{err}</div>}
          <div className="field"><label>Email</label>
            <input value={email} onChange={e => setEmail(e.target.value)} placeholder="you@example.com" /></div>
          <div className="field"><label>Password (min 8 chars)</label>
            <input type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder="********" /></div>
          <button className="btn" style={{ width: '100%', padding: '12px 0' }} onClick={submit}>
            {mode === 'login' ? 'Sign in' : 'Create account'}
          </button>
          <div className="auth-toggle">
            {mode === 'login' ? 'No account? ' : 'Have an account? '}
            <button className="link-btn" onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setErr(null) }}>
              {mode === 'login' ? 'Create one' : 'Sign in'}
            </button>
          </div>
        </div>
      ) : (
        <>
          <div className="watch-add">
            <input className="field" style={{ flex: 1, marginBottom: 0 }} value={term} onChange={e => setTerm(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && addTerm()} placeholder="Add a technology or CVE to track" />
            <button className="btn" onClick={addTerm}>Add</button>
            <button className="btn ghost" onClick={() => token && loadList(token)}>Refresh</button>
          </div>
          {items.length === 0 ? (
            <div className="empty">Your watchlist is empty. Add a technology above.</div>
          ) : items.map(it => (
            <div key={it.term} className="watch-item">
              <span className="mono">{it.term}</span>
              <button className="link-btn" onClick={() => openCve(it.term)}>open</button>
            </div>
          ))}
        </>
      )}
    </>
  )
}
