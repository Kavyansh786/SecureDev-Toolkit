import React, { useMemo, useState } from 'react'

export default function ScoringResults({ result, onBack }) {
  const scoring = result?.scoring
  const findings = result?.findings || []

  const summary = useMemo(() => {
    if (!scoring) return null
    const { final_score, max_score, penalty, counts } = scoring

    const sevBadge = (label, count, color) => (
      <div style={{
        background: color,
        color: '#0b1220',
        border: '1px solid rgba(148, 163, 184, 0.25)',
        borderRadius: '999px',
        padding: '6px 10px',
        fontWeight: 700,
        fontSize: '12px',
        display: 'inline-flex',
        alignItems: 'center',
        gap: '6px'
      }}>
        <span>{label}:</span>
        <span>{count}</span>
      </div>
    )

    const gaugeColor = final_score >= 80 ? '#22c55e' : final_score >= 60 ? '#eab308' : '#ef4444'

    return (
      <div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '16px', flexWrap: 'wrap' }}>
          <div style={{
            background: 'linear-gradient(135deg,#22d3ee,#60a5fa)',
            WebkitBackgroundClip: 'text',
            color: 'transparent',
            fontSize: '40px',
            fontWeight: 800,
            letterSpacing: '0.5px'
          }}>
            {final_score} / {max_score}
          </div>

          <div style={{ color: '#94a3b8' }}>Penalty: {penalty}</div>

          <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
            {sevBadge('Critical', counts.critical, '#fca5a5')}
            {sevBadge('Major', counts.major, '#fde68a')}
            {sevBadge('Minor', counts.minor, '#86efac')}
          </div>
        </div>

        <div style={{ marginTop: '16px', height: 10, background: 'rgba(148,163,184,0.2)', borderRadius: 999 }}>
          <div style={{ width: `${Math.max(0, Math.min(100, final_score))}%`, height: '100%', background: gaugeColor, borderRadius: 999 }} />
        </div>
      </div>
    )
  }, [scoring])

  const recommendations = useMemo(() => {
    const rec = []
    const text = (t) => ({ text: t })
    const has = (substr) => findings.some(f => String(f.rule || '').toLowerCase().includes(substr))

    if (has('hardcoded')) {
      rec.push(text('Remove hardcoded credentials. Use environment variables or a secrets manager (e.g., Vault, AWS Secrets Manager).'))
    }
    if (has('weak hashing') || has('md5') || has('sha1')) {
      rec.push(text('Replace MD5/SHA1 with Argon2/bcrypt/scrypt, or at least SHA-256 with salt and pepper.'))
    }
    if (has('eval') || has('exec')) {
      rec.push(text('Avoid eval/exec. Refactor with safe parsing or whitelisted functions.'))
    }
    if (has('sql')) {
      rec.push(text('Use parameterized queries/ORM bindings to prevent SQL injection.'))
    }
    if (has('suspicious keywords')) {
      rec.push(text('Review use of potentially dangerous functions (os.system, subprocess, pickle.loads). Sandbox or remove.'))
    }

    // Priority ordering
    return rec.slice(0, 6)
  }, [findings])

  // Findings UI helpers
  const [filter, setFilter] = useState('all') // 'all' | 'critical' | 'major' | 'minor'
  const [sortBy, setSortBy] = useState('severity') // 'severity' | 'line'

  const normalizeFindingSeverity = (f) => {
    const s = (f?.severity || '').toString().toLowerCase()
    if (s === 'high' || s === 'critical') return 'critical'
    if (s === 'medium' || s === 'major') return 'major'
    return 'minor'
  }

  const sevWeight = { critical: 3, major: 2, minor: 1 }

  const filteredSorted = useMemo(() => {
    let arr = findings.map((f, idx) => ({ ...f, _idx: idx, _sev: normalizeFindingSeverity(f) }))
    if (filter !== 'all') arr = arr.filter(f => f._sev === filter)
    if (sortBy === 'severity') {
      arr.sort((a, b) => sevWeight[b._sev] - sevWeight[a._sev] || (a.line || 0) - (b.line || 0))
    } else {
      arr.sort((a, b) => (a.line || 0) - (b.line || 0))
    }
    return arr
  }, [findings, filter, sortBy])

  const SevBadge = ({ sev }) => {
    const map = {
      critical: { bg: '#fca5a5', label: 'Critical' },
      major: { bg: '#fde68a', label: 'Major' },
      minor: { bg: '#86efac', label: 'Minor' }
    }
    const { bg, label } = map[sev] || map.minor
    return (
      <span style={{
        background: bg,
        color: '#0b1220',
        border: '1px solid rgba(148, 163, 184, 0.25)',
        borderRadius: '999px',
        padding: '2px 8px',
        fontSize: 12,
        fontWeight: 700
      }}>{label}</span>
    )
  }

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
        <h2 style={{ color: '#f1f5f9', margin: 0 }}>Security Score</h2>
        <button onClick={onBack} style={{
          background: 'transparent',
          color: '#cbd5e1',
          border: '1px solid rgba(148,163,184,0.3)',
          padding: '8px 12px',
          borderRadius: 8,
          cursor: 'pointer'
        }}>← Back</button>
      </div>

      <div style={{
        background: 'rgba(17, 24, 39, 0.55)',
        border: '1px solid rgba(148,163,184,0.18)',
        borderRadius: 12,
        padding: 16,
        boxShadow: '0 10px 30px rgba(2, 6, 23, 0.4)',
        backdropFilter: 'blur(6px)',
        WebkitBackdropFilter: 'blur(6px)'
      }}>
        {summary}
      </div>

      <div style={{ marginTop: 20 }}>
        <h3 style={{ color: '#f1f5f9' }}>Recommendations</h3>
        {recommendations.length === 0 ? (
          <div style={{ color: '#94a3b8' }}>No specific recommendations. Great job!</div>
        ) : (
          <ul style={{ margin: 0, paddingLeft: 18, color: '#cbd5e1' }}>
            {recommendations.map((r, idx) => (
              <li key={idx} style={{ marginBottom: 8 }}>{r.text}</li>
            ))}
          </ul>
        )}
      </div>

      <div style={{ marginTop: 20 }}>
        <h3 style={{ color: '#f1f5f9', marginBottom: 12 }}>Findings</h3>

        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
          <div>
            <label style={{ color: '#94a3b8', fontSize: 12 }}>Filter:</label>
            <div>
              <select
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
                style={{
                  background: '#0f172a', color: '#e5e7eb',
                  border: '1px solid rgba(148,163,184,0.25)', borderRadius: 8, padding: '8px 10px'
                }}
              >
                <option value="all">All</option>
                <option value="critical">Critical</option>
                <option value="major">Major</option>
                <option value="minor">Minor</option>
              </select>
            </div>
          </div>

          <div>
            <label style={{ color: '#94a3b8', fontSize: 12 }}>Sort by:</label>
            <div>
              <select
                value={sortBy}
                onChange={(e) => setSortBy(e.target.value)}
                style={{
                  background: '#0f172a', color: '#e5e7eb',
                  border: '1px solid rgba(148,163,184,0.25)', borderRadius: 8, padding: '8px 10px'
                }}
              >
                <option value="severity">Severity</option>
                <option value="line">Line Number</option>
              </select>
            </div>
          </div>
        </div>

        {filteredSorted.length === 0 ? (
          <div style={{ color: '#94a3b8' }}>No findings for the selected filter.</div>
        ) : (
          <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: 10 }}>
            {filteredSorted.map((f) => {
              const sev = f._sev
              const leftColor = sev === 'critical' ? '#ef4444' : sev === 'major' ? '#eab308' : '#22c55e'
              return (
                <div key={`${f._idx}-${f.line}-${f.rule}`}
                  style={{
                    background: 'rgba(15,23,42,0.8)',
                    border: '1px solid rgba(148,163,184,0.18)',
                    borderRadius: 10,
                    padding: 12,
                    boxShadow: '0 6px 18px rgba(2, 6, 23, 0.35)',
                    display: 'grid',
                    gridTemplateColumns: '6px 1fr',
                    gap: 12
                  }}>
                  <div style={{ background: leftColor, borderRadius: 6 }} />
                  <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <div style={{ fontWeight: 700, color: '#f8fafc' }}>{f.rule || 'Issue'}</div>
                      <SevBadge sev={sev} />
                    </div>
                    {f.description && (
                      <div style={{ color: '#cbd5e1', marginTop: 6 }}>{f.description}</div>
                    )}
                    <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 6 }}>
                      {typeof f.line === 'number' ? <>Line {f.line} · </> : null}
                      {f.file ? <>{f.file} · </> : null}
                      Rule: {f.rule || 'n/a'}
                    </div>
                    {f.snippet && (
                      <pre style={{
                        background: '#0b1220', color: '#e5e7eb',
                        border: '1px solid rgba(148,163,184,0.2)',
                        padding: 10, borderRadius: 6, marginTop: 8, overflowX: 'auto'
                      }}>{f.snippet}</pre>
                    )}
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}
