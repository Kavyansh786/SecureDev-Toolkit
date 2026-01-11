import React from 'react'

export default function UrlResults({ result, onBack }) {
  const report = result?.report || null
  const risk = typeof report?.risk_score === 'number' ? report.risk_score : null
  const riskColor = risk == null ? '#94a3b8' : (risk >= 70 ? '#ef4444' : risk >= 40 ? '#eab308' : '#22c55e')

  const classification = (() => {
    if (risk == null) return null
    if (risk >= 80) return { label: 'High-Risk', bg: '#fca5a5', fg: '#7f1d1d' }
    if (risk >= 60) return { label: 'Suspicious', bg: '#fde68a', fg: '#713f12' }
    return { label: 'Safe', bg: '#86efac', fg: '#064e3b' }
  })()

  const Badge = ({ ok, label, invert }) => {
    const good = invert ? !ok : ok
    const bg = good ? '#86efac' : '#fca5a5'
    const text = good ? '#064e3b' : '#7f1d1d'
    return (
      <span style={{
        background: bg,
        color: text,
        border: '1px solid rgba(148,163,184,0.25)',
        borderRadius: 999,
        padding: '4px 10px',
        fontSize: 12,
        fontWeight: 700
      }}>{label}</span>
    )
  }

  const Stat = ({ label, value }) => (
    <div style={{
      background: 'rgba(15,23,42,0.8)',
      border: '1px solid rgba(148,163,184,0.18)',
      borderRadius: 10,
      padding: 12
    }}>
      <div style={{ color: '#94a3b8', fontSize: 12 }}>{label}</div>
      <div style={{ color: '#f8fafc', fontWeight: 700 }}>{value}</div>
    </div>
  )

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
        <h2 style={{ color: '#f1f5f9', margin: 0 }}>URL Scan Result</h2>
        <button onClick={onBack} style={{
          background: 'transparent',
          color: '#cbd5e1',
          border: '1px solid rgba(148,163,184,0.3)',
          padding: '8px 12px',
          borderRadius: 8,
          cursor: 'pointer'
        }}>← Back</button>
      </div>

      {report && (
        <>
          <div style={{
            background: 'rgba(17,24,39,0.55)',
            border: '1px solid rgba(148,163,184,0.18)',
            borderRadius: 12,
            padding: 16,
            boxShadow: '0 10px 30px rgba(2, 6, 23, 0.4)',
            backdropFilter: 'blur(6px)',
            WebkitBackdropFilter: 'blur(6px)'
          }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
              <div style={{ color: '#cbd5e1', overflow: 'hidden', textOverflow: 'ellipsis' }}>{report.input}</div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                {classification && (
                  <span style={{
                    background: classification.bg,
                    color: classification.fg,
                    border: '1px solid rgba(148,163,184,0.25)',
                    borderRadius: 999,
                    padding: '6px 10px',
                    fontWeight: 800,
                    fontSize: 12
                  }}>{classification.label}</span>
                )}
                {risk != null && (
                  <div style={{ fontWeight: 800, fontSize: 20, color: riskColor }}>
                    Risk: {risk}
                  </div>
                )}
              </div>
            </div>

            <div style={{ marginTop: 12, height: 10, background: 'rgba(148,163,184,0.2)', borderRadius: 999 }}>
              <div style={{ width: `${Math.max(0, Math.min(100, risk||0))}%`, height: '100%', background: riskColor, borderRadius: 999 }} />
            </div>

            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 12 }}>
              <Badge ok={!!report.https} label={report.https ? 'HTTPS' : 'Not HTTPS'} />
              <Badge ok={!report.suspicious_chars} label={report.suspicious_chars ? 'Suspicious Chars' : 'Chars OK'} invert />
              <Badge ok={!report.too_long} label={report.too_long ? 'Too Long' : 'Length OK'} invert />
              <Badge ok={!report.too_many_subdomains} label={report.too_many_subdomains ? 'Too Many Subdomains' : 'Subdomains OK'} invert />
              <Badge ok={!!report.reachable} label={report.reachable ? 'Reachable' : 'Not Reachable'} />
              <Badge ok={!report.ip_address_host} label={report.ip_address_host ? 'IP Host' : 'Domain Host'} invert />
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(180px,1fr))', gap: 12, marginTop: 12 }}>
              <Stat label="Length" value={String(report.length)} />
              <Stat label="Subdomains" value={String(report.subdomain_count)} />
              <Stat label="WHOIS Age (days)" value={String(report.whois_domain_age_days)} />
              <Stat label="Status Code" value={String(report.reachability?.status_code ?? '-') } />
              <Stat label="Final URL" value={report.reachability?.final_url ? report.reachability.final_url : '-'} />
            </div>

            {Array.isArray(report.notes) && report.notes.length > 0 && (
              <div style={{ marginTop: 12 }}>
                <div style={{ color: '#f1f5f9', marginBottom: 6 }}>Notes</div>
                <ul style={{ margin: 0, paddingLeft: 18, color: '#cbd5e1' }}>
                  {report.notes.map((n, i) => (
                    <li key={i}>{n}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>

          {/* Warnings */}
          <div style={{ marginTop: 12 }}>
            <h3 style={{ color: '#f1f5f9', marginBottom: 8 }}>Warnings</h3>
            {(() => {
              const warns = []
              if (report && report.https === false) warns.push('Connection is not HTTPS')
              if (report && report.suspicious_chars) warns.push('URL contains suspicious characters')
              if (report && report.too_long) warns.push('URL length is unusually long')
              if (report && report.too_many_subdomains) warns.push('Excessive subdomain depth')
              if (report && report.ip_address_host) warns.push('Hostname is an IP address')
              if (report && report.reachable === false) warns.push('URL not reachable within timeout')
              if (report && report.reachability && typeof report.reachability.status_code === 'number' && report.reachability.status_code >= 400) {
                warns.push(`HTTP error status ${report.reachability.status_code}`)
              }
              if (Array.isArray(report.notes)) warns.push(...report.notes)
              return warns.length ? (
                <ul style={{ margin: 0, paddingLeft: 18, color: '#cbd5e1' }}>
                  {warns.map((w, i) => <li key={i}>{w}</li>)}
                </ul>
              ) : (
                <div style={{ color: '#94a3b8' }}>No warnings detected.</div>
              )
            })()}
          </div>
        </>
      )}
    </div>
  )
}
