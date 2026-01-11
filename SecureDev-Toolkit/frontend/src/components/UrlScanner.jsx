import React, { useState } from 'react'
import api from '../api'

const btnStyle = {
  background: 'linear-gradient(135deg, #10b981 0%, #22d3ee 100%)',
  color: '#0b1220',
  border: '1px solid rgba(148, 163, 184, 0.25)',
  borderRadius: '8px',
  padding: '10px 14px',
  cursor: 'pointer',
  fontWeight: 600
}

const inputStyle = {
  display: 'block',
  width: '100%',
  padding: '10px',
  borderRadius: '8px',
  border: '1px solid rgba(148, 163, 184, 0.25)',
  background: '#0f172a',
  color: '#e5e7eb',
  marginTop: '8px',
  marginBottom: '12px'
}

export default function UrlScanner({ onResult }) {
  const [url, setUrl] = useState('')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)

  const onSubmit = async (e) => {
    e.preventDefault()
    setError(null)
    setResult(null)

    if (!url) {
      setError('Please enter a URL')
      return
    }

    try {
      setLoading(true)
      const res = await api.post('/scan-url', { url })
      setResult(res.data)
      if (onResult && res?.data) {
        onResult(res.data)
      }
    } catch (err) {
      setError(err.response?.data?.error || err.message)
    } finally {
      setLoading(false)
    }
  }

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
      <form onSubmit={onSubmit}>
        <label htmlFor="urlinput"><strong>Enter URL</strong></label>
        <input
          id="urlinput"
          type="url"
          placeholder="https://example.com"
          style={inputStyle}
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />
        <button type="submit" style={btnStyle} disabled={loading}>
          {loading ? 'Scanning...' : 'Scan URL'}
        </button>
      </form>

      {/* Anti‑Phishing Guidelines panel */}
      <div style={{
        marginTop: '16px',
        background: 'rgba(17,24,39,0.55)',
        border: '1px solid rgba(148,163,184,0.18)',
        borderRadius: 12,
        padding: 16,
        boxShadow: '0 10px 30px rgba(2, 6, 23, 0.4)',
        backdropFilter: 'blur(6px)',
        WebkitBackdropFilter: 'blur(6px)'
      }}>
        <h3 style={{ color: '#f1f5f9', marginTop: 0, marginBottom: 8 }}>How to avoid phishing URLs</h3>
        <ul style={{ margin: 0, paddingLeft: 18, color: '#cbd5e1', lineHeight: 1.6 }}>
          <li>Verify the domain carefully; watch for look‑alikes (e.g., punycode, extra letters, unusual TLDs).</li>
          <li>Prefer HTTPS and valid certificates; avoid entering credentials on HTTP pages.</li>
          <li>Hover links to preview the full URL; expand shortened links before clicking.</li>
          <li>Avoid URLs with credential prompts or login words in odd places (e.g., /verify, /reset) from unknown senders.</li>
          <li>Be cautious with very long URLs, many subdomains, or suspicious characters like encoded scripts.</li>
          <li>Type sensitive sites manually or use bookmarks rather than clicking email links.</li>
        </ul>
      </div>

      {error && (
        <div style={{ color: '#fca5a5', marginTop: '12px' }}>
          Error: {error}
        </div>
      )}

      {report && (
        <div style={{ marginTop: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
            <h3 style={{ color: '#f1f5f9', marginBottom: 8 }}>Phishing Risk Summary</h3>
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
          </div>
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
              {risk != null && (
                <div style={{ fontWeight: 800, fontSize: 24, color: riskColor }}>
                  Risk: {risk}
                </div>
              )}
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

          {/* Raw JSON removed per request; concise UI above conveys key information */}
        </div>
      )}
    </div>
  )
}
