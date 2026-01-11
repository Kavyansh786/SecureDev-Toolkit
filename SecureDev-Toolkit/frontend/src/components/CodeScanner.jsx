import React, { useState } from 'react'
import api from '../api'

const btnStyle = {
  background: 'linear-gradient(135deg, #2563eb 0%, #22d3ee 100%)',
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
  marginTop: '8px',
  marginBottom: '12px',
  background: '#0f172a',
  border: '1px solid rgba(148, 163, 184, 0.25)',
  color: '#e5e7eb',
  padding: '10px',
  borderRadius: '8px'
}

export default function CodeScanner({ onResult }) {
  const [file, setFile] = useState(null)
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)

  const onSubmit = async (e) => {
    e.preventDefault()
    setError(null)
    setResult(null)

    if (!file) {
      setError('Please select a source file (.py, .js, .java, .c, .cpp)')
      return
    }

    const formData = new FormData()
    formData.append('file', file)

    try {
      setLoading(true)
      const res = await api.post('/analyze-code', formData, {
        headers: { 'Content-Type': 'multipart/form-data' }
      })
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

  return (
    <div>
      <form onSubmit={onSubmit}>
        <label htmlFor="codefile"><strong>Upload source file</strong></label>
        <input
          id="codefile"
          type="file"
          accept=".py,.js,.java,.c,.cpp"
          style={inputStyle}
          onChange={(e) => setFile(e.target.files?.[0] || null)}
        />
        <button type="submit" style={btnStyle} disabled={loading}>
          {loading ? 'Scanning...' : 'Scan Code'}
        </button>
      </form>

      {/* Secure Coding Guidelines panel */}
      <div style={{
        marginTop: '16px',
        background: 'rgba(17, 24, 39, 0.55)',
        border: '1px solid rgba(148, 163, 184, 0.18)',
        borderRadius: '12px',
        padding: '16px',
        boxShadow: '0 10px 30px rgba(2, 6, 23, 0.4)',
        backdropFilter: 'blur(6px)',
        WebkitBackdropFilter: 'blur(6px)'
      }}>
        <h3 style={{ color: '#f1f5f9', marginTop: 0, marginBottom: 8 }}>Secure Coding Guidelines</h3>
        <ul style={{ margin: 0, paddingLeft: 18, color: '#cbd5e1', lineHeight: 1.6 }}>
          <li>Do not hardcode secrets (API keys, tokens, passwords). Use environment variables or a secrets manager.</li>
          <li>Avoid <em>eval</em>/<em>exec</em> and dangerous subprocess calls; prefer safe, whitelisted APIs.</li>
          <li>Hash passwords with Argon2/bcrypt/PBKDF2 with unique salts; never store plaintext passwords.</li>
          <li>Use parameterized queries or an ORM; never build SQL with string concatenation.</li>
          <li>Validate and sanitize all inputs (type, length, whitelist) before using them in sensitive sinks.</li>
          <li>Prefer modern crypto (AES-GCM/CTR); avoid MD5/SHA1/DES/RC4 and ECB mode.</li>
          <li>Mask secrets in logs and avoid printing sensitive data in production.</li>
        </ul>
      </div>

      {error && (
        <div style={{ color: '#fca5a5', marginTop: '12px' }}>
          Error: {error}
        </div>
      )}

      {result && (
        <div style={{ marginTop: '16px' }}>
          <h4>Result</h4>
          <pre style={{ background: '#0b1220', color: '#e5e7eb', border: '1px solid rgba(148,163,184,0.2)', padding: '12px', borderRadius: '8px', overflowX: 'auto' }}>
{JSON.stringify(result, null, 2)}
          </pre>
        </div>
      )}
    </div>
  )
}
