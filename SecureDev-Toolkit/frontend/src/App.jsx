import React, { useState } from 'react'
import CodeScanner from './components/CodeScanner.jsx'
import UrlScanner from './components/UrlScanner.jsx'
import FluidBackground from './components/FluidBackground.jsx'
import ScoringResults from './components/ScoringResults.jsx'
import UrlResults from './components/UrlResults.jsx'

const containerStyle = {
  maxWidth: '1100px',
  margin: '0 auto',
  padding: '24px',
  fontFamily: 'system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif',
  position: 'relative',
  zIndex: 1,
  color: '#e5e7eb'
}

const cardStyle = {
  background: 'rgba(17, 24, 39, 0.55)', // slate-900 with transparency
  border: '1px solid rgba(148, 163, 184, 0.18)', // slate-400 subtle
  borderRadius: '12px',
  padding: '20px',
  boxShadow: '0 10px 30px rgba(2, 6, 23, 0.4)',
  backdropFilter: 'blur(6px)',
  WebkitBackdropFilter: 'blur(6px)',
  marginBottom: '20px'
}

const headerStyle = {
  marginBottom: '16px',
  color: '#e2e8f0',
  fontSize: '32px',
  letterSpacing: '0.3px',
  fontWeight: 900
}

export default function App() {
  const [view, setView] = useState('home') // 'home' | 'code_tool' | 'url_tool' | 'score' | 'url_result'
  const [scanResult, setScanResult] = useState(null)
  const [urlResult, setUrlResult] = useState(null)

  const handleScanResult = (res) => {
    setScanResult(res)
    setView('score')
  }

  const handleUrlResult = (res) => {
    setUrlResult(res)
    setView('url_result')
  }

  return (
    <>
      <FluidBackground />
      <div style={containerStyle}>
        {view === 'home' && (
          <>
            <h1 style={headerStyle}>SecureDev Toolkit</h1>
            <p style={{ color: '#cbd5e1' }}>
              Analyze source code for insecure patterns and scan URLs for phishing indicators.
            </p>

            <div className="landing-grid">
              <div className="tool-card">
                <h2 className="tool-title">Secure Code Analyzer</h2>
                <p className="tool-desc" style={{ marginBottom: 12 }}>
                  Upload source files to uncover insecure patterns, hardcoded secrets, weak hashing, and risky APIs.
                </p>
                <div className="badge-row">
                  <span className="badge">Python</span>
                  <span className="badge">JavaScript</span>
                  <span className="badge">C/C++</span>
                  <span className="badge">Java</span>
                </div>
                <ul className="checklist">
                  <li>Detects hardcoded secrets and weak hashing (MD5/SHA1)</li>
                  <li>Flags <em>eval/exec</em> and SQL string concatenation</li>
                  <li>Masks literals in snippets to avoid leaks</li>
                </ul>
                <button className="btn-primary" onClick={() => setView('code_tool')}>Open Analyzer</button>
              </div>

              <div className="tool-card">
                <h2 className="tool-title">Phishing URL Scanner</h2>
                <p className="tool-desc" style={{ marginBottom: 12 }}>
                  Analyze URLs for phishing risk with HTTPS checks, suspicious characters, WHOIS age, and reachability.
                </p>
                <div className="badge-row">
                  <span className="badge">HTTPS/TLS</span>
                  <span className="badge">WHOIS</span>
                  <span className="badge">Punycode</span>
                  <span className="badge">Entropy</span>
                </div>
                <ul className="checklist">
                  <li>SSRF-safe resolution with private IP blocking</li>
                  <li>HEAD→GET fallback with timeouts and limits</li>
                  <li>Risk score with clear, actionable notes</li>
                </ul>
                <button className="btn-primary" onClick={() => setView('url_tool')}>Open URL Scanner</button>
              </div>
            </div>
          </>
        )}

        {view === 'score' && (
          <div style={cardStyle}>
            <ScoringResults
              result={scanResult}
              onBack={() => setView('home')}
            />
          </div>
        )}

        {view === 'url_result' && (
          <div style={cardStyle}>
            <UrlResults
              result={urlResult}
              onBack={() => setView('home')}
            />
          </div>
        )}

        {view === 'code_tool' && (
          <div style={cardStyle}>
            <div className="card-header" style={{ marginBottom: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <h2 style={{ color: '#f1f5f9' }}>Secure Code Analyzer</h2>
                <button onClick={() => setView('home')} style={{
                  background: 'transparent', color: '#cbd5e1', border: '1px solid rgba(148,163,184,0.3)', padding: '8px 12px', borderRadius: 8, cursor: 'pointer'
                }}>← Back</button>
              </div>
            </div>
            <CodeScanner onResult={handleScanResult} />
          </div>
        )}

        {view === 'url_tool' && (
          <div style={cardStyle}>
            <div className="card-header" style={{ marginBottom: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <h2 style={{ color: '#f1f5f9' }}>Phishing URL Scanner</h2>
                <button onClick={() => setView('home')} style={{
                  background: 'transparent', color: '#cbd5e1', border: '1px solid rgba(148,163,184,0.3)', padding: '8px 12px', borderRadius: 8, cursor: 'pointer'
                }}>← Back</button>
              </div>
            </div>
            <UrlScanner onResult={handleUrlResult} />
          </div>
        )}
      </div>
    </>
  )
}
