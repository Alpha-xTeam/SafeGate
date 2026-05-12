import { useState } from 'react'
import './App.css'

const API = '/api/check'

const examples = [
  'https://google.com',
  'http://login-secure-bank-verify.com/login',
  'https://bit.ly/3xK7mNp',
  'https://192.168.1.1/admin',
  'http://secure-update-account-xyz.top/verify'
]

const icons = { safe: '🛡️', suspicious: '⚠️', danger: '🚫' }
const labels = { safe: 'Safe', suspicious: 'Suspicious', danger: 'Dangerous' }
const descs = {
  safe: 'This link appears safe. No security threats detected.',
  suspicious: 'This link shows warning signs. Proceed with caution.',
  danger: 'This link is dangerous. Do not open it under any circumstances.'
}

const segments = ['safe', 'suspicious', 'danger']

function App() {
  const [url, setUrl] = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)

  const handleCheck = async () => {
    const trimmed = url.trim()
    if (!trimmed) {
      setError('Please enter a URL to scan')
      return
    }

    let normalized = trimmed
    if (!/^https?:\/\//i.test(normalized)) {
      normalized = 'https://' + normalized
    }

    setLoading(true)
    setError(null)
    setResult(null)

    try {
      const resp = await fetch(API, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: normalized })
      })
      const res = await resp.json()

      if (res.status === 'error') {
        setError(res.message)
      } else {
        setResult(res)
      }
    } catch {
      setError('Could not connect to the scan server. Please try again later.')
    }
    setLoading(false)
  }

  const activeIdx = result ? segments.indexOf(result.status) : -1

  return (
    <div className="app">
      <div className="header">
        <div className="header-logo">
          <svg className="header-icon" viewBox="0 0 100 100" fill="none">
            <path d="M50 5L12 22v22c0 28 16 45 38 51 22-6 38-23 38-51V22L50 5z" fill="currentColor" />
            <path d="M50 12L20 26v18c0 23 12 37 30 43 18-6 30-20 30-43V26L50 12z" fill="#09090b" />
            <path d="M38 48l8 8 16-16" stroke="currentColor" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span className="header-name">SafeGate</span>
        </div>
        <span className="header-badge">URL Scanner</span>
      </div>

      <div className="hero">
        <h1 className="hero-title">
          Check any link <span>before you click</span>
        </h1>
        <p className="hero-desc">
          Real-time URL scanning to detect phishing, malware, and suspicious links
        </p>
      </div>

      <div className="search-area">
        <div className="search-box">
          <input
            className="search-input"
            type="url"
            placeholder="Paste a link to scan…"
            value={url}
            onChange={(e) => { setUrl(e.target.value); setResult(null); setError(null) }}
            onKeyDown={(e) => e.key === 'Enter' && handleCheck()}
            dir="ltr"
          />
          <button className="search-btn" onClick={handleCheck} disabled={loading}>
            {loading ? (
              <span className="spinner" />
            ) : (
              <svg className="search-btn-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="11" cy="11" r="8" />
                <path d="m21 21-4.35-4.35" />
              </svg>
            )}
            {loading ? 'Scanning' : 'Scan'}
          </button>
        </div>

        <div className="examples">
          {examples.map((ex) => (
            <button key={ex} className="example-pill" onClick={() => { setUrl(ex); setResult(null); setError(null) }}>
              {ex.length > 28 ? ex.slice(0, 28) + '…' : ex}
            </button>
          ))}
        </div>
      </div>

      <div className="status-area">
        <div className="indicator-bar">
          {segments.map((s, i) => (
            <div key={s} className={`indicator-seg${i <= activeIdx ? ` ${s}` : ''}`} />
          ))}
        </div>
        <div className="indicator-labels">
          <span className={`indicator-lbl${activeIdx >= 0 ? ' active safe' : ''}`}>Safe</span>
          <span className={`indicator-lbl${activeIdx >= 1 ? ' active suspicious' : ''}`}>Suspicious</span>
          <span className={`indicator-lbl${activeIdx >= 2 ? ' active danger' : ''}`}>Danger</span>
        </div>
      </div>

      {error && <div className="error-box">{error}</div>}

      {result && (
        <div className="result">
          <div className={`result-head ${result.status}`}>
            <div className="result-icon">{icons[result.status]}</div>
            <div className="result-meta">
              <div className="result-label">{labels[result.status]}</div>
              <div className="result-desc">{descs[result.status]}</div>
            </div>
            <div className="result-pts">
              <div className="pts-badge">
                {result.score}
                <small>pts</small>
              </div>
            </div>
          </div>
          <div className="result-checks">
            {result.checks.filter(c => c.severity !== 'info').map((c, i) => (
              <div className="check-row" key={i}>
                <span className={`check-dot ${c.severity}`} />
                <span className="check-text">{c.label}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="divider" />

      <div className="footer">
        <div className="footer-brand">&copy; SafeGate</div>
        <div className="footer-links">
          <a href="https://github.com/Alpha-Xteam" target="_blank" rel="noopener" className="footer-link" aria-label="GitHub">
            <svg viewBox="0 0 24 24" fill="currentColor">
              <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0 0 24 12c0-6.63-5.37-12-12-12z" />
            </svg>
          </a>
          <a href="https://it-hussien.netlify.app/" target="_blank" rel="noopener" className="footer-link" aria-label="Website">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="10" />
              <path d="M2 12h20" />
              <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" />
            </svg>
          </a>
        </div>
      </div>
    </div>
  )
}

export default App
