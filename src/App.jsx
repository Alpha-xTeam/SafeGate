import { useState } from 'react'
import './App.css'

const API = '/api/check'

const examples = [
  'https://google.com',
  'http://login-secure-bank-verify.com/login',
  'https://bit.ly/3xK7mNp',
  'https://192.168.1.1/admin',
  'https://www.safe-site.org',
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
      <div className="topbar">
        <div className="topbar-brand">
          <svg className="topbar-icon" viewBox="0 0 100 100" fill="none">
            <path d="M50 5L12 22v22c0 28 16 45 38 51 22-6 38-23 38-51V22L50 5z" fill="currentColor" />
            <path d="M50 12L20 26v18c0 23 12 37 30 43 18-6 30-20 30-43V26L50 12z" fill="#0a0a0b" />
            <path d="M38 48l8 8 16-16" stroke="currentColor" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span className="topbar-name">SafeGate</span>
        </div>
        <span className="topbar-tag">URL Scanner</span>
      </div>

      <div className="hero">
        <h1 className="hero-title">
          Check any link <span>before you open it</span>
        </h1>
        <p className="hero-desc">
          Scan URLs to detect phishing, malware, and suspicious links in seconds
        </p>
      </div>

      <div className="scanner">
        <div className="input-row">
          <input
            className="url-input"
            type="url"
            placeholder="https://example.com"
            value={url}
            onChange={(e) => { setUrl(e.target.value); setResult(null); setError(null) }}
            onKeyDown={(e) => e.key === 'Enter' && handleCheck()}
            dir="ltr"
          />
          <button className="check-btn" onClick={handleCheck} disabled={loading}>
            {loading && <span className="spinner" />}
            {loading ? 'Scanning…' : 'Scan'}
          </button>
        </div>

        <div className="quick-pills">
          {examples.map((ex) => (
            <button key={ex} className="pill" onClick={() => { setUrl(ex); setResult(null); setError(null) }}>
              {ex.length > 28 ? ex.slice(0, 28) + '…' : ex}
            </button>
          ))}
        </div>

        <div className="score-bar">
          {segments.map((s, i) => (
            <div key={s} className={`score-segment${i <= activeIdx ? ` ${s}` : ''}`} />
          ))}
        </div>
        <div className="score-labels">
          <span className={`score-label${activeIdx >= 0 ? ' active safe' : ''}`}>Safe</span>
          <span className={`score-label${activeIdx >= 1 ? ' active suspicious' : ''}`}>Suspicious</span>
          <span className={`score-label${activeIdx >= 2 ? ' active danger' : ''}`}>Danger</span>
        </div>

        {error && <div className="error-box">{error}</div>}

        {result && (
          <div className="result">
            <div className={`result-main ${result.status}`}>
              <div className="result-icon">{icons[result.status]}</div>
              <div className="result-info">
                <div className="result-label">{labels[result.status]}</div>
                <div className="result-desc">{descs[result.status]}</div>
              </div>
              <div className="result-score-wrap">
                <div className="score-badge">
                  {result.score}
                  <small>pts</small>
                </div>
              </div>
            </div>
            <div className="result-checks">
              {result.checks.filter(c => c.severity !== 'info').map((c, i) => (
                <div className="check-item" key={i}>
                  <span className={`check-dot ${c.severity}`} />
                  <span className="check-label">{c.label}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="bottom-bar">
          <div className="bottom-item">
            <span className="bottom-dot" />
            Automated Analysis
          </div>
          <div className="bottom-item">
            <span className="bottom-dot" />
            No Data Stored
          </div>
          <div className="bottom-item">
            <span className="bottom-dot" />
            Instant Results
          </div>
          <div className="bottom-item">
            <span className="bottom-dot" />
            Free Forever
          </div>
        </div>
      </div>

      <div className="footer">
        <div className="footer-brand">SafeGate</div>
        <div className="footer-links">
          Built with care by <a href="https://github.com/Alpha-Xteam" target="_blank" rel="noopener">Alpha-Xteam</a>
          &nbsp;&middot;&nbsp;
          <a href="https://it-hussien.netlify.app/" target="_blank" rel="noopener">my website</a>
        </div>
      </div>
    </div>
  )
}

export default App
