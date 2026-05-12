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
const labels = { safe: 'آمن', suspicious: 'مشبوه', danger: 'خطر' }
const descs = {
  safe: 'يبدو هذا الرابط آمناً. لم نجد أي مؤشرات خطر واضحة.',
  suspicious: 'هذا الرابط يحتوي على مؤشرات تستدعي الحذر. تحقق جيداً قبل المتابعة.',
  danger: 'هذا الرابط يظهر علامات خطر واضحة. لا يُنصح بفتحه تحت أي ظرف.'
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
      setError('الرجاء إدخال رابط للفحص')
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
      setError('تعذر الاتصال بخادم الفحص. حاول مرة أخرى لاحقاً.')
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
            <path d="M50 12L20 26v18c0 23 12 37 30 43 18-6 30-20 30-43V26L50 12z" fill="#0d0703" />
            <path d="M38 48l8 8 16-16" stroke="currentColor" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span className="topbar-name">SafeGate</span>
        </div>
        <span className="topbar-tag">مدقق روابط</span>
      </div>

      <div className="hero">
        <div className="hero-badge">
          <span className="hero-badge-dot" />
          فحص فوري · لا يُخزّن
        </div>
        <h1 className="hero-title">
          حلل أي رابط <em>قبل أن تفتحه</em>
        </h1>
        <p className="hero-desc">
          افحص الروابط واكتشف الروابط الضارة والتصيد الاحتيالي بلمسة واحدة
        </p>
      </div>

      <div className="scanner">
        <div className="scanner-label">أدخل الرابط</div>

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
            {loading ? 'جارِ الفحص…' : 'فحص'}
          </button>
        </div>

        <div className="quick-pills">
          {examples.map((ex) => (
            <button key={ex} className="pill" onClick={() => { setUrl(ex); setResult(null); setError(null) }}>
              {ex.length > 26 ? ex.slice(0, 26) + '…' : ex}
            </button>
          ))}
        </div>

        <div className="score-bar">
          {segments.map((s, i) => (
            <div key={s} className={`score-segment${i <= activeIdx ? ` ${s}` : ''}`} />
          ))}
        </div>
        <div className="score-labels">
          <span className={`score-label${activeIdx >= 0 ? ' active safe' : ''}`}>آمن</span>
          <span className={`score-label${activeIdx >= 1 ? ' active suspicious' : ''}`}>مشبوه</span>
          <span className={`score-label${activeIdx >= 2 ? ' active danger' : ''}`}>خطر</span>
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
                  <small>نقطة</small>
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
            <span className="bottom-glow" />
            تحليل آلي
          </div>
          <div className="bottom-item">
            <span className="bottom-glow" />
            لا نخزّن بيانات
          </div>
          <div className="bottom-item">
            <span className="bottom-glow" />
            نتائج فورية
          </div>
          <div className="bottom-item">
            <span className="bottom-glow" />
            مجاني
          </div>
        </div>
      </div>

      <div className="footer">
        SafeGate &mdash; أداة فحص أمان الروابط
      </div>
    </div>
  )
}

export default App
