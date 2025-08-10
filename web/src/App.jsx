import React, { useState, useEffect } from 'react'

const API_BASE = (import.meta.env.VITE_API_BASE || 'http://localhost:8000')

export default function App() {
  const [url, setUrl] = useState('https://example.com')
  const [auth, setAuth] = useState('Authorized by program XYZ; Ticket #1234')
  const [scan, setScan] = useState(null)
  const [findings, setFindings] = useState([])
  const [error, setError] = useState('')

  const startScan = async () => {
    setError('')
    setFindings([])
    setScan(null)
    try {
      const res = await fetch(`${API_BASE}/scans`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, authorization_note: auth }),
      })
      if (!res.ok) throw new Error(await res.text())
      const data = await res.json()
      setScan(data)
    } catch (e) {
      setError(String(e))
    }
  }

  useEffect(() => {
    if (!scan) return
    const id = setInterval(async () => {
      const res = await fetch(`${API_BASE}/scans/${scan.id}`)
      const data = await res.json()
      setScan(data)
      if (data.status === 'completed' || data.status === 'failed') {
        clearInterval(id)
        const r = await fetch(`${API_BASE}/scans/${data.id}/findings`)
        setFindings(await r.json())
      }
    }, 3000)
    return () => clearInterval(id)
  }, [scan?.id])

  return (
    <div style={{ fontFamily: 'Inter, system-ui, Arial', padding: 24, maxWidth: 1000, margin: '0 auto' }}>
      <h1 style={{ fontSize: 28, marginBottom: 8 }}>Aegis Hunter</h1>
      <p style={{ color: '#666', marginBottom: 24 }}>AI-powered bug hunting and vulnerability scanning. Use only with explicit authorization.</p>

      <div style={{ display: 'grid', gap: 12, gridTemplateColumns: '1fr 1fr' }}>
        <div>
          <label>Target URL</label>
          <input value={url} onChange={e => setUrl(e.target.value)} style={{ width: '100%', padding: 8, border: '1px solid #ccc', borderRadius: 6 }} />
        </div>
        <div>
          <label>Authorization Note</label>
          <input value={auth} onChange={e => setAuth(e.target.value)} style={{ width: '100%', padding: 8, border: '1px solid #ccc', borderRadius: 6 }} />
        </div>
      </div>
      <button onClick={startScan} style={{ marginTop: 16, background: '#111827', color: 'white', padding: '10px 16px', borderRadius: 8, border: 'none' }}>Start Scan</button>

      {error && <div style={{ marginTop: 16, color: 'crimson' }}>{error}</div>}

      {scan && (
        <div style={{ marginTop: 24, padding: 16, border: '1px solid #eee', borderRadius: 8 }}>
          <h2 style={{ marginTop: 0 }}>Scan #{scan.id}</h2>
          <div>Status: <strong>{scan.status}</strong></div>
          {scan.summary && <pre style={{ background: '#f8fafc', padding: 12, borderRadius: 6, whiteSpace: 'pre-wrap' }}>{scan.summary}</pre>}
        </div>
      )}

      {findings.length > 0 && (
        <div style={{ marginTop: 24 }}>
          <h2>Findings ({findings.length})</h2>
          <div style={{ display: 'grid', gap: 12 }}>
            {findings.map(f => (
              <div key={f.id} style={{ padding: 12, border: '1px solid #eee', borderRadius: 8 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <strong>{f.title}</strong>
                  <span style={{ textTransform: 'uppercase', fontSize: 12, opacity: 0.7 }}>{f.severity}</span>
                </div>
                <div style={{ fontSize: 12, color: '#666' }}>Tool: {f.tool} | Rule: {f.rule_id}</div>
                <p style={{ whiteSpace: 'pre-wrap' }}>{f.description}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}