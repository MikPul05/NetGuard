import { useEffect, useState } from 'react'
import { getMe } from '../api/auth.js'
import { clearToken, getToken, saveToken } from '../api/token.js'
import { ConfigEditor } from '../components/ConfigEditor.jsx'
import { LoginForm } from '../components/LoginForm.jsx'

// Login gate: the configuration is shown only after a confirmed admin login.
export function Config() {
  // 'checking' = a stored token is being verified, 'guest' = show login, 'admin' = show editor
  const [status, setStatus] = useState(() => (getToken() ? 'checking' : 'guest'))
  const [notice, setNotice] = useState(null)

  useEffect(() => {
    if (status !== 'checking') return
    getMe()
      .then(() => setStatus('admin'))
      .catch(() => { clearToken(); setStatus('guest') })   // expired, invalid or API down
  }, [status])

  function handleLogin(token) {
    saveToken(token)
    setNotice(null)
    setStatus('admin')
  }

  function logout(text = null) {
    clearToken()
    setNotice(text)
    setStatus('guest')
  }

  return (
    <div>
      <h1>Configuration</h1>

      {status === 'checking' && <p>Checking login…</p>}

      {status === 'guest' && (
        <>
          {notice && <p className="error">{notice}</p>}
          <LoginForm onSuccess={handleLogin} />
        </>
      )}

      {status === 'admin' && (
        <>
          <div className="admin-bar">
            <span className="muted">Logged in as admin</span>
            <button type="button" onClick={() => logout()}>Log out</button>
          </div>
          <ConfigEditor onSessionExpired={() => logout('Your session expired. Please log in again.')} />
        </>
      )}
    </div>
  )
}
