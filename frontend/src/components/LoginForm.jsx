import { useState } from 'react'
import { isUnauthorized, login } from '../api/auth.js'

export function LoginForm({ onSuccess }) {
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const { token } = await login(username, password)
      onSuccess(token)
    } catch (err) {
      setError(isUnauthorized(err)
        ? 'Invalid username or password.'
        : `Login failed: ${err.response?.data?.error ?? err.message}`)
      setBusy(false)
    }
  }

  return (
    <form className="card login-form" onSubmit={submit}>
      <h3>Administrator login</h3>
      <p className="muted">The detection configuration is available to the administrator only.</p>
      <label>Username
        <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
      </label>
      <label>Password
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)}
               autoComplete="current-password" autoFocus />
      </label>
      {error && <p className="error">{error}</p>}
      <button type="submit" disabled={busy || !username || !password}>{busy ? 'Logging in…' : 'Log in'}</button>
    </form>
  )
}
