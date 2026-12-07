// Admin login token, kept until the browser tab is closed
const KEY = 'netguard_admin_token'

export function getToken() {
  try { return sessionStorage.getItem(KEY) } catch { return null }
}

export function saveToken(token) {
  try { sessionStorage.setItem(KEY, token) } catch { /* storage blocked: login lasts until reload */ }
}

export function clearToken() {
  try { sessionStorage.removeItem(KEY) } catch { /* nothing stored */ }
}
