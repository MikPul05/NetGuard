import api from './api.js'

export const login = (username, password) =>
  api.post('/auth/login', { username, password }).then((r) => r.data)   // { token, username, expiresIn }
export const getMe = () => api.get('/auth/me').then((r) => r.data)      // 401 if the token is not valid

export const isUnauthorized = (err) => err?.response?.status === 401
