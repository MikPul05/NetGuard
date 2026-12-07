import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { login } from '../api/auth.js'
import { getDetectionConfig, getSources } from '../api/config.js'
import { getToken } from '../api/token.js'
import { DEFAULT_CONFIG } from '../configFields.js'
import { Config } from './Config.jsx'

// fake API calls; isUnauthorized stays the real function
vi.mock('../api/auth.js', async (importOriginal) => ({
  ...(await importOriginal()), login: vi.fn(), getMe: vi.fn(),
}))
vi.mock('../api/config.js', () => ({
  getDetectionConfig: vi.fn(), getSources: vi.fn(), saveDetectionConfig: vi.fn(),
}))

describe('Configuration page login', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    sessionStorage.clear()
    getDetectionConfig.mockResolvedValue(DEFAULT_CONFIG)
    getSources.mockResolvedValue(['test_attacks.pcap'])
  })

  it('asks a guest to log in and does not load the configuration', () => {
    render(<Config />)
    expect(screen.getByRole('heading', { name: 'Administrator login' })).toBeInTheDocument()
    expect(screen.queryByText('Port scan rule')).not.toBeInTheDocument()
    expect(getDetectionConfig).not.toHaveBeenCalled()
    expect(getSources).not.toHaveBeenCalled()
  })

  it('shows an error and keeps the configuration hidden after a wrong password', async () => {
    const user = userEvent.setup()
    login.mockRejectedValue({ response: { status: 401 } })
    render(<Config />)

    await user.type(screen.getByLabelText('Password'), 'wrong')
    await user.click(screen.getByRole('button', { name: 'Log in' }))

    expect(await screen.findByText('Invalid username or password.')).toBeInTheDocument()
    expect(getDetectionConfig).not.toHaveBeenCalled()
    expect(getToken()).toBeNull()
  })

  it('shows the configuration after a valid admin login', async () => {
    const user = userEvent.setup()
    login.mockResolvedValue({ token: 'signed-token', username: 'admin', expiresIn: 28800 })
    render(<Config />)

    await user.type(screen.getByLabelText('Password'), 'correct')
    await user.click(screen.getByRole('button', { name: 'Log in' }))

    expect(await screen.findByText('Port scan rule')).toBeInTheDocument()
    expect(screen.getByText('Logged in as admin')).toBeInTheDocument()
    expect(login).toHaveBeenCalledWith('admin', 'correct')
    expect(getToken()).toBe('signed-token')
  })
})
