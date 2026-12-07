import { act, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { getLatestAlerts } from '../api/alerts.js'
import { POLL_MS } from '../constants.js'
import { AlertFeed } from './AlertFeed.jsx'

vi.mock('../api/alerts.js', () => ({ getLatestAlerts: vi.fn() }))

const alert = (id, sourceIp) => ({
  id, timestamp: '2025-10-09T08:53:50Z', type: 'PORT_SCAN', severity: 'HIGH', sourceIp, destinationIp: '10.0.0.20',
})
const OLD = alert(1, '192.168.1.10')
const NEW = alert(2, '192.168.1.99')

const renderFeed = () => render(<MemoryRouter><AlertFeed /></MemoryRouter>)
// let pending API answers and timers run (fake timers)
const advance = (ms) => act(() => vi.advanceTimersByTimeAsync(ms))
const rowOf = (text) => screen.getByText(text).closest('tr')

describe('Alert Feed', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    getLatestAlerts.mockReset()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('refreshes and highlights only alerts that just arrived', async () => {
    getLatestAlerts.mockResolvedValueOnce([OLD]).mockResolvedValue([NEW, OLD])
    renderFeed()
    await advance(0)          // first load
    await advance(POLL_MS)    // next refresh

    expect(rowOf('192.168.1.99')).toHaveClass('new-row')
    expect(rowOf('192.168.1.10')).not.toHaveClass('new-row')
  })

  it('keeps the last list and shows an error when a refresh fails', async () => {
    getLatestAlerts.mockResolvedValueOnce([OLD]).mockRejectedValue(new Error('Network Error'))
    renderFeed()
    await advance(0)
    await advance(POLL_MS)

    expect(screen.getByText('Could not refresh alerts: Network Error')).toBeInTheDocument()
    expect(screen.getByText('192.168.1.10')).toBeInTheDocument()
  })

  it('stops polling after leaving the page', async () => {
    getLatestAlerts.mockResolvedValue([OLD])
    const { unmount } = renderFeed()
    await advance(0)
    unmount()
    await advance(POLL_MS * 3)

    expect(getLatestAlerts).toHaveBeenCalledTimes(1)
  })
})
