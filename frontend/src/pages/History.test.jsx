import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { searchAlerts } from '../api/alerts.js'
import { Hist } from './History.jsx'

vi.mock('../api/alerts.js', () => ({ searchAlerts: vi.fn() }))

const ALERTS = {
  total: 2, page: 1, size: 20,
  alerts: [
    { id: 7, timestamp: '2025-10-09T08:53:50Z', type: 'BRUTE_FORCE', severity: 'HIGH', sourceIp: '192.168.1.66', destinationIp: '10.0.0.2' },
    { id: 8, timestamp: '2025-10-09T08:54:00Z', type: 'PORT_SCAN', severity: 'LOW', sourceIp: '192.168.1.17', destinationIp: '10.0.0.20' },
  ],
}

function renderHistory(url = '/History') {
  return render(
    <MemoryRouter initialEntries={[url]}>
      <Routes>
        <Route path="/History" element={<Hist />} />
        <Route path="/AlertDetails/:id" element={<p>Details page</p>} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('History page', () => {
  beforeEach(() => {
    searchAlerts.mockReset()
    searchAlerts.mockResolvedValue(ALERTS)
  })

  it('shows the alerts returned by the API', async () => {
    renderHistory()
    expect(await screen.findByText('192.168.1.66')).toBeInTheDocument()
    expect(screen.getByText('2 alerts found')).toBeInTheDocument()
    expect(screen.getByRole('cell', { name: 'Brute force' })).toBeInTheDocument()
  })

  it('sends the chosen filters only when Search is clicked', async () => {
    const user = userEvent.setup()
    renderHistory()
    await screen.findByText('192.168.1.66')

    await user.selectOptions(screen.getByRole('combobox', { name: /^Severity/ }), 'HIGH')
    await user.type(screen.getByRole('textbox', { name: /^Source IP/ }), '192.168.1.66')
    expect(searchAlerts).toHaveBeenCalledTimes(1)     // typing alone does not search

    await user.click(screen.getByRole('button', { name: 'Search' }))
    expect(searchAlerts).toHaveBeenLastCalledWith(
      expect.objectContaining({ severity: 'HIGH', sourceIp: '192.168.1.66', page: 1 }),
    )
  })

  it('shows a message when nothing matches', async () => {
    searchAlerts.mockResolvedValue({ total: 0, page: 1, size: 20, alerts: [] })
    renderHistory('/History?type=DOS_DDOS')
    expect(await screen.findByText('No alerts match these filters.')).toBeInTheDocument()
  })

  it('keeps the filters when moving to the next page', async () => {
    const user = userEvent.setup()
    searchAlerts.mockResolvedValue({ ...ALERTS, total: 45 })
    renderHistory('/History?type=PORT_SCAN')
    await screen.findByText('Page 1 of 3')

    await user.click(screen.getByRole('button', { name: 'Next' }))
    expect(searchAlerts).toHaveBeenLastCalledWith(expect.objectContaining({ page: '2', type: 'PORT_SCAN' }))
  })

  it('opens the alert details when a row is clicked', async () => {
    const user = userEvent.setup()
    renderHistory()
    await user.click(await screen.findByText('192.168.1.66'))
    expect(screen.getByText('Details page')).toBeInTheDocument()
  })
})
