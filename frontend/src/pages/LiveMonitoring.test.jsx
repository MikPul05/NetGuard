import { act, fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { getLatestAlerts } from '../api/alerts.js'
import { getSummary } from '../api/stats.js'
import { getCurrentTraffic, getTimeseries, getTopTalkers } from '../api/traffic.js'
import { POLL_MS } from '../constants.js'
import { LiveMonit } from './LiveMonitoring.jsx'

vi.mock('../api/alerts.js', () => ({ getLatestAlerts: vi.fn() }))
vi.mock('../api/stats.js', () => ({ getSummary: vi.fn() }))
vi.mock('../api/traffic.js', () => ({
  getCurrentTraffic: vi.fn(), getTimeseries: vi.fn(), getTopTalkers: vi.fn(),
}))
vi.mock('../components/TrafficChart.jsx', () => ({
  TrafficChart: ({ points }) => <div data-testid="traffic-chart">{points.length} points</div>,
}))

const alert = (id, type, severity, sourceIp) => ({
  id, timestamp: '2025-10-09T08:53:50Z', type, severity, sourceIp, destinationIp: '10.0.0.20',
})
const ALERTS = [
  alert(1, 'PORT_SCAN', 'CRITICAL', '192.168.1.66'),
  alert(2, 'BRUTE_FORCE', 'HIGH', '192.168.1.77'),
  alert(3, 'DOS_DDOS', 'HIGH', 'multiple'),
  alert(4, 'ABNORMAL_TRAFFIC', 'MEDIUM', '192.168.1.15'),
  alert(5, 'SUSPICIOUS_CONNECTION_PATTERN', 'LOW', '192.168.1.88'),
  alert(6, 'UNKNOWN_ANOMALY', 'LOW', '192.168.1.99'),
]

const advance = (ms) => act(() => vi.advanceTimersByTimeAsync(ms))

function renderLive() {
  return render(
    <MemoryRouter initialEntries={['/']}>
      <Routes>
        <Route path="/" element={<LiveMonit />} />
        <Route path="/AlertDetails/:id" element={<p>Details of alert</p>} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('Live Monitoring page', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    for (const fn of [getLatestAlerts, getSummary, getCurrentTraffic, getTimeseries, getTopTalkers]) fn.mockReset()
    getLatestAlerts.mockResolvedValue(ALERTS)
    getSummary.mockResolvedValue({ bySeverity: { CRITICAL: 1, HIGH: 2, MEDIUM: 1, LOW: 2 }, byType: {} })
    getCurrentTraffic.mockResolvedValue({ windowSeconds: 10, flowsPerSec: 157.9, packetsPerSec: 812.4, bytesPerSec: 2048 })
    getTimeseries.mockResolvedValue([
      { timestampUnixUs: 1760000000000000, flowCount: 10, packetCount: 40, byteCount: 4000 },
      { timestampUnixUs: 1760000010000000, flowCount: 12, packetCount: 50, byteCount: 5000 },
    ])
    getTopTalkers.mockResolvedValue([
      { sourceIp: '192.168.1.66', totalBytes: 1536, flowCount: 100 },
      { sourceIp: '10.0.0.53', totalBytes: 512, flowCount: 30 },
    ])
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('shows alert counts per severity and only the 5 newest alerts', async () => {
    renderLive()
    await advance(0)
    const tile = (label) => screen.getByText(label, { selector: '.tile-label' }).closest('.tile')
    expect(within(tile('CRITICAL')).getByText('1')).toBeInTheDocument()
    expect(within(tile('HIGH')).getByText('2')).toBeInTheDocument()
    expect(within(tile('LOW')).getByText('2')).toBeInTheDocument()
    const table = screen.getByText('Latest alerts').closest('.card').querySelector('table')
    expect(within(table).getAllByRole('row')).toHaveLength(6)
    expect(within(table).getByText('Port scan')).toBeInTheDocument()
    expect(within(table).queryByText('192.168.1.99')).not.toBeInTheDocument()
  })

  it('shows current traffic rates, the time series and top talkers', async () => {
    renderLive()
    await advance(0)
    const tile = (label) => screen.getByText(label, { selector: '.tile-label' }).closest('.tile')
    expect(within(tile('Flows / s')).getByText('157.9')).toBeInTheDocument()
    expect(within(tile('Packets / s')).getByText('812.4')).toBeInTheDocument()
    expect(within(tile('Bytes / s')).getByText('2.0 KB/s')).toBeInTheDocument()
    expect(screen.getByTestId('traffic-chart')).toHaveTextContent('2 points')
    const talkers = screen.getByText('Top talkers (by bytes sent)').closest('section')
    expect(within(talkers).getByText('192.168.1.66')).toBeInTheDocument()
    expect(within(talkers).getByText('1.5 KB')).toBeInTheDocument()
    expect(getTopTalkers).toHaveBeenCalledWith(5)
  })

  it('requests 1 s, 10 s or 60 s buckets for the chart (F05)', async () => {
    renderLive()
    await advance(0)
    expect(getTimeseries).toHaveBeenLastCalledWith('10s')
    fireEvent.change(screen.getByDisplayValue('10 s buckets'), { target: { value: '60s' } })
    await advance(0)
    expect(getTimeseries).toHaveBeenLastCalledWith('60s')
    fireEvent.change(screen.getByDisplayValue('60 s buckets'), { target: { value: '1s' } })
    await advance(0)
    expect(getTimeseries).toHaveBeenLastCalledWith('1s')
  })

  it('refreshes every poll interval and keeps data when one source fails', async () => {
    renderLive()
    await advance(0)
    expect(getCurrentTraffic).toHaveBeenCalledTimes(1)
    getTopTalkers.mockRejectedValue(new Error('Request failed with status code 429'))
    await advance(POLL_MS)
    expect(getCurrentTraffic).toHaveBeenCalledTimes(2)
    expect(getLatestAlerts).toHaveBeenCalledTimes(2)
    expect(screen.getByText(/Some data could not be refreshed: Request failed with status code 429/)).toBeInTheDocument()
    expect(screen.getByText('Top talkers (by bytes sent)').closest('section')).toHaveTextContent('192.168.1.66')
  })

  it('explains an empty platform', async () => {
    getLatestAlerts.mockResolvedValue([])
    getTimeseries.mockResolvedValue([])
    getTopTalkers.mockResolvedValue([])
    renderLive()
    await advance(0)
    expect(screen.getByText('No alerts yet.')).toBeInTheDocument()
    expect(screen.getAllByText('No flows stored yet.')).toHaveLength(2)
  })

  it('opens the details of an alert from the list', async () => {
    renderLive()
    await advance(0)
    fireEvent.click(screen.getByText('192.168.1.77').closest('tr'))
    await advance(0)
    expect(screen.getByText('Details of alert')).toBeInTheDocument()
  })
})
