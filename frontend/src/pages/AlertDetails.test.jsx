import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { getAlert } from '../api/alerts.js'
import { getEvidence, getTrace } from '../api/detections.js'
import { AlertDet } from './AlertDetails.jsx'

vi.mock('../api/alerts.js', () => ({ getAlert: vi.fn() }))
vi.mock('../api/detections.js', () => ({ getEvidence: vi.fn(), getTrace: vi.fn() }))

const ALERT = {
  id: 42, timestamp: '2025-10-09T08:53:50Z', type: 'PORT_SCAN', severity: 'CRITICAL',
  sourceIp: '192.168.1.66', destinationIp: '10.0.0.20',
  detections: [{
    detectionId: 'd91154d3', type: 'PORT_SCAN', severity: 'CRITICAL', confidence: 0.88,
    window: '10s', methods: ['rule', 'statistical'],
    explanation: 'Port scan detected via rule & statistical: 192.168.1.66 contacted 100 unique ports.',
  }],
}
const EVIDENCE = {
  evidence: { uniqueDstPorts: 100, connectionAttempts: 100 },
  thresholds: { uniqueDstPorts: 20 },
  statisticalEvidence: { zScore: 12.5, zScoreFeature: 'uniqueDstPorts', baselineMean: 2.1, baselineStd: 1.3 },
}
const TRACE = {
  detectionId: 'd91154d3', inputSource: { file: 'kafka:flows' }, windowStartUnixUs: 1760000030000000,
  contributingFlowCount: 2,
  flows: [
    { flowId: 1, startTimeUnixUs: 1760000030100000, sourceIp: '192.168.1.66', destinationIp: '10.0.0.20',
      destinationPort: 22, protocol: 6, packets: 1, bytes: 60 },
    { flowId: 2, startTimeUnixUs: 1760000030200000, sourceIp: '192.168.1.66', destinationIp: '10.0.0.20',
      destinationPort: 23, protocol: 6, packets: 1, bytes: 60 },
  ],
}

function renderDetails(id = '42') {
  return render(
    <MemoryRouter initialEntries={[`/AlertDetails/${id}`]}>
      <Routes>
        <Route path="/AlertDetails/:id" element={<AlertDet />} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('Alert Details page', () => {
  beforeEach(() => {
    getAlert.mockReset()
    getEvidence.mockReset()
    getTrace.mockReset()
    getAlert.mockResolvedValue(ALERT)
    getEvidence.mockResolvedValue(EVIDENCE)
    getTrace.mockResolvedValue(TRACE)
  })

  it('shows the classification of the alert and its detection', async () => {
    renderDetails()
    expect(await screen.findByRole('heading', { level: 1, name: /Port scan/ })).toBeInTheDocument()
    expect(getAlert).toHaveBeenCalledWith('42')
    expect(screen.getByText('Alert #42')).toBeInTheDocument()
    expect(screen.getByText(/192\.168\.1\.66 → 10\.0\.0\.20/)).toBeInTheDocument()
    expect(screen.getByText(/1 detection\(s\)/)).toBeInTheDocument()
    expect(screen.getByText(/Confidence/)).toHaveTextContent('Confidence88 %')
    expect(screen.getByText('10s')).toBeInTheDocument()
    expect(screen.getByText('rule')).toBeInTheDocument()
    expect(screen.getByText('statistical')).toBeInTheDocument()
    expect(screen.getByText(/contacted 100 unique ports/)).toBeInTheDocument()
  })

  it('explains the detection with evidence, thresholds and the z-score', async () => {
    renderDetails()
    const table = await screen.findByRole('table')
    const row = within(table).getByText('Unique destination ports').closest('tr')
    expect(within(row).getByText('100')).toBeInTheDocument()
    expect(within(row).getByText('20')).toBeInTheDocument()
    expect(within(row).getByText('▲ exceeded')).toBeInTheDocument()
    expect(row).toHaveClass('exceeded')
    const attempts = within(table).getByText('Connection attempts').closest('tr')
    expect(attempts).not.toHaveClass('exceeded')
    expect(screen.getByText(/z-score/)).toHaveTextContent('z-score 12.5 on Unique destination ports')
    expect(getEvidence).toHaveBeenCalledWith('d91154d3')
  })

  it('loads the contributing flows only when asked and can hide them again', async () => {
    const user = userEvent.setup()
    renderDetails()
    const button = await screen.findByRole('button', { name: 'Show contributing flows' })
    expect(getTrace).not.toHaveBeenCalled()

    await user.click(button)
    expect(await screen.findByText(/2 flow\(s\)/)).toBeInTheDocument()
    expect(getTrace).toHaveBeenCalledWith('d91154d3')
    expect(screen.getByText('kafka:flows')).toBeInTheDocument()
    expect(screen.getAllByText('TCP')).toHaveLength(2)
    expect(screen.getByText('23')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Hide contributing flows' }))
    expect(screen.queryByText(/2 flow\(s\)/)).not.toBeInTheDocument()
  })

  it('says when the alert does not exist', async () => {
    getAlert.mockRejectedValue(Object.assign(new Error('Not found'), { response: { status: 404 } }))
    renderDetails('99')
    expect(await screen.findByText('Alert #99 was not found.')).toBeInTheDocument()
  })

  it('shows other API errors and alerts without detections', async () => {
    getAlert.mockRejectedValueOnce(new Error('Network Error'))
    const { unmount } = renderDetails()
    expect(await screen.findByText('Could not load alert: Network Error')).toBeInTheDocument()
    unmount()

    getAlert.mockResolvedValue({ ...ALERT, detections: [] })
    renderDetails()
    expect(await screen.findByText('No detections linked to this alert.')).toBeInTheDocument()
  })
})
