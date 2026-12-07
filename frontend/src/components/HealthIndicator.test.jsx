import { render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { getHealth } from '../api/health.js'
import { HealthIndicator } from './HealthIndicator.jsx'

// replace the real API call with a fake one
vi.mock('../api/health.js', () => ({ getHealth: vi.fn() }))

describe('HealthIndicator', () => {
  beforeEach(() => {
    getHealth.mockReset()
  })

  it('shows "All systems OK" when the database and Kafka are up', async () => {
    getHealth.mockResolvedValue({ status: 'healthy', database: 'healthy', kafka: 'healthy' })
    render(<HealthIndicator />)
    expect(await screen.findByText('All systems OK')).toBeInTheDocument()
  })

  it('says which part is down when the platform is degraded', async () => {
    getHealth.mockResolvedValue({ status: 'degraded', database: 'healthy', kafka: 'unhealthy' })
    render(<HealthIndicator />)
    expect(await screen.findByText('Degraded – DB OK, Kafka down')).toBeInTheDocument()
  })

  it('shows "API offline" when the API cannot be reached', async () => {
    getHealth.mockRejectedValue(new Error('Network Error'))
    render(<HealthIndicator />)
    expect(await screen.findByText('API offline')).toBeInTheDocument()
  })
})
