import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { ConfigField } from './ConfigField.jsx'

describe('ConfigField', () => {
  it('shows the value and the validation error of a number field', () => {
    const field = { key: 'min_attempts', label: 'Min. connection attempts', type: 'int', min: 1 }
    render(<ConfigField field={field} value="abc" error="Enter a whole number" onChange={() => {}} />)
    expect(screen.getByText('Min. connection attempts')).toBeInTheDocument()
    expect(screen.getByRole('textbox')).toHaveValue('abc')
    expect(screen.getByText('Enter a whole number')).toHaveClass('error')
  })

  it('offers 1 s, 10 s and 60 s windows and keeps an unusual value selectable', () => {
    const field = { key: 'window_seconds', label: 'Time window', type: 'window' }
    render(<ConfigField field={field} value="30" onChange={() => {}} />)
    expect(screen.getAllByRole('option').map((o) => o.textContent)).toEqual(['1 s', '10 s', '60 s', '30 s'])
    expect(screen.getByRole('combobox')).toHaveValue('30')
  })

  it('adds a feature when its checkbox is ticked', async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    const field = { key: 'features', label: 'Features', type: 'features' }
    render(<ConfigField field={field} value={['byte_count']} onChange={onChange} />)

    await user.click(screen.getByRole('checkbox', { name: 'Connection attempts' }))
    expect(onChange).toHaveBeenCalledWith(['byte_count', 'connection_attempts'])
  })
})
