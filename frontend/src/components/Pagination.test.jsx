import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it, vi } from 'vitest'
import { Pagination } from './Pagination.jsx'

describe('Pagination', () => {
  it('shows the page count and disables Previous on the first page', () => {
    render(<Pagination page={1} size={20} total={45} onChange={() => {}} />)
    expect(screen.getByText('Page 1 of 3')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Previous' })).toBeDisabled()
  })

  it('asks for the next and previous page', async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    render(<Pagination page={2} size={20} total={45} onChange={onChange} />)

    await user.click(screen.getByRole('button', { name: 'Next' }))
    await user.click(screen.getByRole('button', { name: 'Previous' }))
    expect(onChange.mock.calls).toEqual([[3], [1]])
  })

  it('shows nothing when everything fits on one page', () => {
    const { container } = render(<Pagination page={1} size={20} total={20} onChange={() => {}} />)
    expect(container).toBeEmptyDOMElement()
  })
})
