import { describe, expect, it } from 'vitest'
import { DEFAULT_CONFIG } from '../configFields.js'
import { fromForm, toForm } from './configForm.js'

// form filled from the defaults, with some fields overridden
const errorsFor = (changes) => fromForm({ ...toForm(DEFAULT_CONFIG), ...changes }, DEFAULT_CONFIG).errors

describe('config form conversion', () => {
  it('round-trips the default config without errors', () => {
    const { config, errors } = fromForm(toForm(DEFAULT_CONFIG), DEFAULT_CONFIG)
    expect(errors).toEqual({})
    expect(config).toEqual(DEFAULT_CONFIG)
  })

  it('rejects invalid whole numbers', () => {
    const id = 'rules.brute_force.min_attempts'
    expect(errorsFor({ [id]: 'abc' })[id]).toBe('Enter a whole number')
    expect(errorsFor({ [id]: '0' })[id]).toBe('Must be at least 1')
  })

  it('rejects ports outside 1-65535', () => {
    const id = 'rules.brute_force.ports'
    expect(errorsFor({ [id]: '22, 70000' })[id]).toBe('Ports must be whole numbers 1–65535')
  })
})
