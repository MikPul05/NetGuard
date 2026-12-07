// Runs before every test file
import '@testing-library/jest-dom/vitest'   // adds toBeInTheDocument(), toBeDisabled(), ...
import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'

afterEach(() => cleanup())   // remove rendered components between tests
