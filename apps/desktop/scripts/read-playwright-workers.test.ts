import { describe, expect, it } from 'vitest'

import { readPlaywrightWorkers } from './read-playwright-workers'

describe('readPlaywrightWorkers', () => {
  it('honors the serialized CI worker cap', () => {
    expect(readPlaywrightWorkers('1')).toBe(1)
  })

  it('ignores unset or invalid values so Playwright keeps its default', () => {
    expect(readPlaywrightWorkers(undefined)).toBeUndefined()
    expect(readPlaywrightWorkers('')).toBeUndefined()
    expect(readPlaywrightWorkers('0')).toBeUndefined()
    expect(readPlaywrightWorkers('not-a-number')).toBeUndefined()
  })
})
