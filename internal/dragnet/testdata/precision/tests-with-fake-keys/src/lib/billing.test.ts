import { expect, it } from 'vitest'
import { check } from './billing'

const apiKey = "sk-proj-" + "Zq8Lm2Rt5Wv9"
const secret = "Xk3Pd7Qn" + "2Lr9Tv4Bm"

it('rejects a key that is not ours', () => {
  expect(check(apiKey + secret)).toBe(false)
})
