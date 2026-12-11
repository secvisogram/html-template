import { describe, expect, it } from 'vitest'
import {
  removeTrailingComma,
  secureHref,
  upperFirst,
} from '../lib/liquidFilters.js'

describe('removeTrailingComma', () => {
  it('removes the last comma from the text', () => {
    expect(removeTrailingComma('a, b, c, ')).toBe('a, b, c')
  })

  it('returns the text unchanged when there is no comma', () => {
    expect(removeTrailingComma('a single value')).toBe('a single value')
  })

  it('strips a comma that is the very first character, leaving an empty string', () => {
    // Regression test: a single empty-string list entry renders as ", " and
    // used to keep a stray leading comma.
    expect(removeTrailingComma(', ')).toBe('')
  })

  it('treats a missing value as empty text', () => {
    expect(removeTrailingComma(undefined)).toBe('')
    expect(removeTrailingComma(null)).toBe('')
  })
})

describe('upperFirst', () => {
  it('capitalises the first character and leaves the rest alone', () => {
    expect(upperFirst('vendor_fix')).toBe('Vendor_fix')
    expect(upperFirst('someCamelCase')).toBe('SomeCamelCase')
  })

  it('leaves an already-capitalised string unchanged', () => {
    expect(upperFirst('Already')).toBe('Already')
  })

  it('treats a missing value as empty text', () => {
    expect(upperFirst(undefined)).toBe('')
  })
})

describe('secureHref', () => {
  it.each([
    ['#fragment', 'href="#fragment"'],
    ['mailto:test@example.com', 'href="mailto:test@example.com"'],
    ['tel:+123456789', 'href="tel:+123456789"'],
    ['http://example.com', 'href="http://example.com"'],
    ['https://example.com', 'href="https://example.com"'],
    ['ftp://example.com/file', 'href="ftp://example.com/file"'],
  ])('accepts allow-listed scheme %s', (url, expected) => {
    expect(secureHref(url)).toBe(expected)
  })

  it.each([
    ['javascript:alert(1)'],
    ['data:text/html,<script>alert(1)</script>'],
    ['vbscript:msgbox(1)'],
    [''],
  ])('rejects disallowed scheme %s', (url) => {
    expect(secureHref(url)).toBe('')
  })

  it('rejects a missing value', () => {
    expect(secureHref(undefined)).toBe('')
    expect(secureHref(null)).toBe('')
  })

  it('HTML-escapes the URL so it cannot break out of the attribute', () => {
    expect(secureHref('https://example.com/?a="x"&b=<y>\'z\'')).toBe(
      'href="https://example.com/?a=&#34;x&#34;&amp;b=&lt;y&gt;&#39;z&#39;"',
    )
  })

  it('accepts a valid base64-encoded PNG data URI', () => {
    // "QUJD" (base64 for "ABC") is valid base64; content doesn't matter here.
    expect(secureHref('data:image/png;base64,QUJD')).toBe(
      'href="data:image/png;base64,QUJD"',
    )
  })

  it('accepts a valid base64-encoded data URI whose payload contains "/" and "="', () => {
    expect(secureHref('data:image/png;base64,////')).toBe(
      'href="data:image/png;base64,////"',
    )
    expect(secureHref('data:image/gif;base64,QUI=')).toBe(
      'href="data:image/gif;base64,QUI="',
    )
  })

  it('rejects a data URI with a disallowed mime type', () => {
    expect(secureHref('data:application/pdf;base64,QUJD')).toBe('')
  })

  it('rejects a data URI with an allowed mime type but invalid base64 payload', () => {
    expect(secureHref('data:image/png;base64,not-base64!!')).toBe('')
  })

  it('rejects a data URI without a payload separator', () => {
    expect(secureHref('data:image/png;base64')).toBe('')
  })
})
