import { describe, expect, it } from 'vitest'
import { normalizeHtml } from './helpers/normalizeHtml.js'

describe('normalizeHtml', () => {
  it('treats outputs that differ only in whitespace as equal', () => {
    const a = '<p>\n  Hello   <b>World</b>\n</p>\n\n\n<p>x</p>'
    const b = '<p> Hello <b>World</b> </p> <p>x</p>'

    expect(normalizeHtml(a)).toBe(normalizeHtml(b))
  })

  it('does not treat a missing space between inline elements as whitespace-only', () => {
    expect(normalizeHtml('<b>a</b> <i>b</i>')).not.toBe(
      normalizeHtml('<b>a</b><i>b</i>'),
    )
  })

  it('treats outputs that differ in content as different', () => {
    expect(normalizeHtml('<p>one</p>')).not.toBe(normalizeHtml('<p>two</p>'))
    expect(normalizeHtml('<p>&lt;x&gt;</p>')).not.toBe(
      normalizeHtml('<p><x></p>'),
    )
  })

  it('treats / = and ` as equal whether written literally or as an entity', () => {
    const entities = '<a href="a&#x2F;b?c&#x3D;d">&#x60;</a>'
    const literals = '<a href="a/b?c=d">`</a>'

    expect(normalizeHtml(entities)).toBe(normalizeHtml(literals))
  })

  it('does not decode other entities', () => {
    expect(normalizeHtml('&amp;#x2F;')).not.toBe(normalizeHtml('&#x2F;'))
    expect(normalizeHtml('&lt;')).not.toBe(normalizeHtml('<'))
  })

  it('ignores the content of <style> tags but not their presence', () => {
    expect(normalizeHtml('<style>a { b: c }</style><p>x</p>')).toBe(
      normalizeHtml('<style>d { e: f }</style><p>x</p>'),
    )
    expect(normalizeHtml('<style>a</style><p>x</p>')).not.toBe(
      normalizeHtml('<p>x</p>'),
    )
  })
})
