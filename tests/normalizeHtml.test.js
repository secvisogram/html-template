import { describe, expect, it } from 'vitest'
import { normalizeHtml } from './helpers/normalizeHtml.js'

describe('normalizeHtml', () => {
  it('treats outputs that differ only in whitespace as equal', () => {
    const a = '<p>\n  Hello   <b>World</b>\n</p>\n\n\n<p>x</p>'
    const b = '<p> Hello <b>World</b> </p> <p>x</p>'

    expect(normalizeHtml(a)).toBe(normalizeHtml(b))
  })

  it('does not ignore whitespace between two tags', () => {
    // These render differently (a space between inline elements).
    expect(normalizeHtml('<b>a</b> <i>b</i>')).not.toBe(
      normalizeHtml('<b>a</b><i>b</i>'),
    )
    expect(normalizeHtml('<ul>\n  <li>a</li>\n</ul>')).not.toBe(
      normalizeHtml('<ul><li>a</li></ul>'),
    )
  })

  it('does not ignore whitespace between text and a tag', () => {
    expect(normalizeHtml('a <b>b</b>')).not.toBe(normalizeHtml('a<b>b</b>'))
    expect(normalizeHtml('<b>a</b> b')).not.toBe(normalizeHtml('<b>a</b>b'))
    expect(normalizeHtml('<p>a b</p>')).not.toBe(normalizeHtml('<p>ab</p>'))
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

  it('treats &quot; and &#34; as equal', () => {
    expect(normalizeHtml('<a title="&quot;x&quot;">&quot;</a>')).toBe(
      normalizeHtml('<a title="&#34;x&#34;">&#34;</a>'),
    )
  })

  it('does not decode other entities', () => {
    expect(normalizeHtml('&amp;#x2F;')).not.toBe(normalizeHtml('&#x2F;'))
    expect(normalizeHtml('&lt;')).not.toBe(normalizeHtml('<'))
  })

  it('does not ignore the content of <style> tags', () => {
    expect(normalizeHtml('<style>a { b: c }</style>')).not.toBe(
      normalizeHtml('<style>d { e: f }</style>'),
    )
  })
})
