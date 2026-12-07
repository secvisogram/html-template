import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  enrichDocumentV2_0,
  enrichDocumentV2_1,
} from '../lib/enrichDocument.js'
import HTMLTemplate2_0 from '../lib/HTMLTemplate2_0.js'
import HTMLTemplate2_1 from '../lib/HTMLTemplate2_1.js'
import { renderMarkdown } from '../lib/markdownParser.js'

const fixtures = new URL('./fixtures/', import.meta.url)

/** @type {{ document: string, title: string, url: string, valid: boolean }[]} */
const cases = JSON.parse(
  readFileSync(new URL('secure-href-cases.json', fixtures), 'utf8'),
)

const renderers = /** @type {const} */ ([
  ['2.0', enrichDocumentV2_0, HTMLTemplate2_0],
  ['2.1', enrichDocumentV2_1, HTMLTemplate2_1],
])

describe.each(renderers)(
  'links in the CSAF %s template',
  (version, enrich, template) => {
    it.each(cases)('$title', ({ document, url, valid }) => {
      const csafDocument = JSON.parse(
        readFileSync(new URL(`documents/${document}.json`, fixtures), 'utf8'),
      )
      const { document: enriched } = enrich(csafDocument)
      const html = template({ document: renderMarkdown(enriched) })

      expect(html.includes(`<a href="${url}">`)).toBe(valid)
    })
  },
)

describe('links cannot break out of their attribute', () => {
  it('escapes quotes in an allowed URL', () => {
    const csafDocument = JSON.parse(
      readFileSync(new URL('documents/hostile-2.1.json', fixtures), 'utf8'),
    )
    csafDocument.document.references = [
      {
        category: 'external',
        summary: 'x',
        url: 'https://example.com/"onmouseover="alert(1)',
      },
    ]
    const { document: enriched } = enrichDocumentV2_1(csafDocument)
    const html = HTMLTemplate2_1({ document: renderMarkdown(enriched) })

    expect(html).toContain(
      '<a href="https://example.com/&#34;onmouseover=&#34;alert(1)">',
    )
    expect(html).not.toContain('onmouseover="alert(1)')
  })
})
