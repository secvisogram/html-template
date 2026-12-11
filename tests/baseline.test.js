import { readdirSync, readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import {
  enrichDocumentV2_0,
  enrichDocumentV2_1,
} from '../lib/enrichDocument.js'
import HTMLTemplate2_0 from '../lib/HTMLTemplate2_0.js'
import HTMLTemplate2_1 from '../lib/HTMLTemplate2_1.js'
import { renderMarkdown } from '../lib/markdownParser.js'
import { normalizeHtml } from './helpers/normalizeHtml.js'

const documentsDir = new URL('./fixtures/documents/', import.meta.url)
const baselineDir = new URL('./fixtures/baseline/', import.meta.url)

const cases = readdirSync(baselineDir)
  .filter((file) => file.endsWith('.html'))
  .sort()
  .map((file) => {
    const [, id, version] = /^(.*)\.(2\.[01])\.html$/.exec(file) ?? []
    return { file, id, version }
  })

/**
 * @param {string} version
 * @param {{}} csafDocument
 */
function render(version, csafDocument) {
  const [enrich, template] =
    version === '2.0'
      ? [enrichDocumentV2_0, HTMLTemplate2_0]
      : [enrichDocumentV2_1, HTMLTemplate2_1]
  const { document } = enrich(csafDocument)
  return template({ document: renderMarkdown(document) })
}

describe('rendered output matches the recorded baseline', () => {
  it('covers every document in both CSAF versions', () => {
    expect(cases.length).toBeGreaterThanOrEqual(100)
  })

  it.each(cases)('$id (CSAF $version template)', ({ file, id, version }) => {
    const csafDocument = JSON.parse(
      readFileSync(new URL(`${id}.json`, documentsDir), 'utf8'),
    )
    const expected = readFileSync(new URL(file, baselineDir), 'utf8')

    expect(normalizeHtml(render(version, csafDocument))).toBe(
      normalizeHtml(expected),
    )
  })
})
