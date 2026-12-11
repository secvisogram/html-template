import { execFileSync } from 'node:child_process'
import { describe, expect, it } from 'vitest'

describe('running in an embedded JavaScript engine', () => {
  // Hosts such as the CSAF CMS backend run this library in GraalJS, which
  // resolves npm packages from node_modules but has no Node.js built-ins.
  it('renders a document without loading any Node.js built-in module', () => {
    const html = execFileSync(
      process.execPath,
      [
        '--import',
        new URL('./helpers/denyNodeBuiltins.mjs', import.meta.url).href,
        new URL('./helpers/renderWithoutNodeBuiltins.mjs', import.meta.url)
          .pathname,
      ],
      { encoding: 'utf8' },
    )

    expect(html).toContain('<h1>Portable &lt;Advisory&gt;</h1>')
    expect(html).toContain('<strong>bold</strong>')
  })
})
