import { describe, expect, it } from 'vitest'
import {
  enrichDocumentV2_0,
  enrichDocumentV2_1,
  HTMLTemplate2_0,
  HTMLTemplate2_1,
  InvalidTemplateError,
  renderMarkdown,
} from '../index.js'
import gutenbergCss from '../lib/css/gutenberg.js'
import modernCss from '../lib/css/modern.js'
import previewCss from '../lib/css/preview.js'

/**
 * @param {string} version
 * @param {string} title
 */
function csafDocument(version, title) {
  return {
    document: {
      title,
      category: 'csaf_base',
      csaf_version: version,
      distribution: { tlp: { label: 'WHITE' } },
      lang: 'en',
      publisher: {
        category: 'vendor',
        name: 'Acme Inc',
        namespace: 'https://example.com',
      },
      tracking: {
        id: 'ACME-2024-001',
        status: 'final',
        version: '1',
        initial_release_date: '2024-01-01T00:00:00Z',
        current_release_date: '2024-01-01T00:00:00Z',
        revision_history: [
          { date: '2024-01-01T00:00:00Z', number: '1', summary: 'Initial' },
        ],
      },
      notes: [{ category: 'summary', text: '**Important** summary' }],
    },
    vulnerabilities: [
      {
        title: 'Example vuln',
        notes: [{ category: 'description', text: 'desc' }],
      },
    ],
  }
}

/**
 * @param {string} [title]
 * @returns {any}
 */
function enriched2_0(title = 'Test Advisory') {
  return renderMarkdown(enrichDocumentV2_0(csafDocument('2.0', title)).document)
}

/**
 * @param {string} [title]
 * @returns {any}
 */
function enriched2_1(title = 'Test Advisory 2.1') {
  return renderMarkdown(enrichDocumentV2_1(csafDocument('2.1', title)).document)
}

const versions = /** @type {const} */ ([
  ['2.0', HTMLTemplate2_0, enriched2_0],
  ['2.1', HTMLTemplate2_1, enriched2_1],
])

describe.each(versions)('CSAF %s custom template', (_, render, enrich) => {
  it('fully replaces the bundled template', () => {
    const html = render({
      document: enrich('Custom Title'),
      template: '<p>{{ document.title }} by {{ document.publisher.name }}</p>',
    })

    expect(html).toBe('<p>Custom Title by Acme Inc</p>')
  })

  it('can use the enriched fields and the custom filters', () => {
    const html = render({
      document: enrich(),
      template: [
        '{% for note in document.notes_summary %}{{ note.text | raw }}{% endfor %}',
        '{{ "csaf_base" | upper_first | replace: "_", " " }}',
        '{{ "a, b, " | remove_trailing_comma }}',
        '<a {{ "https://example.com/?a=1&b=2" | secure_href | raw }}>link</a>',
        '<a {{ "javascript:alert(1)" | secure_href | raw }}>bad</a>',
      ].join('|'),
    })

    expect(html).toBe(
      [
        '<p><strong>Important</strong> summary</p>',
        'Csaf base',
        'a, b',
        '<a href="https://example.com/?a=1&amp;b=2">link</a>',
        '<a >bad</a>',
      ].join('|'),
    )
  })
})

describe.each(versions)(
  'CSAF %s unstable CSS partials',
  (_, render, enrich) => {
    it.each([
      ['_gutenberg_css', gutenbergCss],
      ['_modern_css', modernCss],
      ['_preview_css', previewCss],
    ])('%s outputs its stylesheet unchanged', (partial, css) => {
      const html = render({
        document: enrich(),
        template: `<style>{% render '${partial}' %}</style>`,
      })

      expect(html).toBe(`<style>${css}</style>`)
    })
  },
)

describe.each(versions)('CSAF %s content partials', (_, render, enrich) => {
  it('can be used by a custom template', () => {
    const html = render({
      document: enrich(),
      template:
        "{% render '_url', url: 'https://example.com/a' %}|{% render '_product_status_header' %}",
    })

    expect(html).toContain('<a href="https://example.com/a">')
    expect(html).toContain('<th>Product</th>')
  })
})

describe.each(versions)('CSAF %s template errors', (_, render, enrich) => {
  it.each([
    ['an unclosed tag', 'ok\n{% if document.title %}never closed', 2],
    ['an unknown tag', 'ok\n{% nope %}', 2],
    ['an unclosed output', 'ok\nok\n{{ document.title', 3],
    ['an unknown filter', 'ok\n{{ document.title | nope }}', 2],
  ])(
    'reports %s as an InvalidTemplateError with its line',
    (_, template, line) => {
      const error = catchError(() => render({ document: enrich(), template }))

      expect(error).toBeInstanceOf(InvalidTemplateError)
      expect(error.message).toContain(`line:${line}`)
      expect(error.line).toBe(line)
      expect(error.column).toBeGreaterThanOrEqual(1)
      expect(error.cause).toBeInstanceOf(Error)
    },
  )

  it('reports a failing partial lookup as an ordinary error', () => {
    const error = catchError(() =>
      render({ document: enrich(), template: "{% render 'my_partial' %}" }),
    )

    expect(error).toBeInstanceOf(Error)
    expect(error).not.toBeInstanceOf(InvalidTemplateError)
  })

  it('does not read files for author-supplied partials', () => {
    const template =
      "{% render './package.json' %}{% include '../package.json' %}"

    let html = ''
    let error
    try {
      html = render({ document: enrich(), template })
    } catch (e) {
      error = e
    }

    expect(error).not.toBeInstanceOf(InvalidTemplateError)
    expect(html).not.toContain('@secvisogram/html-template')
  })
})

/** @param {() => unknown} fn */
function catchError(fn) {
  try {
    fn()
  } catch (error) {
    return /** @type {any} */ (error)
  }
  throw new Error('expected the function to throw')
}

describe.each(versions)('CSAF %s escaping', (_, render, enrich) => {
  it('escapes fields unless the template uses | raw', () => {
    const document = enrich()
    document.document.title = '<script>alert(1)</script>'

    const html = render({
      document,
      template: '{{ document.title }}|{{ document.title | raw }}',
    })

    expect(html).toBe(
      '&lt;script&gt;alert(1)&lt;/script&gt;|<script>alert(1)</script>',
    )
  })
})

describe.each(versions)('CSAF %s render limit', (_, render, enrich) => {
  const runaway =
    '{% for i in (1..100000) %}{% for j in (1..100000) %}{{ i }}{% endfor %}{% endfor %}'

  it('stops a runaway template with an ordinary error', () => {
    const error = catchError(() =>
      render({ document: enrich(), template: runaway, renderLimit: 50 }),
    )

    expect(error).not.toBeInstanceOf(InvalidTemplateError)
    expect(error.message).toContain('render limit exceeded')
  })

  it('does not stop a template that finishes within the limit', () => {
    expect(
      render({
        document: enrich('Custom Title'),
        template: '{{ document.title }}',
        renderLimit: 10_000,
      }),
    ).toBe('Custom Title')
  })

  it('applies to the bundled template as well', () => {
    expect(() => render({ document: enrich(), renderLimit: 0.000001 })).toThrow(
      'render limit exceeded',
    )
  })
})

describe('a template for one CSAF version', () => {
  it('renders data of the other version without validation', () => {
    const template =
      '{{ document.title }}:{% for cwe in document.vulnerabilities[0].cwes %}{{ cwe.id }}{% endfor %}'

    expect(HTMLTemplate2_0({ document: enriched2_1('x'), template })).toBe('x:')
    expect(HTMLTemplate2_1({ document: enriched2_0('y'), template })).toBe('y:')
  })
})

describe.each(versions)('CSAF %s template variables', (_, render, enrich) => {
  it('are read as `variables`, escaped unless the template uses | raw', () => {
    const html = render({
      document: enrich(),
      template: '{{ variables.note }}|{{ variables.note | raw }}',
      variables: { note: '<b>hi</b>' },
    })

    expect(html).toBe('&lt;b&gt;hi&lt;/b&gt;|<b>hi</b>')
  })

  it('output a data URI unchanged', () => {
    const logo = 'data:image/png;base64,iVBORw0KGgo+/8AAAANSUhEUg==='

    const html = render({
      document: enrich(),
      template: '<img src="{{ variables.logo }}">',
      variables: { logo },
    })

    expect(html).toBe(`<img src="${logo}">`)
  })

  it('are never merged into the root and cannot change the document data', () => {
    const html = render({
      document: enrich('Real Title'),
      template:
        '{{ document.title }}|{{ vulnerabilities.size }}|{{ variables.document.title }}',
      variables: { document: { title: 'Fake' }, vulnerabilities: [1, 2, 3] },
    })

    expect(html).toBe('Real Title|1|Fake')
  })

  it('are empty without `variables`', () => {
    const html = render({
      document: enrich(),
      template: '[{{ variables.logo }}]{{ variables | json }}',
    })

    expect(html).toBe('[]{}')
  })

  it('do not change the bundled template', () => {
    const document = enrich()

    expect(render({ document, variables: { logo: 'x', document: 'y' } })).toBe(
      render({ document }),
    )
  })
})
