# @secvisogram/html-template

A JavaScript library for rendering [CSAF](https://oasis-open.github.io/csaf-documentation/)
(Common Security Advisory Framework) documents (versions 2.0 and 2.1) to HTML,
using the same [Liquid](https://liquidjs.com/) templates as [Secvisogram](https://github.com/secvisogram/secvisogram).

It is used by [`@secvisogram/cli`](https://github.com/secvisogram/cli) to
render CSAF documents from the command line, and by the Secvisogram web app
itself for its preview/export features.

## Installation

```sh
npm install @secvisogram/html-template
```

## Usage

Rendering a document is a three-step pipeline: enrich the raw CSAF document
with the data the template needs, render markdown fields, then render the
HTML template. All three steps apply to both CSAF versions.

### CSAF 2.0

```js
import {
  enrichDocumentV2_0,
  HTMLTemplate2_0,
  renderMarkdown,
} from '@secvisogram/html-template'

const csafDocument = JSON.parse(await readFile('advisory.json', 'utf8'))

const { document: enriched } = enrichDocumentV2_0(csafDocument)
const parsed = renderMarkdown(enriched)
const html = HTMLTemplate2_0({ document: parsed })
```

### CSAF 2.1

```js
import {
  enrichDocumentV2_1,
  HTMLTemplate2_1,
  renderMarkdown,
} from '@secvisogram/html-template'

const csafDocument = JSON.parse(await readFile('advisory.json', 'utf8'))

const { document: enriched } = enrichDocumentV2_1(csafDocument)
const parsed = renderMarkdown(enriched)
const html = HTMLTemplate2_1({ document: parsed })
```

> [!IMPORTANT]
> Always call `renderMarkdown` on the _enriched_ document (the return value
> of `enrichDocumentV2_0`/`enrichDocumentV2_1`), not the original raw
> document, and always pass its result into `HTMLTemplate2_0`/
> `HTMLTemplate2_1`. Skipping this step - or passing the wrong document -
> means markdown syntax (e.g. `**bold**`) in text fields such as notes,
> references, and remediation details will appear as raw, unrendered
> markdown in the output HTML.

## API

### `enrichDocumentV2_0(document)` / `enrichDocumentV2_1(document)`

Takes a raw, parsed CSAF 2.0 or 2.1 document (a plain object, as produced by
`JSON.parse`) and returns `{ document }`, a deep-cloned copy enriched with
the extra, denormalised data the templates rely on - for example:

- resolving `product_id`/`group_id` references (in `product_status`,
  `remediations`, `threats`, `product_groups`, ...) to include the
  product/group's display name
- attaching the matching CVSS vector string/base score (and, for CSAF 2.1,
  which CVSS version it came from) to each affected product
- computing `document.max_base_score`, the highest CVSS base score across
  all vulnerabilities
- splitting `notes` (both document-level and per-vulnerability) and
  `remediations`/`threats` into per-category buckets (e.g.
  `notes_summary`, `remediations_vendor_fix`, `threats_impact`, ...), sorted
  by date where applicable

The original input document is not mutated.

`enrichDocumentV2_0` reads CVSS data from `vulnerability.scores[].cvss_v3`
(the CSAF 2.0 shape, which only ever carries CVSS v3). `enrichDocumentV2_1`
reads it from `vulnerability.metrics[].content` (the CSAF 2.1 shape), where
`cvss_v2`, `cvss_v3`, and `cvss_v4` are all optional, independent siblings -
a single metric may carry more than one CVSS version at once. When more than
one is present, `enrichDocumentV2_1` prefers the highest version (v4, then
v3, then v2) as the "primary" score/vector shown for that product, and also
exposes which version was picked via `cvssVersion` on each resolved product
entry.

### `renderMarkdown(document)`

Renders [GitHub Flavored Markdown](https://github.github.com/gfm/) syntax to
HTML in a fixed allow-list of text fields (e.g. `document.notes[].text`,
`vulnerabilities[].remediations[].details`, ...) throughout the document,
mutating it in place, and also returning it. Fields not on the allow-list are
left untouched, even if they happen to contain markdown-like syntax.

If a field's content doesn't actually use any markdown syntax, it's left as
plain text rather than being wrapped in a `<p>` tag.

### `HTMLTemplate2_0({ document, template?, variables?, renderLimit? })` / `HTMLTemplate2_1({ document, template?, variables?, renderLimit? })`

Renders the enriched (and markdown-processed) document into a complete HTML
document string, using the bundled [Liquid](https://liquidjs.com/) template
for that CSAF version. The rendering is synchronous.

Output is HTML-escaped by default. Fields that were already rendered to HTML
(by `renderMarkdown`) are output unescaped with the `raw` filter.

- **`template`** (optional) - a Liquid template string that fully replaces the
  bundled template. Omit it to use the bundled template. See
  [Custom templates](#custom-templates).
- **`variables`** (optional) - a plain JSON object with data from the host
  that a custom template can output, such as a logo. See
  [Template variables](#template-variables). The bundled templates ignore it.
- **`renderLimit`** (optional) - the time limit for rendering, in
  milliseconds, passed to the template engine as its `renderLimit`. A template
  that runs longer (for example an endless loop) stops with an ordinary
  `Error` whose message says that the render limit was exceeded. There is no
  limit when it is omitted. It applies to bundled and custom templates alike.
  It is a time limit only, not a memory limit: a template that builds a huge
  string ends with its own `Error` (for example `Invalid string length`).

### Custom templates

```js
const html = HTMLTemplate2_1({
  document: parsed,
  template: `<h1>{{ document.title }}</h1>{{ document.notes_summary[0].text | raw }}`,
  variables: { footer: 'Acme Security Team' },
  renderLimit: 10_000,
})
```

A custom template is one self-contained Liquid string:

- It can use everything in the [template contract](#template-contract-and-filters):
  all enriched document fields, the custom filters and the
  [template variables](#template-variables). It can also use the
  [unstable template resources](#unstable-template-resources) below.
- It cannot bring partials of its own and has no access to the filesystem:
  `{% render %}` and `{% include %}` only find the library's partials.
- Output is escaped by default. Use `| raw` for values that already are HTML
  (such as markdown fields) and, deliberately, nowhere else.
- It must fit the CSAF version of the document. Nothing checks this: fields
  that do not exist in the document render as empty.
- **Custom templates are trusted input.** Liquid has loops and conditions, and
  there is no sandbox. `renderLimit` only stops runaway templates; do not
  render templates from untrusted sources.
- A custom template is parsed on every call; only the bundled templates are
  parsed once. The cost is small, but keep it in mind when you render many
  documents with the same template.

A template that cannot be parsed (unclosed tag, unknown tag or filter, ...)
throws an `InvalidTemplateError`, exported from the package. Its `message` is
the Liquid message including the position, for example
`tag "nope" not found, line:2, col:1`; `line` and `column` (1-based) carry the
same position, and `cause` is the original Liquid error. Any other failure
while rendering, including exceeding `renderLimit`, is an ordinary `Error`.

```js
import { InvalidTemplateError } from '@secvisogram/html-template'

try {
  HTMLTemplate2_0({ document: parsed, template })
} catch (error) {
  if (error instanceof InvalidTemplateError) {
    console.error(`invalid template at line ${error.line}: ${error.message}`)
  } else {
    throw error
  }
}
```

#### Template variables

`variables` is data that the host supplies outside the CSAF document, for
example a company logo. A custom template reads it only as `variables`:

```liquid
<img src="{{ variables.logo }}" alt="Logo">
<footer>{{ variables.footer }}</footer>
```

- It is never merged into the root of the document data, so a variable named
  like a CSAF field (`document`, `vulnerabilities`, ...) is only reachable as
  `variables.document` and cannot change the document.
- Without `variables`, `variables` is an empty object.
- Output is escaped like everything else; use `| raw` for HTML that the host
  prepared itself. The values are trusted host data and are not sanitised.
- Pass a logo as a ready-made data URI string such as
  `data:image/png;base64,...`. A base64 data URI is output unchanged, and no
  filter is needed. A data URI that is not base64, such as
  `data:image/svg+xml;utf8,<svg ...>`, contains `<`, `"` and `&`, which the
  default escaping changes. Use base64, or `| raw` if you trust the value.
- Variables are part of the [template contract](#template-contract-and-filters).

#### Unstable template resources

The stylesheets of the bundled templates are available as the partials
`_gutenberg_css`, `_modern_css` and `_preview_css`. They output the bare CSS,
so put them inside your own `<style>` tags:

```liquid
<style>{% render '_gutenberg_css' %}</style>
<style>{% render '_modern_css' %}</style>
<style>{% render '_preview_css' %}</style>
```

Like all underscore-prefixed partials, they are **unstable**: their names and
content are not part of the template contract and may change in any release.

### Running in embedded JavaScript engines

The library has no dependency on Node.js built-in modules, so it also runs in
engines that only provide npm package resolution, such as GraalJS embedded in
a Java application. Install it with `npm install` and `import` it from an ES
module (`.mjs`, or a source with MIME type `application/javascript+module`).

### Template contract and filters

The data a template can rely on is the enriched document (the return value of
`enrichDocumentV2_0`/`enrichDocumentV2_1`, after `renderMarkdown`): the CSAF
fields themselves plus the added fields described
[above](#enrichdocumentv2_0document--enrichdocumentv2_1document), such as the
per-category `notes_*`, `remediations_*` and `threats_*` lists and
`max_base_score`, and the [template variables](#template-variables).

A template can also rely on these filters, which are registered on the
template engine:

- **`secure_href`** - turns a URL into an `href="..."` attribute, or into
  nothing if the URL's scheme (or, for `data:` URLs, MIME type) is not on an
  allow-list (`#`, `mailto:`, `tel:`, `http(s):`, `ftp:`, and base64-encoded
  `image/png`, `image/jpeg`, or `image/gif` data URIs). The URL is
  HTML-escaped. This is a deliberate defense against untrusted advisory
  content (e.g. `javascript:` URLs) ending up as clickable links. It returns
  HTML, so use it as `<a {{ url | secure_href | raw }}>`.
- **`upper_first`** - capitalises the first character and leaves the rest
  unchanged (Liquid's built-in `capitalize` lowercases the rest).
- **`remove_trailing_comma`** - removes the last comma from the text (for
  comma-joined lists built with a trailing separator).

Together with Liquid's built-in filters (for example `replace: "_", " "` for
CSAF's `snake_case` category enum values), these are all a template needs.

The bundled templates also use partials (`_remediation`, `_url`, ...). Their
names start with an underscore because they are not part of the contract: they
may change in any release.

## Rendered HTML output

The bundled `lib/css` stylesheets (a vendored copy of
[gutenberg-css](https://github.com/BafS/Gutenberg)'s base and `modern` theme
stylesheets, plus Secvisogram's own `preview.css`) are inlined directly into
`<style>` tags in the rendered HTML, rather than linked via
`<link href="...">`. This makes the output a
single, self-contained HTML string/file with no separate network request or
file path that needs to resolve correctly - which matters both for
[`@secvisogram/cli`](https://github.com/secvisogram/cli)'s output (a
standalone file, possibly opened directly from disk) and for the
Secvisogram web app's preview (rendered into a blank `<iframe>` with no
base URL of its own, where relative/absolute file paths can't reliably
resolve at all).

## Development

```sh
npm install
npm test            # type-check, prettier --check, and run the test suite
npm run test-coverage
```
