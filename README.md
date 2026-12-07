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

### `HTMLTemplate2_0({ document })` / `HTMLTemplate2_1({ document })`

Renders the enriched (and markdown-processed) document into a complete HTML
document string, using the bundled [Liquid](https://liquidjs.com/) template
for that CSAF version. The rendering is synchronous. There is currently no way
to supply a custom template.

Output is HTML-escaped by default. Fields that were already rendered to HTML
(by `renderMarkdown`) are output unescaped with the `raw` filter.

### Running in embedded JavaScript engines

The library has no dependency on Node.js built-in modules, so it also runs in
engines that only provide npm package resolution, such as GraalJS embedded in
a Java application: install it with `npm install` and `import` it from a
module. (Use the JavaScript context option `js.commonjs-require-cwd` or load
your module from the directory that contains `node_modules`.)

### Template contract and filters

The data a template can rely on is the enriched document (the return value of
`enrichDocumentV2_0`/`enrichDocumentV2_1`, after `renderMarkdown`): the CSAF
fields themselves plus the added fields described
[above](#enrichdocumentv2_0document--enrichdocumentv2_1document), such as the
per-category `notes_*`, `remediations_*` and `threats_*` lists and
`max_base_score`. It can also rely on these filters, which are registered on the template engine:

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

## Known limitations

- Templates are not customisable - `HTMLTemplate2_0`/`HTMLTemplate2_1`
  always use the bundled template.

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
