# Test fixtures

- `documents/` - CSAF documents rendered by `tests/baseline.test.js`: the OASIS
  CSAF 2.0/2.1 `examples/csaf` documents (`oasis-*`), documents from the
  Secvisogram app and CLI test suites (`app-*`, `cli-*`), and hand-written
  documents with hostile content (`hostile-*`) that exercise escaping, and
  hand-written documents covering the CSAF 2.0/2.1 specific template content
  (`pr13-*`: involvement, contacts, scopes, metrics, ...).
- `baseline/` - the HTML the Mustache implementation produced for each
  document, as of the CSAF 2.0/2.1 template split (pull request #13) (`<doc>.<csaf version>.html`),
  with the content of `<style>` tags emptied. They are frozen and must not be
  regenerated: they are what the Liquid implementation is compared against.
