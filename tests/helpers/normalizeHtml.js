/**
 * Reduces rendered HTML to the form used to compare outputs of different
 * template engines: runs of whitespace collapse to a single space, the three
 * characters Mustache escapes to entities but Liquid leaves literal (`/`,
 * `=`, `` ` ``) are written literally, and the two spellings of `"`
 * (`&quot;`, `&#34;`) are unified.
 *
 * @param {string} html
 */
export function normalizeHtml(html) {
  return html
    .replaceAll('&#x2F;', '/')
    .replaceAll('&#x3D;', '=')
    .replaceAll('&#x60;', '`')
    .replaceAll('&#34;', '&quot;')
    .replace(/\s+/g, ' ')
    .trim()
}
