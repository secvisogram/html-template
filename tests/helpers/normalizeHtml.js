/**
 * Empties the content of every `<style>` tag, so stored snapshots don't
 * carry the inlined stylesheets (which have their own tests).
 *
 * @param {string} html
 */
export function stripStyleContents(html) {
  return html.replace(/<style>[\s\S]*?<\/style>/g, '<style></style>')
}

/**
 * Reduces rendered HTML to the form used to compare outputs of different
 * template engines: stylesheet content is ignored, runs of whitespace
 * collapse to a single space, and the three characters Mustache escapes to
 * entities but Liquid leaves literal (`/`, `=`, `` ` ``) are written
 * literally.
 *
 * @param {string} html
 */
export function normalizeHtml(html) {
  return stripStyleContents(html)
    .replaceAll('&#x2F;', '/')
    .replaceAll('&#x3D;', '=')
    .replaceAll('&#x60;', '`')
    .replace(/\s+/g, ' ')
    .trim()
}
