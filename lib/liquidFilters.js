const HTML_ESCAPES = /** @type {Record<string, string>} */ ({
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&#34;',
  "'": '&#39;',
})

const VALID_URL_STARTS = ['#', 'mailto', 'tel', 'http', 'ftp']

const VALID_DATA_URI_PREFIXES = [
  'data:image/png;base64,',
  'data:image/jpeg;base64,',
  'data:image/gif;base64,',
]

const BASE64 =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{4})$/

/**
 * @param {unknown} value
 */
function toText(value) {
  return value === undefined || value === null ? '' : String(value)
}

/**
 * Filter `remove_trailing_comma`: removes the last comma from the text, for
 * comma-joined lists built with a trailing separator.
 *
 * @param {unknown} value
 */
export function removeTrailingComma(value) {
  const text = toText(value)
  const lastIndex = text.lastIndexOf(',')
  return lastIndex >= 0 ? text.substring(0, lastIndex) : text
}

/**
 * Filter `upper_first`: capitalises the first character and leaves the rest
 * unchanged (unlike Liquid's `capitalize`, which lowercases the rest).
 *
 * @param {unknown} value
 */
export function upperFirst(value) {
  const text = toText(value)
  return text.charAt(0).toUpperCase() + text.slice(1)
}

/**
 * Filter `secure_href`: returns an `href="…"` attribute for the URL, or an
 * empty string when the URL scheme is not on the allow-list. The result is
 * HTML, so it has to be output with `| raw`.
 *
 * @param {unknown} value
 */
export function secureHref(value) {
  const url = toText(value)
  const payload = url.split(',')[1] ?? ''
  const isValid =
    VALID_URL_STARTS.some((start) => url.startsWith(start)) ||
    (VALID_DATA_URI_PREFIXES.some((prefix) => url.startsWith(prefix)) &&
      BASE64.test(payload))
  if (!isValid) return ''
  return `href="${url.replace(/[&<>"']/g, (chr) => HTML_ESCAPES[chr])}"`
}
