/**
 * Thrown when a custom template cannot be parsed, for example because of an
 * unclosed tag or an unknown filter. Failures while rendering a valid
 * template are ordinary errors instead.
 *
 * `message` is the Liquid message, which includes the position (for example
 * `tag "nope" not found, line:2, col:1`); `line` and `column` (both 1-based)
 * hold the same position when it is known. The Liquid error is the `cause`.
 */
export default class InvalidTemplateError extends Error {
  /**
   * @param {string} message
   * @param {{ cause?: unknown, line?: number, column?: number }} [details]
   */
  constructor(message, { cause, line, column } = {}) {
    super(message, { cause })
    this.name = 'InvalidTemplateError'
    this.line = line
    this.column = column
  }
}
