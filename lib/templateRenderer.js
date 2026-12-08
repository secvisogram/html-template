import { ParseError, TokenizationError } from 'liquidjs'
import InvalidTemplateError from './InvalidTemplateError.js'
import { createEngine } from './liquidEngine.js'
import { SHARED_PARTIALS } from './templatePartials.js'

/**
 * Creates the render function of one CSAF version: it renders the bundled
 * template, or a custom template that fully replaces it. Both see the
 * partials shared by all versions plus the ones given here.
 *
 * @param {string} bundledTemplate
 * @param {Record<string, string>} versionPartials
 */
export function createTemplateRenderer(bundledTemplate, versionPartials) {
  const engine = createEngine({ ...SHARED_PARTIALS, ...versionPartials })
  const bundled = engine.parse(bundledTemplate)

  /** @param {string} template */
  function parse(template) {
    try {
      return engine.parse(template)
    } catch (error) {
      if (error instanceof ParseError || error instanceof TokenizationError) {
        const [line, column] = error.token?.getPosition() ?? []
        throw new InvalidTemplateError(error.message, {
          cause: error,
          line,
          column,
        })
      }
      throw error
    }
  }

  /**
   * @param {{ document: {}, template?: string, renderLimit?: number }} props
   */
  return function render({ document, template, renderLimit }) {
    const parsed = template === undefined ? bundled : parse(template)
    return engine.renderSync(parsed, document, { renderLimit })
  }
}
