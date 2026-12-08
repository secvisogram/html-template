import InvalidTemplateError from './InvalidTemplateError.js'
import { createEngine, isParseFailure } from './liquidEngine.js'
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
      if (isParseFailure(error)) {
        const liquidError = /** @type {import('liquidjs').LiquidError} */ (
          error
        )
        const [line, column] = liquidError.token?.getPosition() ?? []
        throw new InvalidTemplateError(liquidError.message, {
          cause: error,
          line,
          column,
        })
      }
      throw error
    }
  }

  /**
   * @param {{
   *   document: {},
   *   template?: string,
   *   variables?: {},
   *   renderLimit?: number,
   * }} props
   */
  return function render({ document, template, variables, renderLimit }) {
    const parsed = template === undefined ? bundled : parse(template)
    return engine.renderSync(
      parsed,
      { ...document, variables: variables ?? {} },
      { renderLimit },
    )
  }
}
