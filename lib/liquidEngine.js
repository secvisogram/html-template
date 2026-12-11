// The browser build, because the package's default entry point loads Node
// built-ins (`stream`, `fs`), which embedded JavaScript engines such as
// GraalJS don't have. It is all this library needs: no filesystem access.
import { Liquid } from 'liquidjs/dist/liquid.browser.mjs'
import { removeTrailingComma, secureHref, upperFirst } from './liquidFilters.js'

/**
 * Creates a Liquid engine whose only templates are the given in-memory
 * partials, so rendering never touches the filesystem.
 *
 * @param {Record<string, string>} partials
 * @returns {import('liquidjs').Liquid}
 */
export function createEngine(partials) {
  const engine = new Liquid({
    outputEscape: 'escape',
    ownPropertyOnly: true,
    strictFilters: true,
    strictVariables: false,
    templates: partials,
  })
  engine.registerFilter('secure_href', secureHref)
  engine.registerFilter('remove_trailing_comma', removeTrailingComma)
  engine.registerFilter('upper_first', upperFirst)
  return engine
}
