import { isBuiltin, registerHooks } from 'node:module'

// Makes importing or requiring any Node.js built-in (`fs`, `stream`, ...)
// fail, like in an embedded JavaScript engine such as GraalJS.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (isBuiltin(specifier)) {
      throw new Error(`Node.js built-in module not available: ${specifier}`)
    }
    return nextResolve(specifier, context)
  },
})
