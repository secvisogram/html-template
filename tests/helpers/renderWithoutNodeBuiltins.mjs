import {
  enrichDocumentV2_1,
  HTMLTemplate2_1,
  renderMarkdown,
} from '../../index.js'

const { document } = enrichDocumentV2_1({
  document: { title: 'Portable <Advisory>', notes: [{ text: '**bold**' }] },
})
console.log(HTMLTemplate2_1({ document: renderMarkdown(document) }))
