import Template from './templates/csaf_2_1.js'
import { createTemplateRenderer } from './templateRenderer.js'

const PRODUCT_STATUS_HEADER = `
<thead>
  <tr>
    <th>Product</th>
    <th>CVSS Version</th>
    <th>CVSS-Vector</th>
    <th>CVSS Base Score</th>
  </tr>
</thead>`

const PRODUCT_STATUS_ROW = `
<tr>
  <td>{{ product.name }}</td>
  <td>{{ product.cvssVersion }}</td>
  <td>{{ product.vectorString }}</td>
  <td>{{ product.baseScore }}</td>
</tr>`

const render = createTemplateRenderer(Template, {
  _product_status_header: PRODUCT_STATUS_HEADER,
  _product_status_row: PRODUCT_STATUS_ROW,
})

/**
 * Renders the enriched document with the bundled Liquid template, or with
 * the custom template that fully replaces it when `template` is given.
 *
 * @param {{
 *   document: {},
 *   template?: string,
 *   variables?: {},
 *   renderLimit?: number,
 * }} props
 *   `variables` are host data a custom template reads as `variables`.
 *   `renderLimit` is the time limit for rendering, in milliseconds.
 */
export default function HTMLTemplate2_1({
  document,
  template,
  variables,
  renderLimit,
}) {
  return render({ document, template, variables, renderLimit })
}
