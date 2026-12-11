import { createEngine } from './liquidEngine.js'
import Template from './templates/csaf_2_1.js'
import { SHARED_PARTIALS } from './templatePartials.js'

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

const engine = createEngine({
  ...SHARED_PARTIALS,
  _product_status_header: PRODUCT_STATUS_HEADER,
  _product_status_row: PRODUCT_STATUS_ROW,
})

const template = engine.parse(Template)

/**
 * Encapsulates the rendering of the Liquid template.
 *
 * @param {{ document: {} }} props
 */
export default function HTMLTemplate2_1({ document }) {
  return engine.renderSync(template, document)
}
