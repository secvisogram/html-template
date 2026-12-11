import { buildTemplate } from './sharedTemplateParts.js'

const CVSS = `      <td>CVSSv3.1 Base Score: {{ document.max_base_score }}</td>`

const CWE = `      <tr>
        <th>CWE:</th>
        <td>{% if vulnerability.cwe %}{{ vulnerability.cwe.id }}:{{ vulnerability.cwe.name }}{% endif %}</td>
      </tr>
      {% if vulnerability.id %}
        <tr>
          <th>ID:</th>
          <td>{{ vulnerability.id.text }}{% if vulnerability.id.system_name != blank %} ({{ vulnerability.id.system_name }}){% endif %}</td>
        </tr>
      {% endif %}
      {% if vulnerability.discovery_date != blank %}
        <tr>
          <th>Discovery date:</th>
          <td>{{ vulnerability.discovery_date }}</td>
        </tr>
      {% endif %}
      {% if vulnerability.release_date != blank %}
        <tr>
          <th>Release date:</th>
          <td>{{ vulnerability.release_date }}</td>
        </tr>
      {% endif %}`

// CSAF 2.0 only: removed in CSAF 2.1 in favor of document.involvement.
const INVOLVEMENTS = `

    {% if vulnerability.involvements.size > 0 %}
      <h4>Involvement</h4>
      <ul>
      {% for involvement in vulnerability.involvements %}
      <li>{% if involvement.date != blank %}{{ involvement.date }} {% endif %}{{ involvement.party | upper_first }}{% if involvement.status != blank %} ({{ involvement.status | replace: "_", " " }}){% endif %}{% if involvement.summary != blank %}: {{ involvement.summary | raw }}{% endif %}</li>
      {% endfor %}
      </ul>
    {% endif %}`

// CSAF 2.0: `contact_details` is a plain string.
const PUBLISHER_CONTACT = `    <p>{{ document.publisher.contact_details }}</p>`

export default buildTemplate({
  cvss: CVSS,
  vulnerabilityRows: CWE,
  involvements: INVOLVEMENTS,
  publisherContact: PUBLISHER_CONTACT,
})
