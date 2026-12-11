import { buildTemplate } from './sharedTemplateParts.js'

const CVSS = `      <td>{{ document.max_base_score_cvss_label }} Base Score: {{ document.max_base_score }}</td>`

const LICENSE_EXPRESSION = `
    {% if document.license_expression != blank %}
    <tr>
      <td colspan="2">License expression: {{ document.license_expression }}</td>
    </tr>
    {% endif %}`

const CWE = `      <h4>CWE's</h4>
      {% for cwe in vulnerability.cwes %}
      <tr>
        <td>{{ cwe.id }}:{{ cwe.name }}:{{ cwe.version }}</td>
      </tr>
      {% endfor %}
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
      {% if vulnerability.disclosure_date != blank %}
        <tr>
          <th>Disclosure date:</th>
          <td>{{ vulnerability.disclosure_date }}</td>
        </tr>
      {% endif %}
      {% if vulnerability.dl_vuln_id != blank %}
        <tr>
          <th>Document-local ID:</th>
          <td>{{ vulnerability.dl_vuln_id }}</td>
        </tr>
      {% endif %}`

const PRODUCT_STATUS_UNKNOWN = `

    {% if vulnerability.product_status.unknown.size > 0 %}
    <h5>Unknown</h5>
    <ul>
      {% for product in vulnerability.product_status.unknown %}
        <li>{{ product.name }}</li>
      {% endfor %}
    </ul>
    {% endif %}`

const VULNERABILITY_EXTRA = `

    {% if vulnerability.first_known_exploitation_dates.size > 0 %}
      <h4>First known exploitation dates</h4>
      {% for exploitation in vulnerability.first_known_exploitation_dates %}
        <h5>{{ exploitation.exploitation_date }}{% if exploitation.date != blank %} (information from {{ exploitation.date }}){% endif %}</h5>
        {% render '_scope', item: exploitation %}
      {% endfor %}
    {% endif %}

    {% if vulnerability.ids_scoped.size > 0 %}
      <h4>Scoped IDs</h4>
      {% for id in vulnerability.ids_scoped %}
        <h5>{{ id.text }}{% if id.system_name != blank %} ({{ id.system_name }}){% endif %}</h5>
        {% render '_scope', item: id %}
      {% endfor %}
    {% endif %}

    {% if vulnerability.metrics_details.size > 0 %}
      <h4>Metrics</h4>
      {% for metric in vulnerability.metrics_details %}
        <ul>
          {% if metric.qualitative_severity_rating != blank %}
            <li>Qualitative severity rating: {{ metric.qualitative_severity_rating | upper_first }}</li>
          {% endif %}
          {% if metric.epss != blank %}
            <li>EPSS: probability {{ metric.epss.probability }}, percentile {{ metric.epss.percentile }} ({{ metric.epss.timestamp }})</li>
          {% endif %}
          {% if metric.ssvc != blank %}
            <li>SSVC{% if metric.ssvc.timestamp != blank %} ({{ metric.ssvc.timestamp }}){% endif %}
              <ul>
              {% for selection in metric.ssvc.selections %}
                <li>{{ selection.label }}: {{ selection.values }}</li>
              {% endfor %}
              </ul>
            </li>
          {% endif %}
          {% if metric.products.size > 0 %}
            <li>For products: {% capture products %}{% for product in metric.products %}{{ product.name }}, {% endfor %}{% endcapture %}{{ products | remove_trailing_comma | raw }}</li>
          {% endif %}
          {% if metric.source != blank %}
            <li>Source: {% render '_url', url: metric.source %}</li>
          {% endif %}
        </ul>
      {% endfor %}
    {% endif %}`

const PUBLISHER_CONTACT = `    {% if document.publisher.contact != blank %}{% render '_contact', contact: document.publisher.contact %}{% endif %}`

const INVOLVEMENT = `

  {% if document.involvement != blank %}
    <h2>Involvement</h2>

    {% if document.involvement.entities.size > 0 %}
      <h3>Entities</h3>
      <ul>
      {% for entity in document.involvement.entities %}
        <li>
          <b>{{ entity.display_name }}</b> ({{ entity.category | replace: "_", " " }}, {{ entity.entity_id }})
          {% if entity.contact != blank %}{% render '_contact', contact: entity.contact %}{% endif %}
        </li>
      {% endfor %}
      </ul>
    {% endif %}

    {% if document.involvement.entity_groups.size > 0 %}
      <h3>Entity groups</h3>
      <ul>
      {% for group in document.involvement.entity_groups %}
        <li>
          <b>{{ group.name }}</b> ({{ group.entity_group_id }})
          {% if group.summary != blank %}<p>{{ group.summary | raw }}</p>{% endif %}
          {% if group.entity_ids.size > 0 %}
            <p>Members: {% capture members %}{% for member in group.entity_ids %}{{ member.name }}, {% endfor %}{% endcapture %}{{ members | remove_trailing_comma | raw }}</p>
          {% endif %}
        </li>
      {% endfor %}
      </ul>
    {% endif %}

    {% if document.involvement.actions.size > 0 %}
      <h3>Actions</h3>
      <ul>
      {% for action in document.involvement.actions %}
        <li>
          <b>{{ action.date }}</b>: {{ action.category | upper_first | replace: "_", " " }} ({{ action.status | replace: "_", " " }}, {{ action.action_id }})
          {% if action.acting_entity_refs.size > 0 %}
            <br>By: {% capture acting %}{% for entity in action.acting_entity_refs %}{{ entity.name }}, {% endfor %}{% endcapture %}{{ acting | remove_trailing_comma | raw }}
          {% endif %}
          {% if action.receiving_entity_refs.size > 0 %}
            <br>To: {% capture receiving %}{% for entity in action.receiving_entity_refs %}{{ entity.name }}, {% endfor %}{% endcapture %}{{ receiving | remove_trailing_comma | raw }}
          {% endif %}
          {% if action.dl_vuln_ids.size > 0 %}
            <br>Vulnerabilities: {% capture vulnerability_ids %}{% for dl_vuln_id in action.dl_vuln_ids %}{{ dl_vuln_id }}, {% endfor %}{% endcapture %}{{ vulnerability_ids | remove_trailing_comma | raw }}
          {% endif %}
          {% if action.referenced_action_ids.size > 0 %}
            <br>Refers to actions: {% capture action_ids %}{% for action_id in action.referenced_action_ids %}{{ action_id }}, {% endfor %}{% endcapture %}{{ action_ids | remove_trailing_comma | raw }}
          {% endif %}
          {% if action.summary != blank %}<p>{{ action.summary | raw }}</p>{% endif %}
          {% render '_scope', item: action %}
        </li>
      {% endfor %}
      </ul>
    {% endif %}
  {% endif %}`

const SHARING_GROUP = `      {% if document.distribution.sharing_group %}
      <b>Sharing Group</b><br>
      <p>Id: {{ document.distribution.sharing_group.id }}<p>
      <p>Name: {{ document.distribution.sharing_group.name }}<p>
      {% endif %}
    </p>
    <p>`

export default buildTemplate({
  cvss: CVSS,
  headerRows: LICENSE_EXPRESSION,
  vulnerabilityRows: CWE,
  productStatusExtra: PRODUCT_STATUS_UNKNOWN,
  vulnerabilityExtra: VULNERABILITY_EXTRA,
  publisherContact: PUBLISHER_CONTACT,
  documentExtra: INVOLVEMENT,
  sharingGroup: SHARING_GROUP,
})
