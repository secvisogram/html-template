import gutenbergCss from './css/gutenberg.js'
import modernCss from './css/modern.js'
import previewCss from './css/preview.js'

// Liquid partials of the bundled templates. Their names start with an
// underscore because they are not part of the stable template contract and
// may change in any release. They are rendered with `{% render %}`, so each
// one only sees the variables it is passed.
// These are identical between CSAF 2.0 and 2.1, unlike
// `_product_status_header` and `_product_status_row` (CSAF 2.1 adds a CVSS
// Version column), which are defined separately for each version. The 2.1-only
// properties they render, like note product_ids, are simply absent in 2.0
// documents.

export const REMEDIATION = `
<h5>{{ remediation.category | upper_first | replace: "_", " " }}{% if remediation.date != blank %} ({{ remediation.date }}){% endif %}</h5>
<p>{{ remediation.details | raw }}</p>
{% if remediation.product_ids.size > 0 %}
  <h6>For products:</h6>
  <ul>
  {% for product in remediation.product_ids %}
    <li>{{ product.name }}</li>
  {% endfor %}
  </ul>
{% endif %}
{% if remediation.group_ids.size > 0 %}
  <h6>For groups:</h6>
  <ul>
  {% for group in remediation.group_ids %}
   <li>{{ group.name | raw }}</li>
  {% endfor %}
  </ul>
{% endif %}
<p>{% if remediation.url != blank %}{% render '_url', url: remediation.url %}{% endif %}</p>
{% for entitlement in remediation.entitlements %}
  <p>{{ entitlement | raw }}</p>
{% endfor %}
{% if remediation.restart_required %}
  Restart required: <b>{{ remediation.restart_required.category }}</b>
  <p>{{ remediation.restart_required.details | raw }}</p>
{% endif %}`

export const THREAT = `
<h5>{{ threat.category | upper_first | replace: "_", " " }}{% if threat.date != blank %} ({{ threat.date }}){% endif %}</h5>
<p>{{ threat.details | raw }}</p>
{% if threat.product_ids.size > 0 %}
  <h6>For products:</h6>
  <ul>
  {% for product in threat.product_ids %}
    <li>{{ product.name }}</li>
  {% endfor %}
  </ul>
{% endif %}
{% if threat.group_ids.size > 0 %}
  <h6>For groups:</h6>
  <ul>
  {% for group in threat.group_ids %}
   <li>{{ group.name | raw }}</li>
  {% endfor %}
  </ul>
{% endif %}`

// Lists the products/groups an item is scoped to. Only CSAF 2.1 has items
// carrying `product_ids`/`group_ids` besides remediations and threats (notes,
// vulnerability ids, first known exploitation dates, involvement actions); for
// all other items, and for all CSAF 2.0 documents, this renders nothing.
export const SCOPE = `
{% if item.product_ids.size > 0 %}
  <h6>For products:</h6>
  <ul>
  {% for product in item.product_ids %}
    <li>{{ product.name }}</li>
  {% endfor %}
  </ul>
{% endif %}
{% if item.group_ids.size > 0 %}
  <h6>For groups:</h6>
  <ul>
  {% for group in item.group_ids %}
   <li>{{ group.name | raw }}</li>
  {% endfor %}
  </ul>
{% endif %}`

// CSAF 2.1 `contact_t` (publisher.contact, involvement.entities[].contact).
export const CONTACT = `
{% if contact.details != blank %}<p>{{ contact.details | raw }}</p>{% endif %}
{% if contact.email != blank %}<p>Email: <a {{ contact.email | prepend: 'mailto:' | secure_href | raw }}>{{ contact.email }}</a></p>{% endif %}
{% if contact.url != blank %}<p>URL: {% render '_url', url: contact.url %}</p>{% endif %}
{% if contact.public_openpgp_key_url != blank %}<p>Public OpenPGP key: {% render '_url', url: contact.public_openpgp_key_url %}</p>{% endif %}`

export const VULNERABILITY_NOTE = `
{% if note.title != blank %}<b>{{ note.title }}</b>{% endif %}{% if note.audience != blank %} ({{ note.audience }}){% endif %}
{% if note.text != blank %}<p>{{ note.text | raw }}</p>{% endif %}
{% render '_scope', item: note %}`

export const DOCUMENT_NOTE = `
{% if note.title != blank %}<h2>{{ note.title }}</h2>{% endif %}
{% if note.audience != blank %}<small>{{ note.audience }}</small>{% endif %}
{% if note.text != blank %}<p>{{ note.text | raw }}</p>{% endif %}
{% render '_scope', item: note %}`

export const ACKNOWLEDGEMENT = `
  <li>
    {%- capture names %}{% for name in acknowledgment.names %}{{ name }}, {% endfor %}{% endcapture -%}
    {{ names | remove_trailing_comma | raw }}
    {%- if acknowledgment.organization != blank %}{% if acknowledgment.names.size > 0 %} from {% endif %}{{ acknowledgment.organization }} {% endif -%}
    {%- if acknowledgment.summary != blank %} for {{ acknowledgment.summary | raw }}{% endif -%}
    {%- if acknowledgment.urls.size > 0 %} (see: {% capture urls %}{% for url in acknowledgment.urls %}{% render '_url', url: url %}, {% endfor %}{% endcapture %}{{ urls | remove_trailing_comma | raw }}){% endif -%}
  </li>
`

export const REFERENCE = `
  <li>{{ reference.summary | raw }} {% if reference.category != blank %} ({{ reference.category | replace: "_", " " }}){% endif %}{% if reference.url != blank %}{% render '_url', url: reference.url %}{% endif %}</li>
`

export const URL = `
{% if url != blank %}
  <a {{ url | secure_href | raw }}>{{ url }}</a>
{% endif %}
`

/**
 * A stylesheet as a partial. The `raw` tag outputs the CSS as it is, without
 * escaping it and without interpreting anything in it as Liquid.
 *
 * @param {string} css
 */
function stylesheet(css) {
  return `{% raw %}${css}{% endraw %}`
}

/** The partials shared by the bundled templates of both CSAF versions. */
export const SHARED_PARTIALS = {
  _remediation: REMEDIATION,
  _threat: THREAT,
  _vulnerability_note: VULNERABILITY_NOTE,
  _document_note: DOCUMENT_NOTE,
  _acknowledgment: ACKNOWLEDGEMENT,
  _reference: REFERENCE,
  _scope: SCOPE,
  _contact: CONTACT,
  _url: URL,
  _gutenberg_css: stylesheet(gutenbergCss),
  _modern_css: stylesheet(modernCss),
  _preview_css: stylesheet(previewCss),
}
