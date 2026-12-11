import gutenbergCss from '../css/gutenberg.js'
import modernCss from '../css/modern.js'
import previewCss from '../css/preview.js'

// Shared building blocks of the csaf_2_0.js and csaf_2_1.js top-level HTML templates.
// Both CSAF versions render the same overall document layout,
// but differ in several places (CVSS source, publisher contact,
// vulnerability involvements, 2.1-only properties such as document.involvement,
// license_expression, product_status.unknown, metrics, ...).
// Everything that differs is injected through the named slots of `buildTemplate`,
// so each templates/csaf_2_*.js file only defines its own version-specific fragments.
// Every slot defaults to an empty string.

/**
 * @typedef {Object} TemplateSlots
 * @property {string} cvss Last cell of the document header table's "Current version" row.
 * @property {string} [headerRows] Extra rows appended to the document header table.
 * @property {string} [vulnerabilityRows] Rows inside the vulnerability details table.
 * @property {string} [productStatusExtra] Extra product status blocks, after "Under investigation".
 * @property {string} [involvements] Vulnerability-level involvements block.
 * @property {string} [vulnerabilityExtra] Extra vulnerability sections, after "Threats".
 * @property {string} [publisherContact] Publisher contact markup inside the publisher block.
 * @property {string} [documentExtra] Extra document-level sections, after the publisher block.
 * @property {string} [sharingGroup] Sharing group markup inside the "Sharing rules" block.
 */

export const HEAD = `<!DOCTYPE html>
<html lang="en">

<head>
  <style>${gutenbergCss}</style>
  <style>${modernCss}</style>
  <style>${previewCss}</style>
  <meta charset="utf-8" />
</head>

<body>
  <h1>{% if document.tracking.id != blank %}{{ document.tracking.id }}: {% endif %}{{ document.title }}</h1>

  <table>
    <tr>
      <td>Publisher: {{ document.publisher.name }}</td>
      <td>Document category: {{ document.category }}</td>
    </tr>
    <tr>
      <td>Initial release date: {{ document.tracking.initial_release_date }}</td>
      <td>Engine: {{ document.tracking.generator.engine.name }}{% if document.tracking.generator.engine.version != blank %} {{ document.tracking.generator.engine.version }}{% endif %}</td>
    </tr>
    <tr>
      <td>Current release date: {{ document.tracking.current_release_date }}</td>
      <td>Build Date: {{ document.tracking.generator.date }}</td>
    </tr>
    <tr>
      <td>Current version: {{ document.tracking.version }}</td>
      <td>Status: {{ document.tracking.status }}</td>
    </tr>
    <tr>`

/** @param {string} headerRows */
export const MID = (headerRows) => `      <td>Severity:
        {% if document.aggregate_severity.namespace != blank %} <a {{ document.aggregate_severity.namespace | secure_href | raw }}>{{ document.aggregate_severity.text }}</a>{% else %} {{ document.aggregate_severity.text }}{% endif %}
      </td>
    </tr>
    <tr>
      <td>Original language: {{ document.source_lang }}</td>
      <td>Language: {{ document.lang }}</td>
    </tr>
    <tr>
      <td colspan="2">Also referred to: {% capture aliases %}{% for alias in document.tracking.aliases %}{{ alias }}, {% endfor %}{% endcapture %}{{ aliases | remove_trailing_comma | raw }}</td>
    </tr>${headerRows}
  </table>

  {% for note in document.notes_summary %}
    {% render '_document_note', note: note %}
  {% endfor %}
  {% for note in document.notes_details %}
  {% render '_document_note', note: note %}
  {% endfor %}
  {% for note in document.notes_general %}
  {% render '_document_note', note: note %}
  {% endfor %}
  {% for note in document.notes_description %}
  {% render '_document_note', note: note %}
  {% endfor %}
  {% for note in document.notes_faq %}
  {% render '_document_note', note: note %}
  {% endfor %}
  {% for note in document.notes_unknown %}
  {% render '_document_note', note: note %}
  {% endfor %}

  {% if product_tree.product_groups.size > 0 %}
  <h2>Product groups</h2>
  {% for group in product_tree.product_groups %}
    <b>{% if group.summary != blank %}{{ group.summary | raw }}{% else %}{{ group.group_id }}{% endif %}</b>
    <ul>
    {% for product in group.product_ids %}
      <li>{{ product.name }}</li>
    {% endfor %}
    </ul>
  {% endfor %}
  {% endif %}

  <h2>Vulnerabilities</h2>
  {% for vulnerability in vulnerabilities %}
    <h3>{{ vulnerability.title }}{% if vulnerability.cve != blank %} ({{ vulnerability.cve }}){% endif %}</h3>

    {% for note in vulnerability.notes_summary %}
      {% render '_vulnerability_note', note: note %}
    {% endfor %}
    {% for note in vulnerability.notes_details %}
      {% render '_vulnerability_note', note: note %}
    {% endfor %}
    {% for note in vulnerability.notes_general %}
     {% render '_vulnerability_note', note: note %}
    {% endfor %}
    {% for note in vulnerability.notes_description %}
     {% render '_vulnerability_note', note: note %}
    {% endfor %}
    {% for note in vulnerability.notes_other %}
     {% render '_vulnerability_note', note: note %}
    {% endfor %}
    {% for note in vulnerability.notes_faq %}
      {% render '_vulnerability_note', note: note %}
    {% endfor %}
    {% for note in vulnerability.notes_legal_disclaimer %}
      {% render '_vulnerability_note', note: note %}
    {% endfor %}
    {% for note in vulnerability.notes_unknown %}
      {% render '_vulnerability_note', note: note %}
    {% endfor %}

    <table>`

/**
 * @param {Pick<Required<TemplateSlots>, 'productStatusExtra' | 'involvements' | 'vulnerabilityExtra' | 'publisherContact' | 'documentExtra'>} slots
 */
export const BIG = ({
  productStatusExtra,
  involvements,
  vulnerabilityExtra,
  publisherContact,
  documentExtra,
}) => `    </table>

    <h4>Product status</h4>
    {% if vulnerability.product_status.known_affected.size > 0 %}
    <h5>Known affected</h5>
    <table>
      {% render '_product_status_header' %}
      <tbody>
        {% for product in vulnerability.product_status.known_affected %}
          {% render '_product_status_row', product: product %}
        {% endfor %}
      </tbody>
    </table>
    {% endif %}

    {% if vulnerability.product_status.first_affected.size > 0 %}
    <h5>First affected</h5>
    <table>
      {% render '_product_status_header' %}
      <tbody>
        {% for product in vulnerability.product_status.first_affected %}
          {% render '_product_status_row', product: product %}
        {% endfor %}
      </tbody>
    </table>
    {% endif %}

    {% if vulnerability.product_status.last_affected.size > 0 %}
    <h5>Last affected</h5>
    <table>
      {% render '_product_status_header' %}
      <tbody>
        {% for product in vulnerability.product_status.last_affected %}
          {% render '_product_status_row', product: product %}
        {% endfor %}
      </tbody>
    </table>
    {% endif %}

    {% if vulnerability.product_status.known_not_affected.size > 0 %}
    <h5>Known not affected</h5>
    <ul>
      {% for product in vulnerability.product_status.known_not_affected %}
        <li>
          {{ product.name }}{% if product.flags.size > 0 %} ({% capture flags %}{% for flag in product.flags %}{{ flag | replace: "_", " " }}, {% endfor %}{% endcapture %}{{ flags | remove_trailing_comma | raw }}){% endif %}
        </li>
      {% endfor %}
    </ul>
    {% endif %}

    {% if vulnerability.product_status.recommended.size > 0 %}
    <h5>Recommended</h5>
    <ul>
      {% for product in vulnerability.product_status.recommended %}
        <li>{{ product.name }}</li>
      {% endfor %}
    </ul>
    {% endif %}

    {% if vulnerability.product_status.fixed.size > 0 %}
    <h5>Fixed</h5>
    <ul>
      {% for product in vulnerability.product_status.fixed %}
        <li>{{ product.name }}</li>
      {% endfor %}
    </ul>
    {% endif %}

    {% if vulnerability.product_status.first_fixed.size > 0 %}
    <h5>First fixed</h5>
    <ul>
      {% for product in vulnerability.product_status.first_fixed %}
        <li>{{ product.name }}</li>
      {% endfor %}
    </ul>
    {% endif %}

    {% if vulnerability.product_status.under_investigation.size > 0 %}
    <h5>Under investigation</h5>
    <ul>
      {% for product in vulnerability.product_status.under_investigation %}
        <li>{{ product.name }}</li>
      {% endfor %}
    </ul>
    {% endif %}${productStatusExtra}

    {% if vulnerability.remediations.size > 0 %}
      <h4>Remediations</h4>
      {% for remediation in vulnerability.remediations_vendor_fix %}
        {% render '_remediation', remediation: remediation %}
      {% endfor %}
      {% for remediation in vulnerability.remediations_optional_patch %}
        {% render '_remediation', remediation: remediation %}
      {% endfor %}
      {% for remediation in vulnerability.remediations_mitigation %}
        {% render '_remediation', remediation: remediation %}
      {% endfor %}
      {% for remediation in vulnerability.remediations_workaround %}
        {% render '_remediation', remediation: remediation %}
      {% endfor %}
      {% for remediation in vulnerability.remediations_fix_planned %}
        {% render '_remediation', remediation: remediation %}
      {% endfor %}
      {% for remediation in vulnerability.remediations_none_available %}
        {% render '_remediation', remediation: remediation %}
      {% endfor %}
      {% for remediation in vulnerability.remediations_no_fix_planned %}
        {% render '_remediation', remediation: remediation %}
      {% endfor %}
      {% for remediation in vulnerability.remediations_unknown %}
        {% render '_remediation', remediation: remediation %}
      {% endfor %}
    {% endif %}

    {% if vulnerability.acknowledgments.size > 0 %}
    <h4>Acknowledgments</h4>
    <ul>
    {% for acknowledgment in vulnerability.acknowledgments %}
      {% render '_acknowledgment', acknowledgment: acknowledgment %}
    {% endfor %}
    </ul>
    {% endif %}${involvements}

    {% if vulnerability.references.size > 0 %}
      <h4>References</h4>
      <ul>
      {% for reference in vulnerability.references %}
        {% render '_reference', reference: reference %}
      {% endfor %}
      </ul>
    {% endif %}

    {% if vulnerability.threats.size > 0 %}
      <h4>Threats</h4>
      {% for threat in vulnerability.threats_exploit_status %}
        {% render '_threat', threat: threat %}
      {% endfor %}
      {% for threat in vulnerability.threats_impact %}
        {% render '_threat', threat: threat %}
      {% endfor %}
      {% for threat in vulnerability.threats_target_set %}
        {% render '_threat', threat: threat %}
      {% endfor %}
      {% for threat in vulnerability.threats_unknown %}
        {% render '_threat', threat: threat %}
      {% endfor %}
    {% endif %}${vulnerabilityExtra}

  {% endfor %}

  {% if document.acknowledgments.size > 0 %}
  <h2>Acknowledgments</h2>
  {{ document.publisher.name }} thanks the following parties for their efforts:
  <ul>
  {% for acknowledgment in document.acknowledgments %}
    {% render '_acknowledgment', acknowledgment: acknowledgment %}
  {% endfor %}
  </ul>
  {% endif %}

  {% for note in document.notes_other %}
    {% render '_document_note', note: note %}
  {% endfor %}

  {% if document.publisher %}
    <h2>{{ document.publisher.name }}</h2>
    <p>Namespace: {{ document.publisher.namespace }}</p>
${publisherContact}
    <p>{{ document.publisher.issuing_authority | raw }}</p>
  {% endif %}${documentExtra}

  {% if document.references.size > 0 %}
    <h2>References</h2>
    <ul>
      {% for reference in document.references %}
        {% render '_reference', reference: reference %}
      {% endfor %}
    </ul>
  {% endif %}

  <h2>Revision history</h2>
  <table>
    <thead>
      <tr>
        <th>Version</th>
        <th>Date of the revision</th>
        <th>Summary of the revision</th>
      </tr>
    </thead>
    <tbody>
      {% for revision in document.tracking.revision_history %}
        <tr>
          <td>{{ revision.number }}</td>
          <td>{{ revision.date }}</td>
          <td>{{ revision.summary | raw }}</td>
        </tr>
      {% endfor %}
    </tbody>
  </table>

  {% if document.distribution %}
    <h2>Sharing rules</h2>
    <p>`

export const TAIL = `      {% if document.distribution.tlp %}
        <b>{% if document.distribution.tlp.label != blank %}TLP:{{ document.distribution.tlp.label }}{% endif %}</b><br>
        For the TLP version see: <a {% if document.distribution.tlp.url != blank %}{{ document.distribution.tlp.url | secure_href | raw }}{% else %}href=https://www.first.org/tlp/{% endif %}>{% if document.distribution.tlp.url != blank %}{{ document.distribution.tlp.url }}{% else %}https://www.first.org/tlp/{% endif %}</a>
      {% endif %}
    </p>
    <p>{{ document.distribution.text | raw }}</p>
  {% endif %}

  {% for note in document.notes_legal_disclaimer %}
    {% render '_document_note', note: note %}
  {% endfor %}

</body>

</html>`

/**
 * Assembles the complete top-level template from the shared parts and the
 * version-specific slots.
 *
 * @param {TemplateSlots} slots
 */
export function buildTemplate(slots) {
  const {
    cvss,
    headerRows = '',
    vulnerabilityRows = '',
    productStatusExtra = '',
    involvements = '',
    vulnerabilityExtra = '',
    publisherContact = '',
    documentExtra = '',
    sharingGroup = '',
  } = slots

  const big = BIG({
    productStatusExtra,
    involvements,
    vulnerabilityExtra,
    publisherContact,
    documentExtra,
  })

  return `${HEAD}
${cvss}
${MID(headerRows)}
${vulnerabilityRows}
${big}${sharingGroup ? `\n${sharingGroup}` : ''}
${TAIL}`
}
