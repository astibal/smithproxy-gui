import {html, nothing} from 'lit';
import type {DraftAuthIdentity, DraftCreateOperation, DraftPreflight, DraftScalar, DraftSnapshot, DraftStructuralOperation} from '../api/draft-client';
import type {RemovalBlocker} from '../state/draft-dependencies';
import {draftDependencyLabel, draftValueSummary, type draftOperationSummary} from '../state/draft-summary';

type RevealRow = (key: string) => void;

function identityAssignment(identity: DraftAuthIdentity) {
  const profiles = [
    identity.detection_profile && `Detection: ${identity.detection_profile}`,
    identity.content_profile && `Content: ${identity.content_profile}`,
    identity.tls_profile && `TLS: ${identity.tls_profile}`,
    identity.alg_dns_profile && `DNS: ${identity.alg_dns_profile}`,
  ].filter(Boolean);
  return html`<span class="draft-identity"><strong>${identity.name}</strong>
    ${profiles.length ? profiles.join(' · ') : 'No profile overrides'}</span>`;
}

export function renderDraftValue(value: DraftScalar) {
  if (Array.isArray(value) && value.length && value.every(item => typeof item === 'object')) {
    return value.map(identityAssignment);
  }
  const summary = draftValueSummary(value);
  // A change can be entirely beyond the preview. Keep the complete value
  // next to its own revision without opening an editor or changing the draft.
  if (Array.isArray(value) && (value.length > 3 || summary.length > 160)) {
    return html`<details class="draft-full-value">
      <summary><span>${summary.length > 160 ? summary.slice(0, 157) + '…' : summary}</span>
        <span>${value.length} ${value.length === 1 ? 'item' : 'items'}</span></summary>
      <ol tabindex="0">${value.map(item => html`<li>${item}</li>`)}</ol>
    </details>`;
  }
  if (typeof value === 'string' && value.length > 160) {
    return html`<details class="draft-full-value">
      <summary><span>${summary}</span><span>Full value</span></summary>
      <pre tabindex="0">${value}</pre>
    </details>`;
  }
  return summary;
}

export function actionTone(action: string): string {
  return action === 'accept' || action === 'deny' || action === 'reject' ? action : '';
}

function policyReferences(values: DraftScalar) {
  if (!Array.isArray(values) || !values.every(item => typeof item === 'string')) return 'Unavailable';
  return values.length > 3 ? renderDraftValue(values) : values.join(', ');
}

function policyEndpoint(addresses?: DraftScalar, ports?: DraftScalar, role?: DraftScalar) {
  const names = addresses === undefined ? 'Unavailable' : policyReferences(addresses);
  return html`
    ${names || 'No address objects'}
    ${Array.isArray(ports) && ports.length ? html`<div>Ports: ${policyReferences(ports)}</div>` : nothing}
    ${role ? html`<div>Role: ${role}</div>` : nothing}
  `;
}

function renderNewPolicy({fields}: DraftCreateOperation, title: string) {
  const action = typeof fields.action === 'string' && fields.action ? fields.action : 'Unknown action';
  const protocol = typeof fields.proto === 'string' ? fields.proto || 'any' : 'Protocol unavailable';
  return html`
    <strong>${title}</strong>
    <div class="draft-policy-action">
      ${fields.disabled === true ? html`<strong>Disabled</strong>` : nothing}
      <span class="action-badge ${actionTone(action)}">${action}</span>
      ${protocol} ${fields.nat ? html`· NAT: ${fields.nat}` : nothing}
    </div>
    <div class="draft-transition">
      <div class="draft-transition-value"><small>Source</small>
        ${policyEndpoint(fields.src, fields.sport, fields.ingress_role)}</div>
      <span class="draft-transition-arrow" aria-hidden="true">→</span>
      <div class="draft-transition-value"><small>Destination</small>
        ${policyEndpoint(fields.dst, fields.dport, fields.egress_role)}</div>
    </div>
  `;
}

export function renderDraftOperation(
  operation: DraftStructuralOperation, {before, after}: ReturnType<typeof draftOperationSummary>,
) {
  if (operation.op === 'create' && operation.collection === 'policy') return renderNewPolicy(operation, after);
  if (operation.op === 'create') return html`<strong>${after}</strong>`;
  return html`<span class="draft-transition">
    <span class="draft-transition-value"><small>Persistent</small>${before}</span>
    <span class="draft-transition-arrow" aria-hidden="true">→</span>
    <span class="draft-transition-value"><small>Pending</small>${after}</span>
  </span>`;
}

export function renderDraftSections(preflight: DraftPreflight, draft: DraftSnapshot | undefined, reveal: RevealRow) {
  if (!draft || preflight.sections.length < 2) return nothing;

  // Mirror the table order and the top-level section names used by preflight.
  // Jump without filtering: commit and discard always affect the entire draft.
  const firstRows = new Map<string, string>();
  for (const change of draft.changes) {
    const section = change.path.split('.', 1)[0];
    if (section && !firstRows.has(section)) firstRows.set(section, `field:${change.path}`);
  }
  for (const operation of draft.structuralOperations) {
    const section = operation.collection.split('.', 1)[0];
    if (section && !firstRows.has(section)) firstRows.set(section, `operation:${operation.localId}`);
  }

  return html`<div class="preflight-sections" role="group" aria-label="Affected configuration sections">
    Jump to
    ${preflight.sections.map(section => {
      const row = firstRows.get(section.name);
      const label = section.name.replaceAll('_', ' ');
      return html`<button type="button" class="secondary preflight-section"
        title=${`Jump to the first change in ${label}`} ?disabled=${!row}
        @click=${() => { if (row) reveal(row); }}>
        ${label} · ${section.changeCount}${section.sensitiveChangeCount ? ` · ${section.sensitiveChangeCount} protected` : ''}
      </button>`;
    })}
  </div>`;
}

export function renderDraftDependencies(blocker: RemovalBlocker | undefined, reveal: RevealRow) {
  if (!blocker) return nothing;
  const links = blocker.dependencies.map(item => {
    const key = 'path' in item ? `field:${item.path}` : `operation:${item.localId}`;
    const label = draftDependencyLabel(item);
    return html`<button type="button" class="secondary"
      @click=${() => reveal(key)}>${label}</button>`;
  });
  if (links.length <= 2) return html`<span class="draft-dependencies">Used by ${links}</span>`;

  return html`<details class="draft-usage">
    <summary>Used by ${links.length} changes</summary>
    <span class="draft-dependencies">${links}</span>
  </details>`;
}
