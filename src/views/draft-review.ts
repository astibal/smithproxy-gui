import {html, nothing} from 'lit';
import type {PolicySummary} from '../api/models';
import type {DraftPreflight, DraftSnapshot, DraftStructuralOperation} from '../api/draft-client';
import type {RemovalBlocker} from '../state/draft-dependencies';
import {displayState} from '../state/system-status';

type RevealRow = (key: string) => void;

// Keep the identifier alongside the name: policy names need not be unique.
export function draftPolicyNames(
  policies: ReadonlyArray<PolicySummary>, operations: ReadonlyArray<DraftStructuralOperation>,
): ReadonlyMap<string, string> {
  const names = new Map<string, string>();
  if (!operations.some(item => item.collection === 'policy')) return names;
  for (const policy of policies) names.set(policy.id, policy.name);
  for (const item of operations) {
    if (item.collection !== 'policy' || item.op !== 'create') continue;
    const name = item.fields['name'];
    if (typeof name === 'string') names.set(`client:${item.clientId}`, name);
  }
  return names;
}

export function draftOperationSummary(operation: DraftStructuralOperation, policyNames: ReadonlyMap<string, string>) {
  const describe = (id: string) => {
    const name = operation.collection === 'policy' ? policyNames.get(id) : undefined;
    return name && name !== id ? `${name} (${id})` : id;
  };
  if (operation.op === 'delete') return {before: describe(operation.entityId), after: 'Deleted'};

  const {kind, reference} = operation.position;
  const placement = reference === null ? displayState(kind) : `${displayState(kind)} ${describe(reference)}`;
  if (operation.op === 'move') {
    return {before: `${describe(operation.entityId)} · Current position`, after: placement};
  }

  const name = operation.fields['name'];
  const label = typeof name === 'string' && name ? name : operation.clientId;
  const count = Object.keys(operation.fields).length;
  return {before: 'Does not exist', after: `${label} · ${count} ${count === 1 ? 'field' : 'fields'} · ${placement}`};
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
    let label: string;
    if ('path' in item) {
      label = item.path;
    } else if (item.op === 'create') {
      const name = item.fields['name'];
      label = typeof name === 'string' && name ? name : item.clientId;
    } else {
      label = `${displayState(item.op)} ${item.entityId}`;
    }
    return html`<button type="button" class="secondary"
      @click=${() => reveal(key)}>${label}</button>`;
  });
  if (links.length <= 2) return html`<span class="draft-dependencies">Used by ${links}</span>`;

  return html`<details class="draft-usage">
    <summary>Used by ${links.length} changes</summary>
    <span class="draft-dependencies">${links}</span>
  </details>`;
}
