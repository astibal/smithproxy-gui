import {html, nothing} from 'lit';
import type {DraftPreflight, DraftSnapshot} from '../api/draft-client';
import type {RemovalBlocker} from '../state/draft-dependencies';
import {displayState} from '../state/system-status';

type RevealRow = (key: string) => void;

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
