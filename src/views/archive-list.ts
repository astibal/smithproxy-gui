import {html, nothing, type TemplateResult} from 'lit';
import {keyed} from 'lit/directives/keyed.js';
import type {ArchiveEntry} from '../api/system-client';

export const initialArchiveList = {query: '', page: 0};
export type ArchiveListState = typeof initialArchiveList;

interface PathList<T extends {path: string}> {
  label: string;
  entries: readonly T[];
  state: ArchiveListState;
  update(state: ArchiveListState): void;
}

interface ArchiveList extends PathList<ArchiveEntry> {
  formatBytes(size: number): string;
  actions?(entry: ArchiveEntry): TemplateResult;
}

const pageSize = 25;

/** Compare the saved startup archive with the validated file, never the running revision. */
export function renderArchiveHashes(saved?: string, selected?: string): TemplateResult {
  let comparison = 'Saved archive unavailable for comparison.';
  if (saved && selected) {
    comparison = saved === selected
      ? 'Matches the saved startup archive.'
      : 'Differs from the saved startup archive.';
  }

  return html`
    ${selected ? html`<p class="archive-comparison" role="status">${comparison}</p>` : nothing}
    ${saved || selected ? html`
      <details class="archive-hashes">
        <summary>SHA-256 checksums</summary>
        <dl>
          ${saved ? html`<dt>Saved archive</dt><dd><code>${saved}</code></dd>` : nothing}
          ${selected ? html`<dt>Selected file</dt><dd><code>${selected}</code></dd>` : nothing}
        </dl>
      </details>
    ` : nothing}
  `;
}

export function renderArchiveList(model: ArchiveList): TemplateResult {
  return renderPaths(model, 'files', entry => html`
    <span>${model.formatBytes(entry.size)}${entry.executable ? ' · executable' : ''}</span>
    ${model.actions?.(entry) ?? nothing}
  `);
}

export function renderCoverageList(model: PathList<{path: string; kind: 'Section' | 'Field'}>) {
  return renderPaths(model, 'settings', entry => html`<span>${entry.kind}</span>`);
}

function renderPaths<T extends {path: string}>(
  model: PathList<T>, noun: string, details: (entry: T) => TemplateResult,
): TemplateResult {
  const {entries, state, update, label} = model;
  const query = state.query.trim().toLowerCase();
  const matches = query ? entries.filter(entry => entry.path.toLowerCase().includes(query)) : entries;
  const pages = Math.ceil(matches.length / pageSize);
  const page = Math.max(0, Math.min(state.page, pages - 1));
  const start = page * pageSize;
  const rows = matches.slice(start, start + pageSize);
  const count = matches.length;
  const range = pages > 1 ? `${start + 1}–${start + rows.length} of ${count}` : String(count);
  const summary = query ? `${range} matching` : `${range} ${noun}`;

  // Keep the search field mounted while resetting the scroll position for new results.
  return html`<div role="group" aria-label=${label}>
    ${entries.length > 5 || state.query ? html`
      <div class="list-filters archive-filter">
        <label class="list-filter">Filter by path
          <input type="search" .value=${state.query}
            @input=${(event: Event) => update({query: (event.currentTarget as HTMLInputElement).value, page: 0})}>
        </label>
        <span class="list-filter-summary" role="status">${summary}</span>
        ${pages > 1 ? html`
          <div class="archive-pager">
            <button type="button" class="secondary" ?disabled=${page === 0}
              @click=${() => update({...state, page: page - 1})}>Previous</button>
            <button type="button" class="secondary" ?disabled=${page + 1 === pages}
              @click=${() => update({...state, page: page + 1})}>Next</button>
          </div>
        ` : nothing}
      </div>
    ` : nothing}
    ${rows.length ? keyed(state, html`
      <div class="archive-resources" tabindex="0" role="region" aria-label=${label}>
        ${rows.map(entry => html`<div class="archive-resource">
          <code>${entry.path}</code>${details(entry)}
        </div>`)}
      </div>
    `) : html`<p>No ${noun} match this path.</p>`}
  </div>`;
}
