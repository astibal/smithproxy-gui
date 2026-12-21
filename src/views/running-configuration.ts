import {html, nothing} from 'lit';
import type {ConfigSnapshot} from '../api/models';

function revisionDetails(label: string, revision: string) {
  return html`
    <details class="archive-hashes">
      <summary>${label} <span title=${revision}>${revision.slice(0, 15)}…</span></summary>
      <code class="revision-value">${revision}</code>
    </details>
  `;
}

// Save state comes from the runtime snapshot, independently of optional revision IDs
// and of any startup archive selected for validation or restore.
export function renderRunningConfiguration(
  snapshot: Pick<ConfigSnapshot, 'revision' | 'savedRevision' | 'unsaved'> | undefined,
  saveAvailable: boolean,
  saveError: string | undefined,
) {
  const running = snapshot?.revision;
  const saved = snapshot?.savedRevision;
  const sharedRevision = running && running === saved && !snapshot?.unsaved;
  const state = snapshot ? (snapshot.unsaved ? 'Unsaved' : 'Saved') : 'Unknown';
  const canSave = saveAvailable && running;

  return html`
    <article class="domain-card" data-system-section="configuration">
      <header>
        <div><h3>Running configuration</h3></div>
        <span class="runtime-state ${snapshot && !snapshot.unsaved ? 'success' : 'warning'}">● ${state}</span>
      </header>
      ${snapshot?.unsaved ? html`
        <p class="metric-note">Unsaved changes will be lost on restart.
          ${canSave ? 'Use Save startup in the top bar. Pending drafts are excluded.'
            : 'Saving the running configuration is currently unavailable.'}</p>
      ` : nothing}
      ${running ? revisionDetails(sharedRevision ? 'Running and saved revision' : 'Running revision', running) : nothing}
      ${saved && !sharedRevision ? revisionDetails('Saved revision', saved) : nothing}
      ${saveError ? html`<div class="metrics-message danger" role="alert">${saveError}</div>` : nothing}
    </article>
  `;
}
