import {html, nothing} from 'lit';
import type {ConfigSnapshot} from '../api/models';
import {managedArchiveResourcePath, type ArchiveInventory, type ArchiveRestore, type ArchiveValidation} from '../api/system-client';
import {renderArchiveHashes, renderArchiveList, type ArchiveListState} from './archive-list';

export type ArchiveOperation = 'inventory' | 'validate' | 'restore' | 'write' | 'delete';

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

interface StartupState {
  operation: ArchiveOperation | undefined;
  busy: boolean;
  saveAvailable: boolean;
  hasRevision: boolean;
  inventory: ArchiveInventory | undefined;
  list: ArchiveListState;
  updateList(state: ArchiveListState): void;
  formatBytes(size: number): string;
}

function startupReadOnlyReason(model: StartupState): string | undefined {
  if (!model.saveAvailable) return 'Saving startup configuration is unavailable.';
  if (!model.hasRevision) return 'The running configuration revision is unavailable.';
  return undefined;
}

interface BackupView extends StartupState {
  currentUrl: string | undefined;
  previousUrl: string | undefined;
  fileName: string;
  validation: ArchiveValidation | undefined;
  restored: ArchiveRestore | undefined;
  error: string | undefined;
  canRead: boolean;
  consent: boolean;
  select(event: Event): void;
  acknowledge(checked: boolean): void;
  restore(): void;
  clear(): void;
}

function selectionStatus(model: BackupView) {
  if (model.operation === 'validate') return {tone: 'warning', text: 'Validating…'};
  if (model.operation === 'restore') return {tone: 'warning', text: 'Restoring…'};
  if (model.error) {
    return {tone: 'danger', text: model.validation ? 'Restore failed' : 'Validation failed'};
  }
  if (model.restored) return {tone: 'warning', text: 'Restart required'};
  if (model.validation) return {tone: 'success', text: 'Validated'};
  return undefined;
}

// The selected backup is a candidate for restore, never a source of editable live files.
export function renderBackup(model: BackupView) {
  const {currentUrl, previousUrl} = model;
  const backupStatus = selectionStatus(model);
  const readOnlyReason = startupReadOnlyReason(model);
  const showRestore = model.validation && !model.restored && !readOnlyReason;
  const canRestore = !model.busy && model.consent;
  const selectedArchiveEntries = model.validation?.entries ?? [];

  return html`
    <article class="domain-card job-card" data-system-section="configuration">
      <header>
        <div><h3>Configuration backups</h3><p>Download or restore a portable CFtar startup configuration</p></div>
        ${backupStatus ? html`
          <span class="runtime-state ${backupStatus.tone}" role="status">● ${backupStatus.text}</span>
        ` : nothing}
      </header>
      ${model.fileName ? html`
        <dl>
          <dt>Selected file</dt><dd>${model.fileName}</dd>
          ${model.validation ? html`
            <dt>Format</dt><dd>CFtar v${model.validation.formatVersion} ·
              ${selectedArchiveEntries.length} ${selectedArchiveEntries.length === 1 ? 'entry' : 'entries'}</dd>
            <dt>Archive size</dt><dd>${model.formatBytes(model.validation.archiveSize)}</dd>
          ` : nothing}
        </dl>
      ` : nothing}
      ${renderArchiveHashes(model.inventory?.contentHash, model.validation?.contentHash)}
      <div class="archive-actions">
        ${currentUrl ? html`<a class="secondary" href=${currentUrl} download>Download current</a>` : nothing}
        ${previousUrl ? html`<a class="secondary" href=${previousUrl} download>Download previous</a>` : nothing}
        <label class="backup-picker">
          <span>Select backup to validate</span>
          <input id="backup-picker" type="file" accept=".cftar,application/vnd.smithproxy.cftar,application/x-tar"
            ?disabled=${model.busy || !model.canRead}
            @change=${model.select}>
        </label>
      </div>
      ${selectedArchiveEntries.length > 0 ? html`
        ${renderArchiveList({
          label: 'Selected backup contents',
          entries: selectedArchiveEntries,
          state: model.list,
          update: model.updateList,
          formatBytes: model.formatBytes,
        })}
      ` : nothing}
      ${model.validation && !model.restored && readOnlyReason ? html`
        <p class="metric-note">Restore unavailable. ${readOnlyReason}</p>
      ` : nothing}
      ${showRestore ? html`
        <label class="archive-confirm">
          <input type="checkbox" .checked=${model.consent}
            ?disabled=${model.busy}
            @change=${(event: Event) => {
              const input = event.currentTarget;
              if (input instanceof HTMLInputElement) model.acknowledge(input.checked);
            }}>
          <span>
            ${model.list.query.trim() ? html`
              <strong>Restore includes all ${selectedArchiveEntries.length} entries, including hidden results.</strong>
            ` : nothing}
            I understand this replaces the saved startup archive. Restart Smithproxy to activate it.
          </span>
        </label>
      ` : nothing}
      ${model.fileName ? html`
        <div class="archive-actions">
          ${showRestore ? html`
            <button class="danger" type="button"
              ?disabled=${!canRestore}
              @click=${model.restore}>
              ${model.operation === 'restore' ? 'Restoring…' : 'Restore validated archive'}
            </button>
          ` : nothing}
          <button class="secondary" type="button" ?disabled=${model.busy}
            @click=${model.clear}>Clear selection</button>
        </div>
      ` : nothing}
      ${model.error ? html`
        <div class="metrics-message danger" role="alert">${model.error}</div>
      ` : nothing}
      ${model.restored ? html`<div class="metrics-message archive-restored" role="status">
        Archive restored at revision <code>${model.restored.revision}</code>.
        <strong>Restart Smithproxy to activate it.</strong>
      </div>` : nothing}
    </article>
  `;
}

interface ResourceView extends StartupState {
  removingPath: string | undefined;
  path: string;
  hasFile: boolean;
  executable: boolean;
  error: string | undefined;
  notice: string | undefined;
  downloadUrl(path: string): string;
  refresh(): void;
  usePath(path: string): void;
  review(path: string): void;
  cancel(path: string): void;
  remove(path: string): void;
  setPath(path: string): void;
  setFile(file?: File): void;
  setExecutable(enabled: boolean): void;
  write(): void;
}

export function renderManagedResources(model: ResourceView) {
  const {removingPath} = model;
  const managedResources = model.inventory?.resources ?? [];
  const readOnlyReason = startupReadOnlyReason(model);
  const canEdit = readOnlyReason === undefined;
  const canRemoveResource = canEdit && !model.busy;
  const storedBytes = managedResources.reduce((total, entry) => total + entry.size, 0);
  // Use the exact path even after a refresh. Trailing spaces can be part of a saved name.
  const resourcePath = model.path;
  const existing = managedResources.find(entry => entry.path === resourcePath);
  const validResourcePath = managedArchiveResourcePath(resourcePath);
  const canWriteResource = validResourcePath && model.hasFile && canEdit && !model.busy;

  return html`
    <article class="domain-card job-card" data-system-section="configuration">
      <header>
        <div><h3>Managed resources</h3>
          <p>${readOnlyReason ? `Read only. ${readOnlyReason}` : 'Changes to startup files take effect after restart.'}</p>
        </div>
        <button class="secondary" type="button" ?disabled=${model.busy}
          @click=${model.refresh}>
          ${model.operation === 'inventory' ? 'Loading…' : 'Refresh resources'}
        </button>
      </header>
      ${managedResources.length > 0 ? html`
        <p class="metric-note">${managedResources.length.toLocaleString()}
          ${managedResources.length === 1 ? 'file' : 'files'} · ${model.formatBytes(storedBytes)}</p>
        ${renderArchiveList({
          label: 'Managed startup resources',
          entries: managedResources,
          state: model.list,
          update: model.updateList,
          formatBytes: model.formatBytes,
          actions: entry => html`
            <span class="archive-resource-actions">
              <a class="secondary" href=${model.downloadUrl(entry.path)}
                aria-label=${`Download ${entry.path}`} download>Download</a>
              ${canEdit ? html`
                <button class="secondary" type="button" ?disabled=${model.busy}
                  aria-label=${`Use path ${entry.path}`}
                  @click=${() => model.usePath(entry.path)}>Use path</button>
                <button class="secondary" type="button" data-remove-resource=${entry.path}
                  ?disabled=${model.busy || removingPath === entry.path}
                  aria-label=${`Remove ${entry.path}`}
                  @click=${() => model.review(entry.path)}>Remove</button>
              ` : nothing}
            </span>`,
        })}
        ${removingPath ? html`
          <div class="archive-removal" role="group" aria-labelledby="archive-remove-question">
            <span id="archive-remove-question">Remove <code>${removingPath}</code> from the saved startup archive?</span>
            <button class="secondary" type="button" aria-label=${`Cancel removal of ${removingPath}`}
              @click=${() => model.cancel(removingPath)}>Cancel</button>
            <button class="danger" type="button" ?disabled=${!canRemoveResource}
              aria-label=${`Confirm removal of ${removingPath}`}
              @click=${() => { void model.remove(removingPath); }}>Confirm removal</button>
          </div>
        ` : nothing}
      ` : model.inventory ? html`
        <div class="metrics-message">No managed resources are stored in the current startup configuration.</div>
      ` : nothing}
      ${model.inventory && canEdit ? html`
        <details class="diagnostic-section">
          <summary>
            <div><h4>Add or replace resource</h4></div>
          </summary>
          <div class="diagnostic-content">
            <div class="archive-resource-editor">
              <label>Managed resource path
                <input type="text" maxlength="1024" placeholder="templates/notice.html"
                  ?disabled=${model.busy} .value=${model.path}
                  aria-invalid=${resourcePath && !validResourcePath ? 'true' : 'false'}
                  aria-describedby="resource-path-help"
                  @input=${(event: Event) => {
                    model.setPath((event.currentTarget as HTMLInputElement).value);
                  }}>
              </label>
              <label>Managed resource file
                <input id="resource-picker" type="file" ?disabled=${model.busy}
                  @change=${(event: Event) => {
                    const picker = event.currentTarget as HTMLInputElement;
                    model.setFile(picker.files?.item(0) ?? undefined);
                  }}>
              </label>
              <button class="primary" type="button" ?disabled=${!canWriteResource}
                @click=${model.write}>
                ${model.operation === 'write' ? 'Saving…' : existing ? 'Replace resource' : 'Add resource'}
              </button>
            </div>
            ${resourcePath && !validResourcePath ? html`
              <p class="runtime-state danger" role="alert">Use a managed path without empty, . or .. segments.</p>
            ` : nothing}
            <label class="archive-confirm">
              <input type="checkbox" ?disabled=${model.busy} .checked=${model.executable}
                @change=${(event: Event) => {
                  model.setExecutable((event.currentTarget as HTMLInputElement).checked);
                }}>
              <span>Store this resource as executable</span>
            </label>
            ${existing ? html`
              <p class="metric-note" role="status">Replacing <code class="resource-target">"${existing.path}"</code>
                · ${model.formatBytes(existing.size)} · ${existing.executable ? 'executable' : 'not executable'}</p>
            ` : validResourcePath && resourcePath !== resourcePath.trim() ? html`
              <p class="metric-note" role="status">New path ends in whitespace: <code class="resource-target">"${resourcePath}"</code></p>
            ` : nothing}
            <p id="resource-path-help">Managed paths are <code>gui.cfg</code> or begin with <code>pki/</code>, <code>templates/</code>, or <code>commands/</code>. Resource changes replace only the saved startup archive. Prefer the typed GUI service editor for <code>gui.cfg</code>.</p>
          </div>
        </details>
      ` : nothing}
      ${model.error ? html`<div class="metrics-message danger" role="alert">${model.error}</div>` : nothing}
      ${model.notice ? html`
        <div class="metrics-message success" role="status">${model.notice}</div>
      ` : nothing}
    </article>
  `;
}
