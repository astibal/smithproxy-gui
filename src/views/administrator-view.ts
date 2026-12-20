import {html, nothing, type TemplateResult} from 'lit';
import {
  administratorKeyLimit, administratorKeyLength, administratorPasswordMin, administratorPasswordMax,
  validAdministratorName,
  type AdministratorInventory, type AdministratorRecord,
} from '../api/system-client';

export interface AdministratorEditor {
  mode: 'create' | 'password';
  name: string;
  password: string;
  confirmation: string;
}

export interface AdministratorKeysEditor {
  name: string;
  authorizedKeys: string;
}

// Preview and submission must agree on whitespace, blank lines and key order.
export function reviewAdministratorKeys(editor: AdministratorKeysEditor, inventory: AdministratorInventory) {
  const account = inventory.administrators.find(item => item.name === editor.name);
  const keys: string[] = [];
  let error = '';
  for (const [index, raw] of editor.authorizedKeys.split(/\r?\n/u).entries()) {
    const key = raw.trim();
    if (!key) continue;

    if (key.length > administratorKeyLength) {
      error = `Line ${index + 1} exceeds ${administratorKeyLength} characters.`;
      break;
    }
    if (keys.length === administratorKeyLimit) {
      error = `Too many keys. Keep at most ${administratorKeyLimit}.`;
      break;
    }
    keys.push(key);
  }

  if (!account) error = 'Account unavailable. Cancel and refresh the account list.';
  const saved = account?.authorizedKeys ?? [];
  const changed = keys.length !== saved.length || keys.some((key, index) => key !== saved[index]);
  let status = 'No changes';
  if (changed) status = keys.length ? 'Unsaved changes' : 'All SSH keys will be removed';
  const summary = error || `${keys.length} of ${administratorKeyLimit} keys · ${status}`;
  return {keys, error, summary, canSave: changed && !error};
}

interface AdministratorFilters {
  query: string;
  status: 'all' | 'enabled' | 'disabled';
}

export const defaultAdministratorFilters: AdministratorFilters = {query: '', status: 'all'};

export interface AdministratorViewModel {
  inventory: AdministratorInventory | undefined;
  filters: AdministratorFilters;
  filter(filters: AdministratorFilters): void;
  busy: boolean;
  error: string | undefined;
  success: string | undefined;
  editor: AdministratorEditor | undefined;
  keysEditor: AdministratorKeysEditor | undefined;
  actionArmed: string | undefined;
  cancelAction(): void;
  authenticated: boolean;
  currentAdministrator: string | null | undefined;
  updateEditor(editor: AdministratorEditor): void;
  cancelEditor(action: string): void;
  updateKeysEditor(editor: AdministratorKeysEditor): void;
  beginEditor(mode: AdministratorEditor['mode'], name?: string): void;
  beginKeysEditor(administrator: AdministratorRecord): void;
  saveEditor(): void;
  saveKeys(): void;
  setPasswordAuthentication(name: string, enabled: boolean): void;
  setEnabled(name: string, enabled: boolean): void;
  remove(name: string): void;
  refresh(): void;
}

/**
 * Renders the Core-owned administrator inventory without owning application
 * state. Mutations remain in the application controller and enter this view as
 * explicit callbacks, which keeps the security workflow visible at the seam.
 */
export function renderAdministratorView(model: AdministratorViewModel): TemplateResult {
  const {inventory, editor, keysEditor} = model;
  const accounts = inventory?.administrators ?? [];
  const keyDraft = keysEditor && inventory ? reviewAdministratorKeys(keysEditor, inventory) : undefined;
  const {filters} = model;
  const query = filters.query.trim().toLowerCase();
  const byStatus = filters.status !== 'all';
  const showFilter = accounts.length >= 5 || byStatus || Boolean(filters.query);
  const visible = accounts.filter(item => {
    const matchesStatus = !byStatus || item.enabled === (filters.status === 'enabled');
    return matchesStatus && item.name.toLowerCase().includes(query);
  });
  // Only the rendered rows are filtered. Lockout and duplicate checks use the entire inventory.
  const enabledCount = accounts.filter(item => item.enabled).length;
  const signedInName = model.authenticated ? model.currentAdministrator : undefined;
  const showSessionIdentity = inventory && signedInName &&
    !accounts.some(item => item.name === signedInName);
  const name = editor?.name.trim();
  const duplicate = editor?.mode === 'create' && accounts.some(item => item.name === name);
  const editorNameValid = validAdministratorName(name) && !duplicate;
  const passwordLength = editor?.password.length ?? 0;
  const lengthValid = passwordLength >= administratorPasswordMin && passwordLength <= administratorPasswordMax;
  const passwordTooShort = passwordLength > 0 && passwordLength < administratorPasswordMin;
  const editorPasswordLengthInvalid = passwordLength > 0 && !lengthValid;
  const editorPasswordValid = editor !== undefined && lengthValid && editor.password === editor.confirmation;
  const editorConfirmationMismatch = editor !== undefined && editor.confirmation.length > 0 &&
    editor.password !== editor.confirmation;
  const inventoryUnavailableMessage = model.authenticated
    ? 'Administrator inventory is unavailable from the authenticated Core admin API.'
    : 'Administrator inventory is unavailable until configuration access is verified.';

  const errorNotice = model.error ? html`
    <div class="metrics-message danger" role="alert">${model.error}</div>` : nothing;

  return html`<article class="domain-card job-card" data-system-section="administrators">
    <header>
      <h3>Configured accounts</h3>
      ${(query || byStatus) && inventory && !editor && !keysEditor && !model.busy ? html`
        <span class="list-filter-summary" role="status">${visible.length} of ${accounts.length} accounts</span>
      ` : html`
        <span class="runtime-state ${inventory && enabledCount > 0 ? 'success' : 'warning'}">
          ● ${model.busy ? 'Loading' : inventory ? `${enabledCount} enabled` : 'Unavailable'}
        </span>
      `}
    </header>
    ${showSessionIdentity ? html`
      <p>Signed in as <code>${signedInName}</code>. This identity is not in the configured account list.</p>
    ` : nothing}
    ${editor || keysEditor ? nothing : errorNotice}
    ${model.success ? html`
      <div class="metrics-message success" role="status" data-admin-success>${model.success}</div>` : nothing}
    ${editor ? html`
      <form class="archive-resource-editor gui-config-editor administrator-password"
        @submit=${(event: SubmitEvent) => {
          event.preventDefault();
          if (editorNameValid && editorPasswordValid && !model.busy) model.saveEditor();
        }}>
        <label><span>Administrator name</span>
          <input type="text" autocomplete="username" maxlength="64"
            aria-invalid=${editor.name.length > 0 && !editorNameValid ? 'true' : 'false'}
            aria-describedby=${editor.mode === 'create' ? 'administrator-name-help' : nothing}
            ?readonly=${editor.mode === 'password'} .value=${editor.name}
            @input=${(event: Event) => {
              const input = event.currentTarget;
              if (input instanceof HTMLInputElement) model.updateEditor({...editor, name: input.value});
            }}>
          ${editor.mode === 'create' ? html`
            <small id="administrator-name-help" aria-live="polite">${duplicate
              ? 'An administrator with this name already exists.'
              : 'Use 1 to 64 letters, digits, dots, underscores, hyphens, or @.'}</small>
          ` : nothing}
        </label>
        <label><span id="administrator-password-label">${editor.mode === 'create' ? 'Password' : 'New password'}</span>
          <input type="password" autocomplete="new-password" maxlength=${administratorPasswordMax}
            aria-invalid=${editorPasswordLengthInvalid ? 'true' : 'false'}
            aria-labelledby="administrator-password-label" aria-describedby="administrator-password-help"
            .value=${editor.password}
            @input=${(event: Event) => {
              const input = event.currentTarget;
              if (input instanceof HTMLInputElement) model.updateEditor({...editor, password: input.value});
            }}>
          <small id="administrator-password-help" aria-live="polite">${passwordTooShort
            ? `Too short. Use at least ${administratorPasswordMin} characters.`
            : `Passwords require ${administratorPasswordMin} to ${administratorPasswordMax} characters.`}</small>
        </label>
        <label><span>Confirm password</span>
          <input type="password" autocomplete="new-password" maxlength=${administratorPasswordMax}
            aria-invalid=${editorConfirmationMismatch ? 'true' : 'false'}
            aria-describedby=${editorConfirmationMismatch ? 'administrator-confirmation-error' : nothing}
            .value=${editor.confirmation}
            @input=${(event: Event) => {
              const input = event.currentTarget;
              if (input instanceof HTMLInputElement) {
                model.updateEditor({...editor, confirmation: input.value});
              }
            }}>
        </label>
        ${editorConfirmationMismatch ? html`
          <p id="administrator-confirmation-error" class="metrics-message danger" role="alert">
            Passwords do not match.
          </p>` : nothing}
        ${editor.mode === 'password' ? html`
          <p class="metric-note">${editor.name === signedInName
            ? 'Changing your password ends your sessions. Sign in again with the new password.'
            : 'Changing the password ends this account’s sessions.'}</p>
        ` : nothing}
        <div class="archive-actions">
          <button class="primary" type="submit"
            ?disabled=${model.busy || !editorNameValid || !editorPasswordValid}>
            ${editor.mode === 'create' ? 'Create administrator' : 'Change password'}
          </button>
          <button class="secondary" type="button" ?disabled=${model.busy}
            @click=${() => model.cancelEditor(editor.mode === 'create' ? 'create' : `password:${editor.name}`)}>Cancel</button>
        </div>
      </form>
    ` : keysEditor ? html`
      <form class="archive-resource-editor gui-config-editor"
        @submit=${(event: SubmitEvent) => {
          event.preventDefault();
          if (keyDraft?.canSave && !model.busy) model.saveKeys();
        }}>
        <label class="administrator-keys"><span>SSH authorized keys for <code>${keysEditor.name}</code></span>
          <textarea rows="6" spellcheck="false" autocomplete="off"
            aria-invalid=${keyDraft?.error ? 'true' : 'false'}
            aria-describedby="administrator-keys-help administrator-keys-review"
            .value=${keysEditor.authorizedKeys}
            @input=${(event: Event) => {
              const input = event.currentTarget;
              if (input instanceof HTMLTextAreaElement) {
                model.updateKeysEditor({...keysEditor, authorizedKeys: input.value});
              }
            }}></textarea>
          <small id="administrator-keys-help">One OpenSSH public key per line, including an optional comment.
            Saving replaces the complete list and ends this account’s sessions.</small>
        </label>
        <p id="administrator-keys-review" role="status"
          class=${keyDraft?.error ? 'metrics-message danger' : 'metric-note'}>
          ${keyDraft?.summary ?? 'Account data unavailable.'}
        </p>
        <div class="archive-actions">
          <button class="primary" type="submit" ?disabled=${model.busy || !keyDraft?.canSave}>Save SSH keys</button>
          <button class="secondary" type="button" ?disabled=${model.busy}
            @click=${() => model.cancelEditor(`keys:${keysEditor.name}`)}>Cancel</button>
        </div>
      </form>
    ` : html`
      <div class="list-filters">
        ${showFilter ? html`
          <div class="administrator-filter">
            <label class="list-filter">Filter by name
              <input type="search" maxlength="64" .value=${filters.query}
                @input=${(event: Event) => model.filter({...filters, query: (event.currentTarget as HTMLInputElement).value})} />
            </label>
            <label class="list-filter">Account status
              <select .value=${filters.status} @change=${(event: Event) => {
                const status = (event.currentTarget as HTMLSelectElement).value as AdministratorFilters['status'];
                model.filter({...filters, status});
              }}>
                <option value="all">All</option>
                <option value="enabled">Enabled</option>
                <option value="disabled">Disabled</option>
              </select>
            </label>
            <button type="button" class="secondary" ?disabled=${!filters.query && !byStatus}
              @click=${() => model.filter(defaultAdministratorFilters)}>Clear filters</button>
          </div>
        ` : nothing}
        <button class="primary" type="button"
          ?disabled=${model.busy || !inventory || !model.authenticated}
          data-admin-editor="create" @click=${() => model.beginEditor('create')}>Add administrator</button>
        <button class="secondary" type="button"
          ?disabled=${model.busy || !model.authenticated}
          @click=${() => model.refresh()}>Refresh</button>
      </div>
      ${visible.length > 0 ? html`
        <div class="administrator-list" role="list" aria-label="Configured administrators">
        ${visible.map(administrator => {
          const current = administrator.name === model.currentAdministrator;
          const finalEnabled = administrator.enabled && enabledCount === 1;
          const stateChangeProtected = current || finalEnabled;
          const protectionDetail = current
            ? 'Sign in as a different administrator before changing this account state.'
            : finalEnabled
              ? 'Create or enable another administrator before changing the final enabled account.'
              : nothing;
          const disableKey = `disable:${administrator.name}`;
          const removeKey = `remove:${administrator.name}`;
          const passwordAuthenticationKey = `password-authentication:${administrator.name}`;
          const confirming = model.actionArmed === disableKey || model.actionArmed === removeKey ||
            model.actionArmed === passwordAuthenticationKey;
          return html`<span class="administrator-row" role="listitem">
            <span class="administrator-identity">
              <code>${administrator.name}</code>
              <span class="runtime-state ${administrator.enabled ? 'success' : 'warning'}">
                ● ${administrator.enabled ? 'Enabled' : 'Disabled'}
              </span>
              <small>${administrator.passwordAuthentication ? 'password login' : 'key-only login'} ·
                ${administrator.authorizedKeys.length} SSH
                ${administrator.authorizedKeys.length === 1 ? 'key' : 'keys'}</small>
              ${current ? html`<small>current session · protected from lockout</small>` : nothing}
              ${!current && finalEnabled ? html`
                <small>final enabled identity · protected from lockout</small>` : nothing}
            </span>
            <span class="administrator-actions" role="group" aria-label=${`Actions for ${administrator.name}`}>
              <button class="secondary" type="button"
                data-admin-editor=${`password:${administrator.name}`}
                aria-label=${`Change password for ${administrator.name}`}
                ?disabled=${model.busy}
                @click=${() => model.beginEditor('password', administrator.name)}>
                Change password
              </button>
              <button class="secondary" type="button"
                data-admin-editor=${`keys:${administrator.name}`}
                aria-label=${`Edit SSH keys for ${administrator.name}`}
                ?disabled=${model.busy}
                @click=${() => model.beginKeysEditor(administrator)}>
                Edit SSH keys
              </button>
              <button class=${model.actionArmed === passwordAuthenticationKey ? 'danger' : 'secondary'}
                type="button"
                aria-label=${administrator.passwordAuthentication
                  ? model.actionArmed === passwordAuthenticationKey
                    ? `Confirm disable password login for ${administrator.name}`
                    : `Disable password login for ${administrator.name}`
                  : `Enable password login for ${administrator.name}`}
                ?disabled=${model.busy ||
                  (administrator.passwordAuthentication && administrator.authorizedKeys.length === 0)}
                title=${administrator.passwordAuthentication && administrator.authorizedKeys.length === 0
                  ? 'Add at least one SSH key before disabling password login.' : nothing}
                @click=${() => model.setPasswordAuthentication(
                  administrator.name, !administrator.passwordAuthentication)}>
                ${administrator.passwordAuthentication
                  ? model.actionArmed === passwordAuthenticationKey ? 'Confirm key-only' : 'Use keys only'
                  : 'Enable password login'}
              </button>
              <button class=${model.actionArmed === disableKey ? 'danger' : 'secondary'}
                aria-label=${administrator.enabled
                  ? model.actionArmed === disableKey
                    ? `Confirm disable ${administrator.name}` : `Disable ${administrator.name}`
                  : `Enable ${administrator.name}`}
                title=${protectionDetail} type="button"
                ?disabled=${model.busy || stateChangeProtected}
                @click=${() => model.setEnabled(administrator.name, !administrator.enabled)}>
                ${administrator.enabled
                  ? model.actionArmed === disableKey ? 'Confirm disable' : 'Disable'
                  : 'Enable'}
              </button>
              <button class=${model.actionArmed === removeKey ? 'danger' : 'secondary'}
                aria-label=${model.actionArmed === removeKey
                  ? `Confirm remove ${administrator.name}` : `Remove ${administrator.name}`}
                title=${protectionDetail} type="button"
                ?disabled=${model.busy || stateChangeProtected}
                @click=${() => model.remove(administrator.name)}>
                ${model.actionArmed === removeKey ? 'Confirm remove' : 'Remove'}
              </button>
              ${confirming ? html`
                <button class="secondary" type="button" aria-label=${`Cancel action for ${administrator.name}`}
                  @click=${() => model.cancelAction()}>Cancel</button>` : nothing}
            </span>
          </span>`;
        })}
        </div>
      ` : accounts.length ? html`
        <p role="status">${byStatus ? 'No administrators match these filters.' : 'No administrators match this name.'}</p>
      ` : inventory ? html`
        <p>No administrator accounts are configured.</p>
      ` : html`<p>${inventoryUnavailableMessage}</p>`}
    `}
    ${editor || keysEditor ? errorNotice : nothing}
  </article>`;
}
