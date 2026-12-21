import {guiStartupChanges} from '../app/gui-startup-changes';
import {html, nothing, type TemplateResult} from 'lit';
import {
  guiBootstrapConfigurationIssue,
  type GuiBootstrapConfiguration,
  type GuiBootstrapConfigurationField,
  type GuiBootstrapConfigurationIssue,
  type GuiConfiguration,
} from '../api/system-client';

type OptionalSections = Pick<GuiBootstrapConfiguration, 'frontend' | 'smithproxy' | 'gateway'>;

export type EditableGuiConfiguration = GuiBootstrapConfiguration & {
  // Disabled sections stay in this edit only. The API serializes active sections by name.
  disabled?: Partial<OptionalSections>;
};

const guiSectionDefaults = {
  frontend: {
    assetRoot: '/usr/share/smithproxy-gui',
  },
  smithproxy: {
    apiUrl: 'https://127.0.0.1:55555',
    caCert: '/run/smithproxy-gui/api-ca.pem',
    apiTokenFile: '/run/smithproxy/gui-api.key',
    previousApiTokenFile: '/run/smithproxy/gui-api.previous.key',
    credentialEnabled: true,
    bootstrapFreshnessSeconds: 300,
    rotationSeconds: 86400,
    overlapSeconds: 3600,
    cliSocket: '/run/smithproxy-cli.sock',
  },
  gateway: {
    secretFile: '/run/smithproxy/gui-gateway.key',
    previousSecretFile: '/run/smithproxy/gui-gateway.previous.key',
    credentialEnabled: true,
    bootstrapFreshnessSeconds: 300,
    rotationSeconds: 86400,
    overlapSeconds: 3600,
  },
};

export function createGuiDraft(value: GuiConfiguration | undefined): EditableGuiConfiguration {
  const current = value?.state === 'ready' ? value : undefined;
  const smithproxy = current ? current.smithproxy : guiSectionDefaults.smithproxy;
  return {
    backend: current?.backend ? {...current.backend} : {
      bindAddress: '127.0.0.1', port: 18082, basePath: '/smithproxy-gui',
    },
    frontend: current?.frontend ? {...current.frontend} : undefined,
    smithproxy: smithproxy ? {...smithproxy} : undefined,
    gateway: current?.gateway ? {...current.gateway} : undefined,
  };
}

function toggleSection(draft: EditableGuiConfiguration, section: keyof OptionalSections, enabled: boolean) {
  if (enabled) {
    const restored = draft.disabled?.[section] ?? guiSectionDefaults[section];
    return {...draft, [section]: {...restored}};
  }
  return {...draft, disabled: {...draft.disabled, [section]: draft[section]}, [section]: undefined};
}

export interface GuiConfigurationViewModel {
  value: GuiConfiguration | undefined;
  draft: EditableGuiConfiguration | undefined;
  busy: boolean;
  error: string | {reloaded: true} | undefined;
  canPublish: boolean;
  updateDraft: (draft: EditableGuiConfiguration | undefined) => void;
  edit: () => void;
  save: () => void;
  refresh: () => void;
}

type TextField = (
  field: GuiBootstrapConfigurationField,
  label: string,
  current: string,
  update: (next: string) => void,
  placeholder?: string,
) => TemplateResult;

type SecondsField = (
  field: GuiBootstrapConfigurationField,
  label: string,
  current: number,
  update: (next: number) => void,
) => TemplateResult;

function focusEditorField(event: Event) {
  const button = event.currentTarget;
  if (!(button instanceof HTMLButtonElement)) return;
  const target = button.dataset.target;
  const selector = target ? `input[data-field="${CSS.escape(target)}"]` : 'input[aria-invalid="true"]';
  const field = button.closest('article')?.querySelector<HTMLInputElement>(selector);
  field?.focus({preventScroll: true});
  field?.scrollIntoView({block: 'center'});
}

// The alert by the publish action already provides the accessible description.
// Keep the visual hint out of the input's accessible name.
function fieldHint(issue: GuiBootstrapConfigurationIssue | undefined, field: GuiBootstrapConfigurationField) {
  return issue?.field === field
    ? html`<small class="gui-field-error" aria-hidden="true">${issue.message}</small>`
    : nothing;
}

function renderRemovedSection(section: ReturnType<typeof guiStartupChanges>[number]) {
  return html`
    <section class="gui-change" aria-label=${section.label}>
      <button type="button" data-target=${section.key} @click=${focusEditorField}>
        ${section.label} — removed from draft
      </button>
      <details>
        <summary>Saved settings</summary>
        <dl>
          ${section.rows.map(row => html`<dt>${row.label}</dt><dd><code>${row.saved}</code></dd>`)}
        </dl>
      </details>
    </section>
  `;
}

function renderChanges(changes: ReturnType<typeof guiStartupChanges>, expanded: boolean) {
  if (!changes.length) return html`<p class="metric-note" role="status">No changes to publish.</p>`;
  return html`
    <details class="gui-changes" ?open=${expanded}>
      <summary><span role="status">Changed sections: ${changes.map(change => change.label).join(', ')}</span></summary>
      ${changes.map(section => section.removed ? renderRemovedSection(section) : html`
        <section aria-label=${section.label}>
          ${changes.length > 1 ? html`<h4>${section.label}</h4>` : nothing}
          ${section.rows.map(row => html`
            <div class="gui-change">
              <button type="button" data-target=${`${section.key}.${row.key}`} @click=${focusEditorField}
                title=${`Go to ${row.label}`}>${row.label}</button>
              <span>Saved</span><code>${row.saved}</code>
              <span>Draft</span><code>${row.draft}</code>
            </div>
          `)}
        </section>
      `)}
    </details>
  `;
}

function renderEditor(
  model: GuiConfigurationViewModel,
  draft: EditableGuiConfiguration,
  textField: TextField,
  secondsField: SecondsField,
  validationIssue: GuiBootstrapConfigurationIssue | undefined,
) {
  const changes = guiStartupChanges(model.value, draft);
  const publishLabel = model.value?.state === 'absent' ? 'Create GUI startup settings' : 'Publish GUI startup settings';
  const gatewayRequired = validationIssue?.field === 'gateway.enabled';

  return html`
    <div class="archive-resource-editor gui-config-editor">
      <fieldset class="gui-config-section" ?disabled=${model.busy}><legend>GUI listener and frontend</legend>
        <div class="gui-config-fields">
          ${textField('backend.bindAddress', 'Bind address', draft.backend.bindAddress, next => {
            model.updateDraft({...draft, backend: {...draft.backend, bindAddress: next}});
          })}
          <label><span>Backend port</span><input type="number" min="1" max="65535" data-field="backend.port"
            aria-invalid=${validationIssue?.field === 'backend.port' ? 'true' : 'false'}
            aria-describedby=${validationIssue?.field === 'backend.port' ? 'gui-configuration-error' : nothing}
            .value=${Number.isNaN(draft.backend.port) ? '' : String(draft.backend.port)} @input=${(event: Event) => {
              const input = event.currentTarget;
              if (input instanceof HTMLInputElement) {
                model.updateDraft({...draft, backend: {...draft.backend, port: input.valueAsNumber}});
              }
            }}>
            ${fieldHint(validationIssue, 'backend.port')}
          </label>
          ${textField('backend.basePath', 'Public frontend base path', draft.backend.basePath, next => {
            model.updateDraft({...draft, backend: {...draft.backend, basePath: next}});
          }, '/smithproxy-gui')}
        </div>
      </fieldset>
      <fieldset class="gui-config-section" ?disabled=${model.busy}><legend>Frontend assets</legend>
        <div class="gui-config-fields">
          <label class="gui-config-toggle"><input type="checkbox" data-field="frontend"
            .checked=${draft.frontend !== undefined}
            @change=${(event: Event) => {
              const input = event.currentTarget;
              if (!(input instanceof HTMLInputElement)) return;
              model.updateDraft(toggleSection(draft, 'frontend', input.checked));
            }}><span>Override the packaged frontend asset directory</span></label>
          ${draft.frontend ? textField(
            'frontend.assetRoot', 'Frontend asset root', draft.frontend.assetRoot,
            next => model.updateDraft({...draft, frontend: {assetRoot: next}}),
            '/usr/share/smithproxy-gui',
          ) : html`<p>The executable's packaged frontend assets are used.</p>`}
        </div>
      </fieldset>
      <fieldset class="gui-config-section" ?disabled=${model.busy}><legend>Smithproxy core connection</legend>
        <div class="gui-config-fields">
          <label class="gui-config-toggle"><input type="checkbox" data-field="smithproxy"
            .checked=${draft.smithproxy !== undefined}
            @change=${(event: Event) => {
              const input = event.currentTarget;
              if (!(input instanceof HTMLInputElement)) return;
              model.updateDraft(toggleSection(draft, 'smithproxy', input.checked));
            }}><span>Enable authenticated Smithproxy management and configuration access</span></label>
          ${draft.smithproxy ? html`
            <label class="gui-config-toggle"><input type="checkbox" data-field="smithproxy.credentialEnabled"
              .checked=${draft.smithproxy.credentialEnabled}
              @change=${(event: Event) => {
                const input = event.currentTarget;
                if (input instanceof HTMLInputElement) model.updateDraft({
                  ...draft, smithproxy: {...draft.smithproxy!, credentialEnabled: input.checked},
                });
              }}><span>Expose the rotating GUI management credential</span></label>
            ${textField('smithproxy.apiUrl', 'Smithproxy API URL', draft.smithproxy.apiUrl, next => {
              model.updateDraft({...draft, smithproxy: {...draft.smithproxy!, apiUrl: next}});
            }, 'https://127.0.0.1:55555')}
            ${textField('smithproxy.caCert', 'Smithproxy API CA certificate', draft.smithproxy.caCert, next => {
              model.updateDraft({...draft, smithproxy: {...draft.smithproxy!, caCert: next}});
            }, '/run/smithproxy-gui/api-ca.pem')}
            ${textField('smithproxy.apiTokenFile', 'Current GUI API credential file', draft.smithproxy.apiTokenFile, next => {
              model.updateDraft({...draft, smithproxy: {...draft.smithproxy!, apiTokenFile: next}});
            }, '/run/smithproxy/gui-api.key')}
            ${textField(
              'smithproxy.previousApiTokenFile', 'Previous GUI API credential file',
              draft.smithproxy.previousApiTokenFile, next => {
                model.updateDraft({...draft, smithproxy: {...draft.smithproxy!, previousApiTokenFile: next}});
              }, '/run/smithproxy/gui-api.previous.key',
            )}
            ${secondsField(
              'smithproxy.bootstrapFreshnessSeconds', 'Accepted launcher seed age (seconds)',
              draft.smithproxy.bootstrapFreshnessSeconds, next => model.updateDraft({
                ...draft, smithproxy: {...draft.smithproxy!, bootstrapFreshnessSeconds: next},
              }),
            )}
            ${secondsField(
              'smithproxy.rotationSeconds', 'Credential rotation interval (seconds)',
              draft.smithproxy.rotationSeconds, next => model.updateDraft({
                ...draft, smithproxy: {...draft.smithproxy!, rotationSeconds: next},
              }),
            )}
            ${secondsField(
              'smithproxy.overlapSeconds', 'Previous credential overlap (seconds)',
              draft.smithproxy.overlapSeconds, next => model.updateDraft({
                ...draft, smithproxy: {...draft.smithproxy!, overlapSeconds: next},
              }),
            )}
            ${textField('smithproxy.cliSocket', 'CLI broker Unix socket', draft.smithproxy.cliSocket, next => {
              model.updateDraft({...draft, smithproxy: {...draft.smithproxy!, cliSocket: next}});
            }, '/run/smithproxy-cli.sock')}
            <p class="metric-note">Smithproxy Core owns credential generation and rotation. The GUI
              only rereads the protected current and previous files during the bounded overlap.</p>
          ` : html`<p>After restart this GUI will not connect to Smithproxy core.</p>`}
        </div>
      </fieldset>
      <fieldset class="gui-config-section" ?disabled=${model.busy}><legend>Browser gateway</legend>
        <div class="gui-config-fields">
          <label class="gui-config-toggle"><input type="checkbox" data-field="gateway"
            aria-invalid=${gatewayRequired && !draft.gateway ? 'true' : 'false'}
            aria-describedby=${gatewayRequired && !draft.gateway ? 'gui-configuration-error' : nothing}
            .checked=${draft.gateway !== undefined}
            @change=${(event: Event) => {
              const input = event.currentTarget;
              if (!(input instanceof HTMLInputElement)) return;
              model.updateDraft(toggleSection(draft, 'gateway', input.checked));
            }}><span>Require a trusted frontend gateway for browser access</span>
            ${!draft.gateway ? fieldHint(validationIssue, 'gateway.enabled') : nothing}
          </label>
          ${draft.gateway ? html`
            <label class="gui-config-toggle"><input type="checkbox" data-field="gateway.credentialEnabled"
              aria-invalid=${gatewayRequired ? 'true' : 'false'}
              aria-describedby=${gatewayRequired ? 'gui-configuration-error' : nothing}
              .checked=${draft.gateway.credentialEnabled}
              @change=${(event: Event) => {
                const input = event.currentTarget;
                if (input instanceof HTMLInputElement) model.updateDraft({
                  ...draft, gateway: {...draft.gateway!, credentialEnabled: input.checked},
                });
              }}><span>Expose the rotating browser gateway credential</span>
              ${fieldHint(validationIssue, 'gateway.enabled')}
            </label>
            ${textField('gateway.secretFile', 'Gateway credential file', draft.gateway.secretFile, next => {
              model.updateDraft({...draft, gateway: {...draft.gateway!, secretFile: next}});
            }, '/run/smithproxy/gui-gateway.key')}
            ${textField(
              'gateway.previousSecretFile', 'Previous gateway credential file',
              draft.gateway.previousSecretFile, next => {
                model.updateDraft({...draft, gateway: {...draft.gateway!, previousSecretFile: next}});
              }, '/run/smithproxy/gui-gateway.previous.key',
            )}
            ${secondsField(
              'gateway.bootstrapFreshnessSeconds', 'Launcher seed freshness (seconds)',
              draft.gateway.bootstrapFreshnessSeconds, next => model.updateDraft({
                ...draft, gateway: {...draft.gateway!, bootstrapFreshnessSeconds: next},
              }),
            )}
            ${secondsField(
              'gateway.rotationSeconds', 'Credential rotation interval (seconds)',
              draft.gateway.rotationSeconds, next => model.updateDraft({
                ...draft, gateway: {...draft.gateway!, rotationSeconds: next},
              }),
            )}
            ${secondsField(
              'gateway.overlapSeconds', 'Previous credential overlap (seconds)',
              draft.gateway.overlapSeconds, next => model.updateDraft({
                ...draft, gateway: {...draft.gateway!, overlapSeconds: next},
              }),
            )}
          ` : nothing}
          ${gatewayRequired ? html`
            <p><button class="secondary" type="button" data-target="backend.bindAddress" @click=${focusEditorField}>
              Edit bind address (${draft.backend.bindAddress})
            </button></p>
          ` : nothing}
          ${!draft.gateway && !gatewayRequired ? html`
            <p>Direct standalone browser authentication requires a loopback address.</p>
          ` : nothing}
        </div>
      </fieldset>
    </div>
    <p class="metric-note">Only credential paths are saved. Credential values stay on the server.</p>
    ${model.value?.state === 'ready' ? renderChanges(changes, Boolean(model.error)) : nothing}
    ${validationIssue ? html`
      <div class="gui-validation">
        <span id="gui-configuration-error" role="alert">${validationIssue.message}</span>
        <button class="secondary" type="button" @click=${focusEditorField}>Go to field</button>
      </div>
    ` : nothing}
    <div class="archive-actions">
      <button class="primary" type="button" ?disabled=${Boolean(validationIssue) || !changes.length || model.busy || !model.canPublish}
        @click=${model.save}>${model.busy ? 'Publishing…' : publishLabel}</button>
      <button class="secondary" type="button" ?disabled=${model.busy}
        @click=${() => model.updateDraft(undefined)}>Cancel</button>
    </div>
    ${typeof model.error === 'object' ? html`
      <div class="metrics-message danger" role="alert">
        GUI startup configuration changed concurrently. Current state was reloaded.
        ${changes.length ? 'Please review your pending values before publishing again.'
          : 'Your values already match the saved settings.'}
      </div>
    ` : nothing}
  `;
}

function listenerEndpoint(backend: NonNullable<GuiConfiguration['backend']>) {
  const {bindAddress, port, basePath} = backend;
  return `${bindAddress}:${port}${basePath}`;
}

function credentialStatus(configured: boolean, loaded: boolean) {
  if (loaded) return html`<span class="runtime-state success">● Loaded</span>`;
  if (configured) return html`<span class="runtime-state warning">● Configured, not loaded</span>`;
  return 'Disabled';
}

function startupStatus({busy, value}: GuiConfigurationViewModel) {
  if (busy) return 'Loading';
  if (!value) return 'Unavailable';
  if (value.state === 'absent') {
    return value.restartRequired ? 'Removal pending restart' : 'Not configured';
  }
  return value.restartRequired ? 'Restart pending' : 'Active';
}

function renderSummary(model: GuiConfigurationViewModel) {
  const value = model.value;
  if (!value) {
    return html`<div class="archive-actions">
      <button class="secondary" type="button" ?disabled=${model.busy}
        @click=${model.refresh}>Refresh</button>
    </div>`;
  }

  const {activeRuntime, smithproxy, gateway} = value;
  const running = value.activeBackend && listenerEndpoint(value.activeBackend);
  const saved = value.backend && listenerEndpoint(value.backend);
  const apiOverlap = activeRuntime && (activeRuntime.smithproxyApiCredentialConfigured ||
    activeRuntime.previousSmithproxyApiCredentialLoaded);
  const gatewayOverlap = activeRuntime && (activeRuntime.browserGatewayCredentialConfigured ||
    activeRuntime.previousBrowserGatewayCredentialLoaded);
  const hasSettings = value.state === 'ready';

  // A listener can match even when a different startup setting requires a restart.
  // Only runtime telemetry tells us which credentials the process actually loaded.
  return html`
    ${value.restartRequired ? html`
      <p class="metric-note">${hasSettings
        ? 'Restart the GUI service to apply the saved settings.'
        : 'Restart the GUI service to finish removing the saved settings.'}</p>
    ` : nothing}
    ${running || saved || smithproxy || activeRuntime ? html`
      <dl>
        ${running ? html`
          <dt>${running === saved ? 'Running and saved listener' : 'Running listener'}</dt><dd>${running}</dd>
        ` : nothing}
        ${saved && saved !== running ? html`
          <dt>Saved startup listener</dt><dd>${saved}
            ${running ? html` <span class="runtime-state warning">● differs from running</span>` : nothing}</dd>
        ` : nothing}
        ${smithproxy?.apiUrl ? html`<dt>Saved Smithproxy API</dt><dd>${smithproxy.apiUrl}</dd>` : nothing}
        ${activeRuntime ? html`
          <dt>Management credential</dt><dd>${credentialStatus(
            activeRuntime.smithproxyApiCredentialConfigured, activeRuntime.smithproxyApiCredentialLoaded,
          )}</dd>
          <dt>CLI console</dt><dd>${activeRuntime.cliBrokerConfigured ? 'Configured' : 'Disabled'}</dd>
          <dt>Browser gateway</dt><dd>${credentialStatus(
            activeRuntime.browserGatewayCredentialConfigured, activeRuntime.browserGatewayCredentialLoaded,
          )}</dd>
        ` : nothing}
      </dl>
    ` : nothing}
    ${hasSettings || apiOverlap || gatewayOverlap ? html`
      <details class="diagnostic-section">
        <summary>Technical configuration details</summary>
        <dl>
          ${hasSettings ? html`
            <dt>Configuration schema</dt><dd>${value.schemaVersion}</dd>
            <dt>Frontend assets</dt><dd>${value.frontend?.assetRoot ?? 'Packaged default'}</dd>
          ` : nothing}
          ${smithproxy ? html`
            <dt>Smithproxy API CA certificate</dt><dd>${smithproxy.caCert || 'System trust store'}</dd>
            <dt>Saved API credential reference</dt><dd>${smithproxy.apiTokenFile || 'Not configured'}</dd>
            <dt>Saved CLI broker</dt><dd>${smithproxy.cliSocket || 'Disabled'}</dd>
          ` : nothing}
          ${gateway ? html`
            <dt>Saved browser gateway</dt><dd>${gateway.secretFile}</dd>
            <dt>Saved previous gateway credential</dt><dd>${gateway.previousSecretFile || 'Not configured'}</dd>
          ` : nothing}
          ${apiOverlap ? html`
            <dt>Previous API credential</dt><dd>${activeRuntime.previousSmithproxyApiCredentialLoaded
              ? 'Loaded for rotation overlap' : 'No overlap credential loaded'}</dd>
          ` : nothing}
          ${gatewayOverlap ? html`
            <dt>Previous gateway credential</dt><dd>${activeRuntime.previousBrowserGatewayCredentialLoaded
              ? 'Loaded for rotation overlap' : 'No overlap credential loaded'}</dd>
          ` : nothing}
        </dl>
      </details>
    ` : nothing}
    <div class="archive-actions">
      <button class="primary" type="button" ?disabled=${model.busy || !model.canPublish}
        data-gui-focus="edit" @click=${model.edit}>${value.state === 'ready'
          ? 'Edit GUI startup settings' : 'Configure GUI service'}</button>
      <button class="secondary" type="button" ?disabled=${model.busy}
        @click=${model.refresh}>Refresh</button>
    </div>
  `;
}

export function renderGuiConfigurationCard(model: GuiConfigurationViewModel) {
  const value = model.value;
  const draft = model.draft;
  const validationIssue = draft ? guiBootstrapConfigurationIssue(draft) : undefined;
  const textField: TextField = (field, label, current, update, placeholder = '') => html`
    <label><span>${label}</span><input type="text" maxlength="4096" data-field=${field}
      aria-invalid=${validationIssue?.field === field ? 'true' : 'false'}
      aria-describedby=${validationIssue?.field === field ? 'gui-configuration-error' : nothing}
      .value=${current} placeholder=${placeholder}
      @input=${(event: Event) => {
        const input = event.currentTarget;
        if (input instanceof HTMLInputElement) update(input.value);
      }}>
      ${fieldHint(validationIssue, field)}
    </label>`;
  const secondsField: SecondsField = (field, label, current, update) => html`
    <label><span>${label}</span><input type="number" min="1" max="31536000" data-field=${field}
      aria-invalid=${validationIssue?.field === field ? 'true' : 'false'}
      aria-describedby=${validationIssue?.field === field ? 'gui-configuration-error' : nothing}
      .value=${Number.isNaN(current) ? '' : String(current)} @input=${(event: Event) => {
        const input = event.currentTarget;
        if (input instanceof HTMLInputElement) update(input.valueAsNumber);
      }}>
      ${fieldHint(validationIssue, field)}
    </label>`;

  return html`<article class="domain-card job-card" data-system-section="gui-service">
    <header>
      <div>
        <h3>Startup settings</h3>
        ${draft ? html`<p>Published changes take effect after a controlled restart.</p>` : nothing}
      </div>
      ${draft ? nothing : html`
        <span tabindex="-1" data-gui-focus="status" class="runtime-state ${!model.busy && value?.state === 'ready' && !value.restartRequired
          ? 'success' : 'warning'}">● ${startupStatus(model)}</span>
      `}
    </header>
    ${draft
      ? renderEditor(model, draft, textField, secondsField, validationIssue)
      : renderSummary(model)}
    ${typeof model.error === 'string' ? html`<div class="metrics-message danger" role="alert">${model.error}</div>` : nothing}
  </article>`;
}
