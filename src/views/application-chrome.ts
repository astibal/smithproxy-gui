import {html, nothing, type TemplateResult} from 'lit';

type StatusTone = 'success' | 'warning' | 'danger' | 'muted';

export interface ApplicationHeaderViewModel {
  title: string;
  description: string;
  liveConfiguration: boolean;
  configurationCached: boolean;
  runningUnsaved: boolean;
  draftChangeCount: number;
  reviewingDraft: boolean;
  editorOpen: boolean;
  revisionDrift: boolean;
  saveAvailable: boolean;
  savingConfiguration: boolean;
  committingDraft: boolean;
  guiRestartPending: boolean;
  guiEdits: boolean;
  configReadAvailable: boolean;
  configError: string | undefined;
  externalConfigNotice: boolean;
  refreshInFlight: boolean;
  savingDraft: boolean;
  searchQuery: string;
  signedIn: boolean;
  administrator: string | null | undefined;
  reviewDraft(): void;
  saveRunningConfiguration(): void;
  openGuiService(): void;
  refreshConfiguration(): void;
  updateSearch(query: string): void;
  signOut(): void;
}

export interface StatusBarViewModel {
  saveError: string | undefined;
  runningUnsaved: boolean;
  managementTone: StatusTone;
  managementLabel: string;
  smithproxyTone: StatusTone;
  smithproxyLabel: string;
  smithproxyTitle: string;
  alertVisible: boolean;
  alertTone: StatusTone;
  alertTitle: string;
  alertLabel: string;
  freshnessVisible: boolean;
  freshnessTone: StatusTone;
  freshnessTitle: string;
  freshnessLabel: string;
  eventVisible: boolean;
  eventTone: StatusTone;
  eventTitle: string;
  eventLabel: string;
  operationVisible: boolean;
  operationTone: StatusTone;
  operationTitle: string;
  operationLabel: string;
  draftChangeCount: number;
  reviewingDraft: boolean;
  unmappedConfigurationCount: number;
  configurationTitle: string;
  configurationLabel: string;
  configurationAccess: {
    visible: boolean;
    tone: StatusTone;
    title: string;
    label: string;
  };
  openStartupConfiguration(): void;
  openAlerts(): void;
  openConnectivity(): void;
  openOperations(): void;
  openEventDelivery(): void;
  openDraft(): void;
  openConfigurationCoverage(): void;
  openManagementDiagnostics(): void;
}

/** Renders application-wide controls without owning configuration workflow state. */
export function renderApplicationHeader(model: ApplicationHeaderViewModel): TemplateResult {
  const guiPending = model.guiEdits || model.guiRestartPending;
  let guiStatus = 'GUI restart pending';
  if (model.guiEdits) guiStatus = model.guiRestartPending ? 'GUI edits · restart pending' : 'Unsaved GUI edits';
  return html`<header class="topbar">
    <h1>${model.title}</h1>
    <p>${model.description}</p>
    ${model.liveConfiguration ? html`
      <div class="config-workflow" role="group" aria-label="Configuration changes">
        ${!model.runningUnsaved && !model.draftChangeCount && !guiPending ? html`
          <span class="config-saved">${model.configurationCached ? 'Cached configuration' : 'Running configuration saved'}</span>
          <span class="config-saved compact">${model.configurationCached ? 'Cached' : 'Saved'}</span>
        ` : nothing}
        ${model.draftChangeCount > 0 && !model.reviewingDraft ? html`
          <button class="primary" type="button"
            ?disabled=${model.editorOpen}
            title=${model.revisionDrift
              ? 'The running configuration changed after this draft was opened. Review the conflict.'
              : 'Review and commit pending changes to the running configuration.'}
            @click=${() => model.reviewDraft()}>
            ${model.revisionDrift ? 'Resolve draft' : 'Review draft'} · ${model.draftChangeCount}
          </button>
        ` : nothing}
        ${model.runningUnsaved ? html`
          <button class="primary save-required" type="button"
            ?disabled=${!model.saveAvailable || model.savingConfiguration || model.committingDraft}
            title=${model.saveAvailable
              ? model.draftChangeCount > 0
                ? 'Save the current running revision. Pending draft changes are not included.'
                : 'Persist the current running revision as the startup configuration.'
              : 'Saving startup configuration is unavailable with the connected Smithproxy version.'}
            @click=${() => model.saveRunningConfiguration()}>
            ${model.savingConfiguration ? 'Saving startup…' : 'Save startup'}
          </button>
        ` : nothing}
        ${guiPending ? html`
          <button class="secondary restart-required" type="button"
            title=${model.guiEdits
              ? 'Return to unpublished GUI service settings.'
              : 'Saved GUI service settings require a controlled restart to become active.'}
            @click=${() => model.openGuiService()}>
            ${guiStatus}
          </button>
        ` : nothing}
      </div>
    ` : nothing}
    ${model.configReadAvailable && model.draftChangeCount === 0 ? html`
      <button class="config-refresh ${model.configError ? 'danger' : ''} ${
        model.externalConfigNotice ? 'drift' : ''}" type="button"
        aria-label=${model.externalConfigNotice
          ? 'Reload externally changed configuration'
          : 'Refresh configuration'}
        title=${model.editorOpen
          ? 'Close the active editor before refreshing configuration.'
          : model.externalConfigNotice
            ? 'The running configuration changed. Reload the current snapshot.'
            : model.configError ?? 'Reload the authenticated Smithproxy configuration snapshot.'}
        ?disabled=${model.refreshInFlight || model.editorOpen || model.savingDraft || model.committingDraft}
        @click=${() => model.refreshConfiguration()}>
        ${model.refreshInFlight ? '…' : '↻'}
      </button>
    ` : nothing}
    <div class="header-tools">
      <input class="search" type="search" aria-label="Search" maxlength="128"
        placeholder="Search configuration" .value=${model.searchQuery}
        @input=${(event: InputEvent) => {
          const input = event.currentTarget;
          if (!(input instanceof HTMLInputElement)) return;
          if (!input.value.trim() && !event.isComposing) input.value = '';
          model.updateSearch(input.value);
        }}>
      ${model.signedIn ? html`
        <button class="secondary" type="button" aria-label="Sign out"
          title=${model.administrator ? `Signed in as ${model.administrator}` : 'End administrator session'}
          @click=${() => model.signOut()}>
          ${model.administrator ? html`<small dir="auto">${model.administrator}</small>` : nothing}
          Sign out
        </button>
      ` : nothing}
    </div>
  </header>`;
}

/** Renders the compact global status strip; destinations remain application-owned. */
export function renderStatusBar(model: StatusBarViewModel): TemplateResult {
  const draftLabel = `Draft: ${model.draftChangeCount} ${model.draftChangeCount === 1 ? 'change' : 'changes'}`;
  return html`<footer class="statusbar" aria-label="System status" tabindex="0"
    aria-description="Scroll down for additional statuses when the list exceeds two rows.">
    ${model.saveError ? html`
      <span role="alert">
        <button class="status-action system-state danger" type="button" title=${model.saveError}
          @click=${() => model.openStartupConfiguration()}>
          ● Startup save: Review details
        </button>
      </span>
    ` : model.runningUnsaved ? html`
      <button class="status-action system-state warning" type="button"
        title="Running configuration differs from the last explicit Smithproxy save"
        @click=${() => model.openStartupConfiguration()}>
        ● Running config: Unsaved
      </button>
    ` : nothing}
    <span class="system-state ${model.managementTone}">
      ● Management: ${model.managementLabel}
    </span>
    <span class="system-state ${model.smithproxyTone}" title=${model.smithproxyTitle} aria-live="polite">
      ● Smithproxy: ${model.smithproxyLabel}
    </span>
    ${model.alertVisible ? html`
      <button class="status-action system-state ${model.alertTone}" type="button"
        title=${model.alertTitle} aria-live="polite" @click=${() => model.openAlerts()}>
        ● Alerts: ${model.alertLabel}
      </button>
    ` : nothing}
    ${model.freshnessVisible ? html`
      <button class="status-action system-state ${model.freshnessTone}" type="button"
        title=${model.freshnessTitle} @click=${() => model.openConnectivity()}>
        ● Freshness: ${model.freshnessLabel}
      </button>
    ` : nothing}
    ${model.eventVisible ? html`
      <button class="status-action system-state ${model.eventTone}" type="button"
        title=${model.eventTitle} @click=${() => model.openEventDelivery()}>
        ● Events: ${model.eventLabel}
      </button>
    ` : nothing}
    ${model.operationVisible ? html`
      <button class="status-action system-state ${model.operationTone}" type="button"
        title=${model.operationTitle} @click=${() => model.openOperations()}>
        ● Operations: ${model.operationLabel}
      </button>
    ` : nothing}
    ${model.draftChangeCount === 0 ? nothing : model.reviewingDraft ? html`
      <span class="draft">${draftLabel}</span>
    ` : html`
      <button class="status-action draft" type="button"
        title="Open pending configuration changes" @click=${() => model.openDraft()}>
        ${draftLabel}
      </button>
    `}
    ${model.unmappedConfigurationCount > 0 ? html`
      <button class="status-action system-state danger" type="button"
        title="Open configuration fields that this GUI version cannot safely edit"
        aria-label=${`Configuration coverage: ${model.unmappedConfigurationCount} unsupported`}
        @click=${() => model.openConfigurationCoverage()}>
        ● Config coverage: ${model.unmappedConfigurationCount} unsupported
      </button>
    ` : nothing}
    <span title=${model.configurationTitle}>
      Config: ${model.configurationLabel}
    </span>
    ${model.configurationAccess.visible ? html`
      <button class="status-action system-state ${model.configurationAccess.tone}" type="button"
        title=${model.configurationAccess.title}
        @click=${() => model.openManagementDiagnostics()}>
        ● Configuration access: ${model.configurationAccess.label}
      </button>
    ` : nothing}
  </footer>`;
}
