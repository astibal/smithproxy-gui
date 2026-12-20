import {html, nothing, type TemplateResult} from 'lit';
import type {ConfigScalar, SystemSettings} from '../api/models';
import {listenerSettings} from './listener-settings';

interface ListenerView {
  settings: SystemSettings | null;
  scalar: <T extends ConfigScalar>(path: string, fallback: T) => T;
  pending: TemplateResult | typeof nothing;
  edit(anchor: HTMLElement): void;
}

// Compare each effective value with its own live setting. Other changes in
// the system drawer must not mark unrelated listener rows as pending.
export function renderNetworkListeners({settings, scalar, pending, edit}: ListenerView) {
  if (!settings) {
    return html`
      <section class="monitor-panel" aria-label="Configured network listeners">
        <div class="runtime-heading">
          <div><h3>Configured listeners</h3><p>Ports, workers, and ingress acceptance</p></div>
          <span class="runtime-state warning">● Unavailable</span>
        </div>
        <div class="metrics-message" role="status">
          Listener configuration requires authenticated configuration API access.
        </div>
      </section>`;
  }
  const listeners = Object.values(listenerSettings(settings, scalar));
  const ingress = (name: string, path: string, live: boolean, security: string, changed = false) => {
    const enabled = scalar(path, live);
    return {name, enabled, security, pending: enabled !== live || changed};
  };
  const localProtection = scalar(
    'extended_local_destination_protection', settings.extendedLocalDestinationProtection,
  );
  const socksAuth = scalar('socks.proxy_authorization', settings.auxiliary.socksProxyAuthorization);
  const connectAuth = scalar('http_connect.proxy_authorization', settings.auxiliary.httpConnectProxyAuthorization);
  const loopback = scalar('http_api.loopback_only', settings.httpApi.loopbackOnly);
  const modes = [
    ingress('TPROXY', 'accept_tproxy', settings.acceptTproxy,
      localProtection ? 'Local destinations protected' : 'Local destinations allowed',
      localProtection !== settings.extendedLocalDestinationProtection),
    ingress('REDIRECT', 'accept_redirect', settings.acceptRedirect, 'Transparent interception'),
    ingress('SOCKS', 'accept_socks', settings.acceptSocks,
      socksAuth ? 'Authentication required' : 'Anonymous access',
      socksAuth !== settings.auxiliary.socksProxyAuthorization),
    ingress('HTTP CONNECT', 'accept_http_connect', settings.acceptHttpConnect,
      connectAuth ? 'Authentication required' : 'Anonymous access',
      connectAuth !== settings.auxiliary.httpConnectProxyAuthorization),
    ingress('Management API', 'accept_api', settings.acceptApi,
      loopback ? 'Loopback only' : 'Remote access allowed', loopback !== settings.httpApi.loopbackOnly),
  ];
  return html`
    <section class="monitor-panel" aria-label="Configured network listeners">
      <div class="runtime-heading">
        <h3>Configured listeners</h3>
        <div class="preflight-actions">
          <button class="secondary" type="button"
            @click=${(event: MouseEvent) => edit(event.currentTarget as HTMLElement)}>Edit listener configuration</button>
        </div>
      </div>
      <div class="table network-config-table" tabindex="0">
        <table class="listener-table" aria-label="Configured listener ports and workers">
          <thead><tr><th>Listener</th><th>Port</th><th>Workers</th></tr></thead>
          <tbody>${listeners.map(listener => html`<tr>
            <td class="listener-name">${listener.name} ${listener.pending ? pending : nothing}</td>
            <td>${listener.port}</td><td>${listener.workers}</td>
          </tr>`)}</tbody>
        </table>
      </div>
      <div class="table network-config-table" tabindex="0">
        <table class="listener-table" aria-label="Configured ingress modes">
          <thead><tr><th>Ingress mode</th><th>State</th><th>Security posture</th></tr></thead>
          <tbody>${modes.map(mode => html`<tr>
            <td class="listener-name">${mode.name} ${mode.pending ? pending : nothing}</td>
            <td><span class="status ${mode.enabled ? '' : 'disabled'}">${mode.enabled ? 'Enabled' : 'Disabled'}</span></td>
            <td>${mode.security}</td>
          </tr>`)}</tbody>
        </table>
      </div>
    </section>`;
}
