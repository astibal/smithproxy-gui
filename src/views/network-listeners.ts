import {html, nothing, type TemplateResult} from 'lit';
import type {ConfigScalar, SystemSettings} from '../api/models';
import {listenerSettings} from './listener-settings';

interface ListenerView {
  settings: SystemSettings | null;
  scalar: <T extends ConfigScalar>(path: string, fallback: T) => T;
  pending: TemplateResult | typeof nothing;
  edit(anchor: HTMLElement, group: 'listeners' | 'workers' | 'traffic'): void;
}

function previous(value: string | number, live: string | number) {
  return value === live ? nothing : html`<small class="listener-before">Was: ${live}</small>`;
}

function enabledLabel(enabled: boolean) {
  return enabled ? 'Enabled' : 'Disabled';
}

// Compare each effective value with its own live setting. Other changes in
// the system drawer must not mark unrelated listener rows as pending.
export function renderNetworkListeners({settings, scalar, pending, edit}: ListenerView) {
  if (!settings) {
    return html`
      <section class="monitor-panel network-listeners" aria-label="Configured network listeners">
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
  const ingress = (name: string, path: string, live: boolean, security: string, liveSecurity = security) => {
    const enabled = scalar(path, live);
    return {name, enabled, live, security, liveSecurity, pending: enabled !== live || security !== liveSecurity};
  };
  const protection = (value: boolean) => value ? 'Local destinations protected' : 'Local destinations allowed';
  const authentication = (value: boolean) => value ? 'Authentication required' : 'Anonymous access';
  const scope = (value: boolean) => value ? 'Loopback only' : 'Remote access allowed';
  const {socksProxyAuthorization, httpConnectProxyAuthorization} = settings.auxiliary;
  const {extendedLocalDestinationProtection: localProtection} = settings;
  const {loopbackOnly} = settings.httpApi;
  const modes = [
    ingress('TPROXY', 'accept_tproxy', settings.acceptTproxy,
      protection(scalar('extended_local_destination_protection', localProtection)), protection(localProtection)),
    ingress('REDIRECT', 'accept_redirect', settings.acceptRedirect, 'Transparent interception'),
    ingress('SOCKS', 'accept_socks', settings.acceptSocks,
      authentication(scalar('socks.proxy_authorization', socksProxyAuthorization)), authentication(socksProxyAuthorization)),
    ingress('HTTP CONNECT', 'accept_http_connect', settings.acceptHttpConnect,
      authentication(scalar('http_connect.proxy_authorization', httpConnectProxyAuthorization)),
      authentication(httpConnectProxyAuthorization)),
    ingress('Management API', 'accept_api', settings.acceptApi,
      scope(scalar('http_api.loopback_only', loopbackOnly)), scope(loopbackOnly)),
  ];
  return html`
    <section class="monitor-panel network-listeners" aria-label="Configured network listeners">
      <div class="runtime-heading">
        <h3>Configured listeners</h3>
        <div class="preflight-actions">
          <button class="secondary" type="button"
            @click=${(event: MouseEvent) => edit(event.currentTarget as HTMLElement, 'listeners')}>Edit ports</button>
          <button class="secondary" type="button"
            @click=${(event: MouseEvent) => edit(event.currentTarget as HTMLElement, 'workers')}>Edit workers</button>
          <button class="secondary" type="button"
            @click=${(event: MouseEvent) => edit(event.currentTarget as HTMLElement, 'traffic')}>Edit traffic admission</button>
        </div>
      </div>
      <div class="table network-config-table" tabindex="0">
        <table class="listener-table" aria-label="Configured listener ports and workers">
          <thead><tr><th>Listener</th><th>Port</th><th>Workers</th></tr></thead>
          <tbody>${listeners.map(listener => html`<tr>
            <td class="listener-name">${listener.name} ${listener.pending ? pending : nothing}</td>
            <td>${listener.port} ${previous(listener.port, listener.livePort)}</td>
            <td>${listener.workers} ${previous(listener.workers, listener.liveWorkers)}</td>
          </tr>`)}</tbody>
        </table>
      </div>
      <div class="table network-config-table" tabindex="0">
        <table class="listener-table" aria-label="Configured ingress modes">
          <thead><tr><th>Ingress mode</th><th>State</th><th>Security posture</th></tr></thead>
          <tbody>${modes.map(mode => html`<tr>
            <td class="listener-name">${mode.name} ${mode.pending ? pending : nothing}</td>
            <td>
              <span class="status ${mode.enabled ? '' : 'disabled'}">${enabledLabel(mode.enabled)}</span>
              ${previous(enabledLabel(mode.enabled), enabledLabel(mode.live))}
            </td>
            <td>${mode.security} ${previous(mode.security, mode.liveSecurity)}</td>
          </tr>`)}</tbody>
        </table>
      </div>
    </section>`;
}
