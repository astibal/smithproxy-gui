import {html, nothing, type TemplateResult} from 'lit';
import type {ConfigScalar, SystemSettings} from '../api/models';
import type {SettingsGroup} from '../app/navigation';

interface SystemSettingsViewModel {
  settings: SystemSettings;
  setting: <T extends ConfigScalar>(path: string, fallback: T) => T;
  settingStrings: (path: string, fallback: ReadonlyArray<string>) => ReadonlyArray<string>;
  pendingGroups: ReadonlySet<SettingsGroup>;
  apiKeyCount: number;
  certificatePasswordConfigured: boolean;
  webRatingKeyConfigured: boolean;
  pendingBadge: unknown;
  openSection: (section: SettingsGroup, anchor: HTMLElement) => void;
}

/**
 * Presents the current system settings as task-oriented summaries. Editing
 * remains owned by the application drawer; this view only selects its section.
 */
export function renderSystemSettingsView(model: SystemSettingsViewModel): TemplateResult {
  const {settings, setting, settingStrings, pendingBadge, openSection} = model;
  const badge = (...groups: SettingsGroup[]) =>
    groups.some(group => model.pendingGroups.has(group)) ? pendingBadge : nothing;
  const draftNotice = html`<p class="scope-note" role="status">Draft values · not applied yet</p>`;
  const syslogServer = setting('syslog_server', settings.logging.syslogServer);
  const workers = (value: number) => value === -1 ? 'Disabled' : String(value);
  const proxyRow = (name: string, enabled: boolean, requiresAuth: boolean) => {
    const anonymous = enabled && !requiresAuth;
    const access = requiresAuth ? 'Authentication required' : 'Anonymous access';
    return html`<dt>${name}</dt><dd class=${anonymous ? 'system-state danger' : ''}>${enabled ? access : 'Disabled'}</dd>`;
  };
  const open = (section: SettingsGroup) => (event: Event) => {
    openSection(section, event.currentTarget as HTMLElement);
  };

  return html`
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Traffic admission ${badge('traffic')}</h3><p>Configured listener and failure policy</p></div>
        <button class="secondary" type="button" @click=${open('traffic')}>Open traffic settings</button>
      </header>
      <dl>
        <dt>TPROXY / REDIRECT</dt><dd>${setting('accept_tproxy', settings.acceptTproxy) ? 'On' : 'Off'} / ${setting('accept_redirect', settings.acceptRedirect) ? 'On' : 'Off'}</dd>
        ${proxyRow('SOCKS', setting('accept_socks', settings.acceptSocks),
          setting('socks.proxy_authorization', settings.auxiliary.socksProxyAuthorization))}
        ${proxyRow('HTTP CONNECT', setting('accept_http_connect', settings.acceptHttpConnect),
          setting('http_connect.proxy_authorization', settings.auxiliary.httpConnectProxyAuthorization))}
        <dt>Local destinations</dt><dd>${setting('extended_local_destination_protection', settings.extendedLocalDestinationProtection) ? 'Protected' : 'Allowed'}</dd>
        <dt>Policy failure</dt><dd>${setting('policy_fail_open', settings.policyFailOpen) ? 'Fail open' : 'Fail closed'}</dd>
        <dt>Access request failure</dt><dd>${setting('policy_access_request_fail_open', settings.accessRequestFailOpen) ? 'Fail open' : 'Fail closed'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Worker pools ${badge('workers', 'tuning')}</h3><p>Configured runtime concurrency and capacity</p></div>
        <div class="preflight-actions">
          <button class="secondary" type="button" @click=${open('workers')}>Open worker settings</button>
          <button class="secondary" type="button" @click=${open('tuning')}>Open tuning settings</button>
        </div>
      </header>
      <dl>
        <dt>Plaintext / TLS</dt><dd>${workers(setting('plaintext_workers', settings.workers.plaintext))} / ${workers(setting('ssl_workers', settings.workers.tls))}</dd>
        <dt>UDP / DTLS / QUIC</dt><dd>${workers(setting('udp_workers', settings.workers.udp))} / ${workers(setting('dtls_workers', settings.workers.dtls))} / ${workers(setting('quic_workers', settings.workers.quic))}</dd>
        <dt>SOCKS / CONNECT</dt><dd>${workers(setting('socks_workers', settings.workers.socks))} / ${workers(setting('http_connect_workers', settings.workers.httpConnect))}</dd>
        <dt>TLS autodetect</dt><dd>${setting('ssl_autodetect', settings.tlsAutodetect) ? 'Enabled' : 'Disabled'}</dd>
        <dt>Kernel TLS</dt><dd>${setting('ssl_use_ktls', settings.kernelTls) ? 'Requested' : 'Disabled'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Listener endpoints ${badge('listeners')}</h3><p>Configured local service ports</p></div>
        <button class="secondary" type="button" @click=${open('listeners')}>Open listener settings</button>
      </header>
      <dl>
        <dt>Plaintext / TLS</dt><dd>${setting('plaintext_port', settings.ports.plaintext)} / ${setting('ssl_port', settings.ports.tls)}</dd>
        <dt>UDP / QUIC</dt><dd>${setting('udp_port', settings.ports.udp)} / ${setting('quic_port', settings.ports.quic)}</dd>
        <dt>HTTP CONNECT</dt><dd>${setting('http_connect_port', settings.ports.httpConnect)}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Logging and payloads ${badge('logging')}</h3><p>Output destinations and log level</p></div>
        <button class="secondary" type="button" @click=${open('logging')}>Open logging settings</button>
      </header>
      <dl>
        <dt>Log level / console</dt><dd>${setting('log_level', settings.logging.level)} / ${setting('log_console', settings.logging.console) ? 'On' : 'Off'}</dd>
        <dt>Log file</dt><dd><code>${setting('log_file', settings.logging.file) || 'Not configured'}</code></dd>
        <dt>Syslog</dt><dd>${syslogServer ? html`<code>${syslogServer}</code> · IPv${setting('syslog_family', settings.logging.syslogFamily)}` : 'Not configured'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Local administration ${badge('administration')}</h3><p>Command-line access and administrator identity</p></div>
        <button class="secondary" type="button" @click=${open('administration')}>Open administration settings</button>
      </header>
      <dl>
        <dt>SSH CLI</dt><dd>${setting('cli.ssh.enabled', settings.auxiliary.cliSshEnabled)
          ? html`<code>${setting('cli.ssh.address', settings.auxiliary.cliSshAddress)}:${setting('cli.ssh.port', settings.auxiliary.cliSshPort)}</code>`
          : 'Disabled'}</dd>
        <dt>SSH bind interface</dt><dd><code>${setting('cli.ssh.bind_interface', settings.auxiliary.cliSshBindInterface) || 'Not configured'}</code></dd>
        <dt>Administration group</dt><dd><code>${setting('admin.group', settings.auxiliary.adminGroup) || 'Not configured'}</code></dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Name resolution ${badge('resolution')}</h3><p>Resolver behavior used by proxy services</p></div>
        <button class="secondary" type="button" @click=${open('resolution')}>Open resolver settings</button>
      </header>
      <dl>
        <dt>SOCKS async DNS</dt><dd>${setting('socks.async_dns', settings.auxiliary.socksAsyncDns) ? 'Enabled' : 'Disabled'}</dd>
        <dt>SOCKS IP preference</dt><dd>${setting('socks.prefer_ipv6', settings.auxiliary.socksPreferIpv6) ? 'Prefer IPv6' : 'Default order'}</dd>
        <dt>Nameservers</dt><dd>${settingStrings('nameservers', settings.nameservers).join(', ') || 'System defaults'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Certificate resources ${badge('certificates')}</h3><p>Complete certificate locations and credentials</p></div>
        <button class="secondary" type="button" @click=${open('certificates')}>Open certificate settings</button>
      </header>
      <dl>
        <dt>Certificates</dt><dd><code>${setting('certs_path', settings.auxiliary.certificatesPath) || 'Not configured'}</code></dd>
        <dt>CA bundle file</dt><dd><code>${setting('ca_bundle_file', settings.auxiliary.caBundleFile) || 'Not configured'}</code></dd>
        <dt>CA password</dt><dd>${model.certificatePasswordConfigured ? 'Configured' : 'Not configured'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Supporting resources ${badge('assets')}</h3><p>Optional message and reputation data</p></div>
        <button class="secondary" type="button" @click=${open('assets')}>Open resource settings</button>
      </header>
      <dl>
        <dt>Message assets</dt><dd><code>${setting('messages_dir', settings.auxiliary.messagesDirectory) || 'Not configured'}</code></dd>
        <dt>Web rating key</dt><dd>${model.webRatingKeyConfigured ? 'Configured' : 'Not configured'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="administrators">
      <header><div><h3>Management access</h3><p>Listener exposure and authentication posture</p></div>
        <button class="secondary" type="button" @click=${open('management-api')}>Open access settings</button>
      </header>
      ${model.pendingGroups.has('management-api') ? draftNotice : nothing}
      <dl>
        <dt>Admission</dt><dd>${setting('accept_api', settings.acceptApi) ? 'Enabled' : 'Disabled'}</dd>
        <dt>API keys</dt><dd>${model.apiKeyCount} configured</dd>
        <dt>Allowed IPs</dt><dd>${settingStrings('http_api.allowed_ips', settings.httpApi.allowedIps).join(', ') || 'None'}</dd>
        <dt>Endpoint</dt><dd>Port ${setting('http_api.port', settings.httpApi.port)}</dd>
        <dt>Loopback only</dt><dd>${setting('http_api.loopback_only', settings.httpApi.loopbackOnly) ? 'Yes' : 'No'}</dd>
        <dt>Bind address</dt><dd><code>${setting('http_api.bind_address', settings.httpApi.bindAddress) || 'Default'}</code></dd>
        <dt>Bind interface</dt><dd><code>${setting('http_api.bind_interface', settings.httpApi.bindInterface) || 'Default'}</code></dd>
        <dt>API header access</dt><dd>${setting('http_api.allow_api_header', settings.httpApi.allowApiHeader) ? 'Allowed' : 'Blocked'}</dd>
        <dt>PAM login</dt><dd>${setting('http_api.pam_login', settings.httpApi.pamLogin) ? 'Enabled' : 'Disabled'}</dd>
      </dl>
    </article>
    <article class="domain-card integration-settings" data-system-section="integrations">
      <header><h3>Webhook integration</h3>
        <button class="secondary" type="button" @click=${open('webhook')}>Open webhook settings</button>
      </header>
      ${model.pendingGroups.has('webhook') ? draftNotice : nothing}
      <div class="summary-groups">
        <section>
          <h4>Delivery</h4>
          <dl>
            <dt>Webhook</dt><dd>${setting('webhook.enabled', settings.webhook.enabled) ? 'Enabled' : 'Disabled'}</dd>
            <dt>URL</dt><dd><code>${setting('webhook.url', settings.webhook.url) || 'Not configured'}</code></dd>
            <dt>Bind interface</dt><dd><code>${setting('webhook.bind_interface', settings.webhook.bindInterface) || 'Default'}</code></dd>
            <dt>Host identity</dt><dd><code>${setting('webhook.hostid', settings.webhook.hostId) || 'Not configured'}</code></dd>
            <dt>TLS verification</dt><dd>${setting('webhook.tls_verify', settings.webhook.tlsVerify) ? 'Required' : 'Disabled'}</dd>
            <dt>Delivery mode</dt><dd>${setting('webhook.synchronous_mode', settings.webhook.synchronousMode) ? 'Synchronous' : 'Asynchronous'}</dd>
          </dl>
        </section>
        <section>
          <h4>Sift</h4>
          <dl>
            <dt>Integration</dt><dd>${setting('webhook.sift', settings.webhook.siftEnabled) ? 'Enabled' : 'Disabled'}</dd>
            <dt>Endpoint</dt><dd><code>${setting('webhook.sift_url', settings.webhook.siftUrl) || 'Not configured'}</code></dd>
            <dt>Tenant</dt><dd><code>${setting('webhook.sift_tenant_id', settings.webhook.siftTenant) || 'Not configured'}</code></dd>
            <dt>Instance</dt><dd><code>${setting('webhook.sift_instance_id', settings.webhook.siftInstance) || 'Not configured'}</code></dd>
          </dl>
        </section>
      </div>
    </article>
  `;
}
