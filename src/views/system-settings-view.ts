import {html, type TemplateResult} from 'lit';
import type {ConfigScalar, SystemSettings} from '../api/models';
import type {SettingsGroup} from '../app/navigation';

interface SystemSettingsViewModel {
  settings: SystemSettings;
  setting: <T extends ConfigScalar>(path: string, fallback: T) => T;
  settingStrings: (path: string, fallback: ReadonlyArray<string>) => ReadonlyArray<string>;
  pendingBadge: unknown;
  openSection: (section: SettingsGroup, anchor: HTMLElement) => void;
}

/**
 * Presents the current system settings as task-oriented summaries. Editing
 * remains owned by the application drawer; this view only selects its section.
 */
export function renderSystemSettingsView(model: SystemSettingsViewModel): TemplateResult {
  const {settings, setting, settingStrings, pendingBadge, openSection} = model;
  const workers = (value: number) => value === -1 ? 'Disabled' : String(value);
  const open = (section: SettingsGroup) => (event: Event) => {
    openSection(section, event.currentTarget as HTMLElement);
  };

  return html`
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Traffic admission</h3><p>Configured listener and failure policy</p></div>
        <div class="preflight-actions">${pendingBadge}
          <button class="secondary" type="button" @click=${open('traffic')}>Open traffic settings</button>
        </div>
      </header>
      <dl>
        <dt>TPROXY / REDIRECT</dt><dd>${setting('accept_tproxy', settings.acceptTproxy) ? 'On' : 'Off'} / ${setting('accept_redirect', settings.acceptRedirect) ? 'On' : 'Off'}</dd>
        <dt>SOCKS / CONNECT</dt><dd>${setting('accept_socks', settings.acceptSocks) ? 'On' : 'Off'} / ${setting('accept_http_connect', settings.acceptHttpConnect) ? 'On' : 'Off'}</dd>
        <dt>Local destinations</dt><dd>${setting('extended_local_destination_protection', settings.extendedLocalDestinationProtection) ? 'Protected' : 'Allowed'}</dd>
        <dt>Proxy authentication</dt><dd class=${!setting('socks.proxy_authorization', settings.auxiliary.socksProxyAuthorization) ||
          !setting('http_connect.proxy_authorization', settings.auxiliary.httpConnectProxyAuthorization)
          ? 'system-state danger' : ''}>SOCKS ${setting('socks.proxy_authorization', settings.auxiliary.socksProxyAuthorization) ? 'required' : 'anonymous'} / CONNECT ${setting('http_connect.proxy_authorization', settings.auxiliary.httpConnectProxyAuthorization) ? 'required' : 'anonymous'}</dd>
        <dt>Policy failure</dt><dd>${setting('policy_fail_open', settings.policyFailOpen) ? 'Fail open' : 'Fail closed'}</dd>
        <dt>Access request failure</dt><dd>${setting('policy_access_request_fail_open', settings.accessRequestFailOpen) ? 'Fail open' : 'Fail closed'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Worker pools</h3><p>Configured runtime concurrency</p></div>
        <button class="secondary" type="button" @click=${open('workers')}>Open worker settings</button>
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
      <header><div><h3>Listener endpoints</h3><p>Configured local service ports</p></div>
        <button class="secondary" type="button" @click=${open('listeners')}>Open listener settings</button>
      </header>
      <dl>
        <dt>Plaintext / TLS</dt><dd>${setting('plaintext_port', settings.ports.plaintext)} / ${setting('ssl_port', settings.ports.tls)}</dd>
        <dt>UDP / QUIC</dt><dd>${setting('udp_port', settings.ports.udp)} / ${setting('quic_port', settings.ports.quic)}</dd>
        <dt>HTTP CONNECT</dt><dd>${setting('http_connect_port', settings.ports.httpConnect)}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Logging and payloads</h3><p>Active output destinations and retention</p></div>
        <button class="secondary" type="button" @click=${open('logging')}>Open logging settings</button>
      </header>
      <dl>
        <dt>Log level / console</dt><dd>${setting('log_level', settings.logging.level)} / ${setting('log_console', settings.logging.console) ? 'On' : 'Off'}</dd>
        <dt>Log file</dt><dd><code>${settings.logging.file || 'Not configured'}</code></dd>
        <dt>Syslog</dt><dd>${settings.logging.syslogServer ? html`<code>${settings.logging.syslogServer}</code> · IPv${setting('syslog_family', settings.logging.syslogFamily)}` : 'Not configured'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Local administration</h3><p>Command-line access and administrator identity</p></div>
        <button class="secondary" type="button" @click=${open('administration')}>Open administration settings</button>
      </header>
      <dl>
        <dt>SSH CLI</dt><dd>${setting('cli.ssh.enabled', settings.auxiliary.cliSshEnabled)
          ? html`<code>${setting('cli.ssh.address', settings.auxiliary.cliSshAddress)}:${setting('cli.ssh.port', settings.auxiliary.cliSshPort)}</code>`
          : 'Disabled'}</dd>
        <dt>SSH bind interface</dt><dd><code>${setting('cli.ssh.bind_interface', settings.auxiliary.cliSshBindInterface) || 'Not configured'}</code></dd>
        <dt>Administration group</dt><dd><code>${settings.auxiliary.adminGroup || 'Not configured'}</code></dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Name resolution</h3><p>Resolver behavior used by proxy services</p></div>
        <button class="secondary" type="button" @click=${open('resolution')}>Open resolver settings</button>
      </header>
      <dl>
        <dt>SOCKS async DNS</dt><dd>${setting('socks.async_dns', settings.auxiliary.socksAsyncDns) ? 'Enabled' : 'Disabled'}</dd>
        <dt>SOCKS IP preference</dt><dd>${setting('socks.prefer_ipv6', settings.auxiliary.socksPreferIpv6) ? 'Prefer IPv6' : 'Default order'}</dd>
        <dt>Nameservers</dt><dd>${settingStrings('nameservers', settings.nameservers).join(', ') || 'System defaults'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Certificate resources</h3><p>Complete certificate locations and credentials</p></div>
        <button class="secondary" type="button" @click=${open('certificates')}>Open certificate settings</button>
      </header>
      <dl>
        <dt>Certificates</dt><dd><code>${settings.auxiliary.certificatesPath || 'Not configured'}</code></dd>
        <dt>CA bundle file</dt><dd><code>${settings.auxiliary.caBundleFile || 'Not configured'}</code></dd>
        <dt>CA password</dt><dd>${settings.auxiliary.certificatePasswordConfigured ? 'Configured' : 'Not configured'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Supporting resources</h3><p>Optional message and reputation data</p></div>
        <button class="secondary" type="button" @click=${open('assets')}>Open resource settings</button>
      </header>
      <dl>
        <dt>Message assets</dt><dd><code>${settings.auxiliary.messagesDirectory || 'Not configured'}</code></dd>
        <dt>Web rating key</dt><dd>${settings.auxiliary.webRatingKeyConfigured ? 'Configured' : 'Not configured'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="settings">
      <header><div><h3>Performance tuning</h3><p>Advanced transport capacity and timeout controls</p></div>
        <button class="secondary" type="button" @click=${open('tuning')}>Open tuning settings</button>
      </header>
      <p class="metric-note">Review these values only when diagnosing capacity, latency, or resource pressure.</p>
    </article>
    <article class="domain-card" data-system-section="administrators">
      <header><div><h3>Management access</h3><p>Listener exposure and authentication posture</p></div>
        <button class="secondary" type="button" @click=${open('management-api')}>Open access settings</button>
      </header>
      <dl>
        <dt>Admission</dt><dd>${setting('accept_api', settings.acceptApi) ? 'Enabled' : 'Disabled'}</dd>
        <dt>API keys</dt><dd>${settings.httpApi.keyCount} configured</dd>
        <dt>Allowed IPs</dt><dd>${settingStrings('http_api.allowed_ips', settings.httpApi.allowedIps).join(', ') || 'None'}</dd>
        <dt>Endpoint</dt><dd>Port ${setting('http_api.port', settings.httpApi.port)}</dd>
        <dt>Loopback only</dt><dd>${setting('http_api.loopback_only', settings.httpApi.loopbackOnly) ? 'Yes' : 'No'}</dd>
        <dt>Bind address</dt><dd><code>${settings.httpApi.bindAddress || 'Default'}</code></dd>
        <dt>Bind interface</dt><dd><code>${settings.httpApi.bindInterface || 'Default'}</code></dd>
        <dt>API header access</dt><dd>${setting('http_api.allow_api_header', settings.httpApi.allowApiHeader) ? 'Allowed' : 'Blocked'}</dd>
        <dt>PAM login</dt><dd>${setting('http_api.pam_login', settings.httpApi.pamLogin) ? 'Enabled' : 'Disabled'}</dd>
      </dl>
    </article>
    <article class="domain-card" data-system-section="integrations">
      <header><div><h3>Webhook posture</h3><p>Destinations, identity, and delivery behavior</p></div>
        <button class="secondary" type="button" @click=${open('webhook')}>Open webhook settings</button>
      </header>
      <dl>
        <dt>Webhook</dt><dd>${setting('webhook.enabled', settings.webhook.enabled) ? 'Enabled' : 'Disabled'}</dd>
        <dt>URL</dt><dd><code>${settings.webhook.url || 'Not configured'}</code></dd>
        <dt>TLS verification</dt><dd>${setting('webhook.tls_verify', settings.webhook.tlsVerify) ? 'Required' : 'Disabled'}</dd>
        <dt>Delivery mode</dt><dd>${setting('webhook.synchronous_mode', settings.webhook.synchronousMode) ? 'Synchronous' : 'Asynchronous'}</dd>
        <dt>Sift</dt><dd>${setting('webhook.sift', settings.webhook.siftEnabled) ? 'Enabled' : 'Disabled'}</dd>
        <dt>Sift endpoint</dt><dd><code>${settings.webhook.siftUrl || 'Not configured'}</code></dd>
        <dt>Sift tenant / instance</dt><dd><code>${settings.webhook.siftTenant || 'Not configured'}</code> / <code>${settings.webhook.siftInstance || 'Not configured'}</code></dd>
        <dt>Host identity</dt><dd><code>${settings.webhook.hostId || 'Not configured'}</code></dd>
      </dl>
    </article>
  `;
}
