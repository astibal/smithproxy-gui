import {html, type TemplateResult} from 'lit';
import type {CaptureSettings, ConfigScalar, DebugSettings} from '../api/models';

interface DebugLoggingViewModel {
  debug: DebugSettings;
  setting: <T extends ConfigScalar>(path: string, fallback: T) => T;
  pendingBadge: unknown;
  edit: (anchor: HTMLElement) => void;
}

interface CapturePostureViewModel {
  captures: CaptureSettings;
  setting: <T extends ConfigScalar>(path: string, fallback: T) => T;
  pendingBadge: unknown;
  editable: boolean;
  edit: (anchor: HTMLElement) => void;
}

export function renderDebugLoggingView(model: DebugLoggingViewModel): TemplateResult {
  const {debug, setting, pendingBadge, edit} = model;
  return html`
    <article class="domain-card" data-system-section="settings">
      <details class="diagnostic-section">
        <summary>
          <div><h3>Debug logging ${pendingBadge}</h3><p>Advanced, potentially expensive diagnostic controls</p></div>
          <span class="runtime-state warning">Advanced</span>
        </summary>
        <div class="diagnostic-content">
          <div class="diagnostic-actions">
            <button class="secondary" type="button"
              @click=${(event: Event) => edit(event.currentTarget as HTMLElement)}>Edit debug settings</button>
          </div>
          <dl>
            <dt>Payload CRC</dt><dd>${setting('log_data_crc', debug.logDataCrc) ? 'Enabled' : 'Disabled'}</dd>
            <dt>Socket events</dt><dd>${setting('log_sockets', debug.logSockets) ? 'Enabled' : 'Disabled'}</dd>
            <dt>Resolve online names</dt><dd>${setting('log_online_cx_name', debug.logOnlineConnectionName) ? 'Enabled · expensive' : 'Disabled'}</dd>
            <dt>Source lines</dt><dd>${setting('log_srclines_always', debug.logSourceLinesAlways) ? 'Always' : setting('log_srclines', debug.logSourceLines) ? 'Diagnostic levels' : 'Disabled'}</dd>
            <dt>Module overrides</dt><dd>${debug.moduleOverrideCount} configured</dd>
          </dl>
        </div>
      </details>
    </article>
  `;
}

export function renderCapturePostureView(model: CapturePostureViewModel): TemplateResult {
  const {captures, setting, pendingBadge, editable, edit} = model;
  return html`
    <article class="domain-card capture-settings" data-system-section="captures">
      <header><div><h3>Capture settings</h3></div>
        <div class="preflight-actions">${pendingBadge}
          <button class="secondary" type="button" ?disabled=${!editable}
            title=${editable
              ? 'Edit capture settings' : 'The connected Smithproxy cannot atomically create missing capture groups.'}
            @click=${(event: Event) => edit(event.currentTarget as HTMLElement)}>Edit</button>
        </div>
      </header>
      <div class="summary-groups">
        <section>
          <h4>Local storage</h4>
          <dl>
            <dt>Local capture</dt><dd>${setting('local.enabled', captures.local.enabled) ? 'Enabled' : 'Disabled'}</dd>
            <dt>Local target</dt><dd><code>${setting('local.dir', captures.local.directory) || 'Not configured'}</code></dd>
            <dt>Filename prefix / suffix</dt><dd><code>${setting('local.file_prefix', captures.local.filePrefix) || '(empty)'}</code> / <code>${setting('local.file_suffix', captures.local.fileSuffix) || '(empty)'}</code></dd>
            <dt>Format / quota</dt><dd>${setting('local.format', captures.local.format)} / ${setting('local.pcap_quota', captures.local.quotaMiB)} MiB</dd>
          </dl>
        </section>
        <section>
          <h4>Remote tunnel</h4>
          <dl>
            <dt>Remote capture</dt><dd>${setting('remote.enabled', captures.remote.enabled) ? 'Enabled' : 'Disabled'}</dd>
            <dt>Tunnel format</dt><dd>${setting('remote.tun_type', captures.remote.tunnelType)} / ${setting('remote.gre_format', captures.remote.greFormat)}</dd>
            <dt>Remote target</dt><dd><code>${setting('remote.tun_dst', captures.remote.destination) || 'Not configured'}</code></dd>
            <dt>TTL / bound interface</dt><dd>${setting('remote.tun_ttl', captures.remote.ttl)} / <code>${setting('remote.bind_interface', captures.remote.bindInterface) || 'Default'}</code></dd>
          </dl>
        </section>
        <section>
          <h4>Packet processing</h4>
          <dl>
            <dt>Checksums</dt><dd>${setting('options.calculate_checksums', captures.calculateChecksums) ? 'Calculated' : 'Preserved'}</dd>
            <dt>Session metadata</dt><dd>${setting('options.metadata', captures.metadata) ? 'Included' : 'Excluded'}</dd>
            <dt>Flow statistics</dt><dd>${setting('options.statistics', captures.statistics) ? 'Included' : 'Excluded'}</dd>
            <dt>Transport security</dt><dd>${setting('options.transport', captures.transport) ? 'Included' : 'Excluded'}</dd>
            <dt>Protocol events</dt><dd>${setting('options.protocol_events', captures.protocolEvents) ? 'Included' : 'Excluded'}</dd>
          </dl>
        </section>
      </div>
    </article>
  `;
}
