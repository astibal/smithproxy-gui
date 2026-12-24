import {renderClearFilters} from './list-filters';
import {html, nothing, type TemplateResult} from 'lit';
import {repeat} from 'lit/directives/repeat.js';
import type {PolicySummary} from '../api/models';
import type {LiveSessionSnapshot} from '../api/system-client';
import {sessionInsight} from './session-insight';

const policyNames = new Intl.Collator(undefined, {numeric: true});

type SessionMetric = 'rate' | 'transferred';
export type SessionStateFilter = 'all' | 'active' | 'closed';
export type SessionSort = {metric: SessionMetric; direction: 'ascending' | 'descending'};

interface ConnectionView {
  live: LiveSessionSnapshot;
  transports: ReadonlySet<string>;
  presentation: {current: boolean; tone: string};
  sampleLabel: string | TemplateResult;
  notice: TemplateResult | typeof nothing;
  query: string;
  transport: string;
  policy: string;
  state: SessionStateFilter;
  sort: SessionSort | undefined;
  inspected: string | undefined;
  onQuery(value: string): void;
  onTransport(value: string): void;
  onPolicy(value: string): void;
  onState(value: SessionStateFilter): void;
  onSort(value?: SessionSort): void;
  configuredPolicies: readonly PolicySummary[];
  openPolicy(policy: PolicySummary, origin: HTMLElement): void;
  onInspect(id: string): void;
  durationLabel(ms: number): string;
  timeLabel(ms: number | null): string;
  formatBytes(bytes: number): string;
  searchMatches(values: string[], query: string): boolean;
}

function observationTime(timestamp: number | null) {
  if (timestamp === null) return 'Not reported';
  const date = new Date(timestamp);
  return html`<time datetime=${date.toISOString()}>
    <span>${date.toLocaleDateString()}</span> <span>${date.toLocaleTimeString()}</span>
  </time>`;
}

function transferDetail(view: ConnectionView, bytes: number, speed: number, activeNow: boolean): string {
  const rate = `${view.formatBytes(speed).replace(' ', '\u00a0')}/s`;
  return `${view.formatBytes(bytes)} · ${activeNow ? rate : 'Last rate ' + rate}`;
}

function sessionAgeLabel(view: ConnectionView, entry: LiveSessionSnapshot['entries'][number], current: boolean): string {
  if (entry.active && !current) {
    return `Last seen ${view.durationLabel(Date.now() - entry.lastSeenAtUnixMs)} ago`;
  }
  if (entry.active) {
    return `Active ${view.durationLabel(Date.now() - entry.firstSeenAtUnixMs)}`;
  }
  return `Closed ${view.durationLabel(Date.now() - (entry.closedAtUnixMs ?? entry.lastSeenAtUnixMs))} ago`;
}

// Allow the entire displayed endpoint, including IPv6 brackets and the port separator.
const endpointLimit = 255 + 2 + 1 + 16;

/** Formats a session endpoint without making an IPv6 address ambiguous with its port. */
function sessionEndpointLabel(address: string, port: string): string {
  const host = address.includes(':') && !(address.startsWith('[') && address.endsWith(']'))
    ? `[${address}]` : address;
  return `${host}:${port}`;
}

function renderSessionSort(view: ConnectionView, metric: SessionMetric, label: string) {
  const direction = view.sort?.metric === metric ? view.sort.direction : undefined;
  const toggle = () => {
    if (!direction) view.onSort({metric, direction: 'descending'});
    else if (direction === 'descending') view.onSort({metric, direction: 'ascending'});
    else view.onSort(undefined);
  };
  const icon = direction === 'ascending' ? '↑' : '↓';
  return html`<th scope="col" aria-sort=${direction ?? nothing}>
    <button type="button" class="session-sort" @click=${toggle}
      title=${direction === 'ascending' ? 'Restore original order' : 'Sort by ' + label.toLowerCase()}>
      ${label} <span aria-hidden="true">${direction ? icon : '↕'}</span>
    </button>
  </th>`;
}

function currentPolicyLink(view: ConnectionView, name: string) {
  // Samples carry a name, not a stable configuration ID. Never guess between duplicates.
  const matches = view.configuredPolicies.filter(policy => policy.name === name);
  const [policy] = matches;
  if (!policy || matches.length !== 1) return nothing;
  return html`<button class="transport-link" type="button" aria-label=${`Open current policy ${name}`}
    @click=${(event: MouseEvent) => view.openPolicy(policy, event.currentTarget as HTMLElement)}>
    Open current policy
  </button>`;
}

function emptySessionMessage(current: boolean, sampleEmpty: boolean) {
  if (!current) {
    return sampleEmpty
      ? 'The last successful sample contained no sessions.'
      : 'No sessions matched the filters in the last successful sample.';
  }
  return sampleEmpty
    ? 'No active or recently closed sessions are available.'
    : 'No sessions match the current filters.';
}

export function renderConnections(view: ConnectionView) {
  const {live, transports, presentation: livePresentation} = view;
  const closed = live.entries.filter(entry => !entry.active).length;
  const retention = live.closedRetentionSeconds > 0
    ? `Retained for ${view.durationLabel(live.closedRetentionSeconds * 1000)}`
    : 'Retention window unavailable';
  const rateLabel = livePresentation.current ? 'Rate' : 'Last rate';
  const activeLabel = livePresentation.current ? 'Active' : 'Last active';
  const query = view.query.trim().toLocaleLowerCase();
  // Keep the selected policy available even after its last connection expires.
  const policies = new Set(live.entries.map(entry => entry.policy));
  if (view.policy) policies.add(view.policy);
  const visibleSessions = live.entries.filter(entry => {
    if (view.policy && entry.policy !== view.policy) return false;
    if (view.transport && entry.protocol !== view.transport) return false;
    const stateMatches = view.state === 'all' ||
      (view.state === 'active') === entry.active;
    if (!stateMatches || query.length === 0) return stateMatches;
    // Dashboard filters must not match a destination or a longer address.
    if (view.query.startsWith('source:')) return entry.sourceAddress === view.query.slice(7);
    if (view.query.startsWith('label:')) {
      const label = view.query.slice(6);
      return entry.siftClassifications.includes(label) || entry.loredClassifications.includes(label);
    }
    return view.searchMatches([
      sessionEndpointLabel(entry.sourceAddress, entry.sourcePort),
      sessionEndpointLabel(entry.destinationAddress, entry.destinationPort),
      entry.protocol, entry.policy, entry.loredStatus,
      ...entry.siftClassifications, ...entry.loredClassifications,
    ], query);
  });
  if (view.sort) {
    // Sort the filtered copy by raw totals, keeping the collector order intact.
    const {metric, direction} = view.sort;
    const total = (entry: LiveSessionSnapshot['entries'][number]) => metric === 'rate'
      ? entry.speedUp + entry.speedDown
      : entry.bytesUp + entry.bytesDown;
    const sign = direction === 'descending' ? -1 : 1;
    visibleSessions.sort((left, right) => sign * (total(left) - total(right)));
  }
  return html`
    <div class="runtime-heading">
      <div>
        <h3>Observed connections</h3>
        <p>${(live.entries.length - closed).toLocaleString()} ${livePresentation.current ? 'active in sample' : 'active at last check'} · ${closed.toLocaleString()} recently closed · ${retention}</p>
      </div>
      <span class="runtime-state ${livePresentation.tone}" aria-label="Observed connections status">
        ● ${view.sampleLabel}
      </span>
    </div>
    ${view.notice}
    <div class="list-filters" role="search" aria-label="Filter observed sessions">
      <label class="list-filter">Endpoint, policy or application
        <input type="search" maxlength=${endpointLimit} aria-label="Filter observed sessions"
          .value=${view.query}
          @input=${(event: Event) => {
            view.onQuery((event.currentTarget as HTMLInputElement).value.slice(0, endpointLimit));
          }} />
      </label>
      ${policies.size > 1 || view.policy ? html`
        <label class="list-filter session-policy">Exact policy
          <select aria-label="Filter sessions by exact policy" title=${view.policy || 'All policies'}
            @change=${(event: Event) => view.onPolicy((event.currentTarget as HTMLSelectElement).value)}>
            <option value="" .selected=${!view.policy}>All policies</option>
            ${[...policies].sort(policyNames.compare).map(policy => html`
              <option value=${policy} .selected=${policy === view.policy}>${policy}</option>
            `)}
          </select>
        </label>
      ` : nothing}
      <label class="list-filter">Transport
        <select id="session-transport" aria-label="Filter sessions by transport"
          @change=${(event: Event) => {
            view.onTransport((event.currentTarget as HTMLSelectElement).value);
          }}>
          <option value="" .selected=${!view.transport}>All transports</option>
          ${[...transports].sort().map(protocol => html`
            <option value=${protocol} .selected=${protocol === view.transport}>${protocol}</option>
          `)}
        </select>
      </label>
      <label class="list-filter">State
        <select aria-label="Filter sessions by state" .value=${view.state}
          @change=${(event: Event) => {
            view.onState((event.currentTarget as HTMLSelectElement).value as SessionStateFilter);
          }}>
          <option value="all">Active and closed</option>
          <option value="active">Active only</option>
          <option value="closed">Recently closed only</option>
        </select>
      </label>
      ${view.query || view.policy || view.transport || view.state !== 'all' ? renderClearFilters(() => {
        view.onQuery('');
        view.onTransport('');
        view.onPolicy('');
        view.onState('all');
      }) : nothing}
      <span class="list-filter-summary" role="status">
        Showing ${visibleSessions.length.toLocaleString()} of
        ${live.entries.length.toLocaleString()}
      </span>
    </div>
    <div class="table connection-list">
      <table class="listener-table" aria-label="Observed proxy sessions" tabindex="-1">
        <thead><tr><th>Status</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Application insight</th><th>Policy</th>
          ${renderSessionSort(view, 'rate', rateLabel)}
          ${renderSessionSort(view, 'transferred', 'Transferred')}
          <th>Seen</th><th>Details</th></tr></thead>
        <tbody>
          ${repeat(visibleSessions, entry => entry.id, entry => {
            const inspected = view.inspected === entry.id;
            const activeNow = entry.active && livePresentation.current;
            const stateLabel = entry.active ? activeLabel : 'Closed';
            const sourceEndpoint = sessionEndpointLabel(entry.sourceAddress, entry.sourcePort);
            const destinationEndpoint = sessionEndpointLabel(
              entry.destinationAddress, entry.destinationPort,
            );
            return html`
            <tr class=${entry.active ? '' : 'muted'}>
              <td><span class="system-state ${activeNow ? 'success' : ''}">${stateLabel}</span></td>
              <td data-label="Source"><code>${sourceEndpoint}</code></td>
              <td data-label="Destination"><code>${destinationEndpoint}</code></td>
              <td data-label="Protocol">${entry.protocol}</td>
              <td data-label="Application">${sessionInsight(entry, query)}</td>
              <td data-label="Policy">${entry.policy}</td>
              <td data-label=${rateLabel}>${view.formatBytes(entry.speedUp + entry.speedDown)}/s</td>
              <td data-label="Transferred">${view.formatBytes(entry.bytesUp + entry.bytesDown)}</td>
              <td data-label="Seen" title=${entry.active
                ? `First observed ${view.timeLabel(entry.firstSeenAtUnixMs)} · Last observed ${view.timeLabel(entry.lastSeenAtUnixMs)}`
                : `First observed ${view.timeLabel(entry.firstSeenAtUnixMs)} · Closed ${view.timeLabel(entry.closedAtUnixMs)}`}>
                ${sessionAgeLabel(view, entry, livePresentation.current)}
              </td>
              <td><button class="session-inspect" type="button" aria-expanded=${inspected}
                aria-label=${`${inspected ? 'Hide' : 'Inspect'} session ${sourceEndpoint} to ${destinationEndpoint}`}
                @click=${() => view.onInspect(entry.id)}>${inspected ? 'Hide' : 'Inspect'}</button></td>
            </tr>
            ${inspected ? html`<tr>
              <td class="session-detail-cell" colspan="10">
                <dl class="session-detail" role="group" aria-label="Session details">
                  <div class="session-context"><dt>Source endpoint</dt><dd><code>${sourceEndpoint}</code></dd></div>
                  <div class="session-context"><dt>Destination endpoint</dt><dd><code>${destinationEndpoint}</code></dd></div>
                  <div class="session-context"><dt>Policy</dt><dd>${entry.policy}</dd></div>
                  <div class="session-context"><dt>Transport</dt><dd>${entry.protocol}</dd></div>
                  <div><dt>Upload</dt><dd>${transferDetail(view, entry.bytesUp, entry.speedUp, activeNow)}</dd></div>
                  <div><dt>Download</dt><dd>${transferDetail(view, entry.bytesDown, entry.speedDown, activeNow)}</dd></div>
                  <div><dt>First observed</dt><dd>${observationTime(entry.firstSeenAtUnixMs)}</dd></div>
                  <div><dt>${entry.active ? 'Last observed' : 'Closed'}</dt>
                    <dd>${observationTime(entry.active ? entry.lastSeenAtUnixMs : entry.closedAtUnixMs)}</dd></div>
                  <div><dt>SIFT classifications</dt><dd>${entry.siftClassifications.join(' · ') || 'Not reported'}</dd></div>
                  <div><dt>LORED classifications</dt><dd>${entry.loredClassifications.join(' · ') || 'Not reported'}</dd></div>
                  <div><dt>LORED status</dt><dd>${entry.loredStatus || 'Not reported'}</dd></div>
                </dl>
                ${currentPolicyLink(view, entry.policy)}
              </td>
            </tr>` : nothing}`;
          })}
          ${visibleSessions.length === 0 ? html`
            <tr><td colspan="10">${emptySessionMessage(livePresentation.current, live.entries.length === 0)}</td></tr>
          ` : nothing}
        </tbody>
      </table>
    </div>
  `;
}
