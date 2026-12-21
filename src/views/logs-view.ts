import {renderClearFilters} from './list-filters';
import {html, nothing} from 'lit';
import {repeat} from 'lit/directives/repeat.js';
import {auditPathLimit, type AuditEntry, type AuditSnapshot, type EventSnapshot} from '../api/system-client';
import {displayState} from '../state/system-status';
import {defaultAuditFilters, defaultEventFilters, needsAttention, type AuditFilters, type EventFilters} from '../state/log-filters';

function revealLogDetails(event: MouseEvent) {
  const summary = event.currentTarget as HTMLElement;
  const details = summary.closest('details');
  if (!details || details.open) return;

  // Native expansion follows the click. Only reveal explicit opens, never search matches.
  requestAnimationFrame(() => {
    if (!details.isConnected || !details.open) return;
    const panel = details.closest('.logs-content');
    if (!panel) return;
    const bounds = panel.getBoundingClientRect();
    const box = details.getBoundingClientRect();
    if (box.top >= bounds.top && box.bottom <= bounds.bottom) return;
    const oversized = box.height > panel.clientHeight;
    details.scrollIntoView({block: oversized ? 'start' : 'center', inline: 'nearest'});
  });
}

function resultCount(visible: number, total: number, unit: 'event' | 'record') {
  const count = visible === total ? String(total) : `${visible} of ${total}`;
  return `${count} ${unit}${total === 1 ? '' : 's'}`;
}

function searchField(label: string, value: string, update: (value: string) => void, limit = 128) {
  return html`<label class="list-filter">${label}
    <input type="search" maxlength=${limit} .value=${value}
      @input=${(event: Event) => update((event.currentTarget as HTMLInputElement).value)} />
  </label>`;
}

function emptyHistory(title: string, error: string | undefined, emptyMessage: string | undefined) {
  return html`
    <div class="section-head">
      <h2>${title}</h2>
      ${error ? html`<span class="runtime-state danger">Unavailable</span>` : nothing}
    </div>
    <div class="metrics-message" role="status">${error ?? emptyMessage ?? 'Loading recent history…'}</div>
  `;
}

// Reveal hidden matches without forcing the disclosure open on every refresh.
function matchesTechnicalField(query: string, ...fields: string[]): boolean {
  return query.length > 0 && fields.some(field => field.toLowerCase().includes(query));
}

// Search only the fields already available to the operator in this snapshot.
function historyWarning(error: string | undefined, receivedAt: number | undefined) {
  if (!error) return nothing;
  const received = receivedAt ? new Date(receivedAt) : undefined;
  return html`
    <div class="metrics-message" role="status">
      ${error}
      ${received ? html`Showing records received at
        <time datetime=${received.toISOString()}>${received.toLocaleString()}</time>.` : nothing}
    </div>
  `;
}

export function renderEvents(
  snapshot: EventSnapshot | undefined, error: string | undefined, receivedAt: number | undefined,
  filters: EventFilters, update: (filters: EventFilters) => void,
) {
  if (!snapshot?.events.length) {
    return emptyHistory('Operational events', error, snapshot ? 'No recent operational events.' : undefined);
  }
  const allEvents = [...snapshot.events].reverse();
  const query = filters.query.trim().toLowerCase();
  // Category counts use the same search and severity constraints as the rows.
  const matches = allEvents.filter(event => {
    if (filters.severity === 'attention') {
      if (!needsAttention(event)) return false;
    } else if (filters.severity !== 'all' && event.severity !== filters.severity) {
      return false;
    }
    return !query || [event.message, event.code, event.source, event.severity]
      .some(value => value.toLowerCase().includes(query));
  });
  const events = filters.category === 'all'
    ? matches : matches.filter(event => event.category === filters.category);
  const controlPlaneCount = matches.filter(event => event.category === 'control-plane').length;
  const jobEventCount = matches.length - controlPlaneCount;
  return html`
    <div class="section-head">
      <div>
        <h2>Operational events</h2>
        <small class="log-safety-note">Sensitive configuration values are omitted.</small>
      </div>
      <span role="status" class=${error ? 'runtime-state danger' : 'list-filter-summary'}>
        ${error ? 'Unavailable' : resultCount(events.length, allEvents.length, 'event')}
      </span>
    </div>
    <div class="list-filters">
      ${searchField('Message, code, source or severity', filters.query, query => update({...filters, query}))}
      <label class="list-filter">Severity
        <select .value=${filters.severity} @change=${(event: Event) => {
          const severity = (event.currentTarget as HTMLSelectElement).value as EventFilters['severity'];
          update({...filters, severity});
        }}>
          <option value="all">All severities</option>
          <option value="attention">Warnings and errors</option>
          <option value="error">Error</option>
          <option value="warning">Warning</option>
          <option value="notice">Notice</option>
          <option value="info">Info</option>
        </select>
      </label>
      ${filters.query || filters.category !== 'all' || filters.severity !== 'all'
        ? renderClearFilters(() => update(defaultEventFilters)) : nothing}
    </div>
    <div class="event-filters" role="group" aria-label="Operational event category">
      ${([
        ['all', `All · ${matches.length}`],
        ['control-plane', `Connectivity · ${controlPlaneCount}`],
        ['backend-job', `Background work · ${jobEventCount}`],
      ] as const).map(([category, label]) => html`
        <button class="secondary" type="button"
          aria-pressed=${filters.category === category}
          @click=${() => { update({...filters, category}); }}>${label}</button>
      `)}
    </div>
    ${historyWarning(error, receivedAt)}
    ${events.length === 0 ? html`
      <div class="metrics-message">No events match the current filters.</div>
    ` : html`
      <div class="event-list" role="list" aria-label="Operational events">
        ${repeat(events, event => event.id, event => html`
          <article class="event-row" role="listitem">
            <time class="event-time" datetime=${new Date(event.occurredAtUnixMs).toISOString()}>
              ${new Date(event.occurredAtUnixMs).toLocaleString()}
            </time>
            <span class="event-severity" data-tone=${event.severity}>${event.severity}</span>
            <strong>${event.message}</strong>
            <div class="event-context">
              <span class="event-source">${event.category === 'backend-job' ? 'Background work' : 'Connectivity'}</span>
              <details class="audit-details"
                ?open=${matchesTechnicalField(query, event.code, event.source)}>
                <summary @click=${revealLogDetails}>Technical details</summary>
                <dl>
                  <dt>Code</dt><dd><code>${event.code}</code></dd>
                  <dt>Source</dt><dd><code>${event.source}</code></dd>
                </dl>
              </details>
            </div>
          </article>
        `)}
      </div>
    `}
  `;
}

function renderAuditPaths(paths: AuditEntry['targets'], query: string) {
  if (!paths.length) return nothing;
  const matches: string[] = [];
  const others: string[] = [];
  for (const path of paths) {
    if (query && path.toLowerCase().includes(query)) matches.push(path);
    else others.push(path);
  }

  // Keep the most relevant paths in view without expanding an entire batch commit.
  const previewSize = matches.length ? Math.min(matches.length, 3) : 1;
  const ordered = [...matches, ...others];
  const visible = ordered.slice(0, previewSize);
  const remaining = ordered.slice(previewSize);
  const hiddenMatches = Math.max(0, matches.length - previewSize);
  const allMatch = hiddenMatches === remaining.length;

  return html`
    ${visible.map(path => html`<code class="audit-path">${path}</code>`)}
    ${remaining.length ? html`
      <details class="audit-details">
        <summary @click=${revealLogDetails}>
          ${remaining.length} more ${allMatch ? 'matching ' : ''}${remaining.length === 1 ? 'path' : 'paths'}
          ${hiddenMatches > 0 && !allMatch ? ` · ${hiddenMatches} ${hiddenMatches === 1 ? 'match' : 'matches'}` : nothing}
        </summary>
        ${remaining.map(path => html`<code class="audit-path">${path}</code>`)}
      </details>
    ` : nothing}
  `;
}

export function renderAudit(
  snapshot: AuditSnapshot | undefined, error: string | undefined, receivedAt: number | undefined,
  filters: AuditFilters, update: (filters: AuditFilters) => void,
) {
  if (!snapshot || (!snapshot.entries.length && !filters.exactRequest)) {
    return emptyHistory('Management audit', error, snapshot ? 'No recent audit records.' : undefined);
  }
  const auditOperationLabel = ({operation, outcome}: AuditEntry): string => {
    const succeeded = outcome === 'succeeded';
    return {
      'config.draft.upsert': succeeded ? 'Draft change recorded' : 'Draft change',
      'config.draft.clear': succeeded ? 'Draft discarded' : 'Draft discard',
      'config.draft.validate': succeeded ? 'Draft validated' : 'Draft validation',
      'config.draft.commit': succeeded ? 'Configuration committed' : 'Configuration commit',
      'api.mutation': 'Management request',
    }[operation];
  };
  const auditOutcomeLabel = (outcome: AuditEntry['outcome']): string => ({
    succeeded: 'Succeeded', conflict: 'Conflict', rejected: 'Rejected',
  })[outcome];
  const query = filters.query.trim().toLowerCase();
  const filterMethod = filters.authentication !== 'all';
  const filterOutcome = filters.outcome !== 'all';
  const lookupOnly = filters.exactRequest && !filterMethod && !filterOutcome;
  const auditEntries = snapshot.entries.filter(entry => {
    if (filterMethod && filters.authentication !== entry.authentication) return false;
    if (filterOutcome && filters.outcome !== entry.outcome) return false;
    if (filters.exactRequest) return entry.requestId === query;
    return !query || entry.authentication === query || [entry.requestId, entry.operation, auditOperationLabel(entry), ...entry.targets]
      .some(value => value.toLowerCase().includes(query));
  }).reverse();

  // Filter the entire recent history first, including targets outside the current page.
  const pageSize = 25;
  // The newest page follows incoming records. Older pages keep their first
  // record until it leaves the retained history, then return to the newest.
  const anchor = filters.firstRecordId;
  const paged = auditEntries.length > pageSize;
  const start = paged && anchor ? Math.max(0, auditEntries.findIndex(entry => entry.id === anchor)) : 0;
  const older = start + pageSize;
  const newer = Math.max(0, start - pageSize);
  const rows = auditEntries.slice(start, start + pageSize);
  // Remember a manually opened page before it overflows. Keep showing all
  // records while they fit, including arrivals during inspection.
  const trackDetails = (event: MouseEvent) => {
    if (start !== 0) return;
    const target = event.target;
    if (!(target instanceof Element) || !target.closest('summary')) return;
    const list = event.currentTarget as HTMLElement;
    const closing = target.closest('details')?.open;
    const lastOpen = closing && list.querySelectorAll('details[open]').length === 1;
    update({...filters, firstRecordId: lastOpen ? undefined : rows[0]?.id});
  };
  const showPage = (event: MouseEvent, next: number) => {
    const button = event.currentTarget as HTMLButtonElement;
    const panel = button.closest('.logs-content');
    // At either end the pressed button becomes disabled. Keep keyboard
    // navigation in the pager without reversing direction on another Enter.
    const atBoundary = next === 0 || next + pageSize >= auditEntries.length;
    if (atBoundary && event.detail === 0) {
      button.parentElement?.querySelector<HTMLElement>('[role="status"]')?.focus({preventScroll: true});
    }
    update({...filters, firstRecordId: next === 0 ? undefined : auditEntries[next]?.id});

    // Keep filters visible when they fit. On short screens start at the pager
    // so the focused control and the first result stay together.
    requestAnimationFrame(() => {
      if (!panel?.isConnected) return;
      const pager = panel.querySelector('.audit-pages');
      const first = panel.querySelector('.audit-row');
      if (!pager || !first) return;
      panel.scrollTop = 0;
      const bounds = panel.getBoundingClientRect();
      if (first.getBoundingClientRect().bottom > bounds.bottom) {
        panel.scrollTop = pager.getBoundingClientRect().top - bounds.top;
      }
    });
  };
  return html`
    <div class="section-head">
      <div>
        <h2>Management audit</h2>
        <small class="log-safety-note">
          Records show the authentication method. User names, configuration values and secrets are omitted.
        </small>
      </div>
      <span role="status" class=${error ? 'runtime-state danger' : 'list-filter-summary'}>
        ${error ? 'Unavailable' : resultCount(auditEntries.length, snapshot.entries.length, 'record')}
      </span>
    </div>
    <div class="list-filters audit-filters">
      ${searchField(filters.exactRequest ? 'Exact request ID' : 'Request ID, operation, path or authentication method',
        filters.query, query => update({authentication: filters.authentication, outcome: filters.outcome, query}), auditPathLimit)}
      <label class="list-filter">Outcome
        <select .value=${filters.outcome} @change=${(event: Event) => {
          const outcome = (event.currentTarget as HTMLSelectElement).value as AuditFilters['outcome'];
          update({...filters, outcome, firstRecordId: undefined});
        }}>
          <option value="all">All outcomes</option>
          <option value="succeeded">Succeeded</option>
          <option value="conflict">Conflict</option>
          <option value="rejected">Rejected</option>
        </select>
      </label>
      <label class="list-filter">Authentication
        <select .value=${filters.authentication} @change=${(event: Event) => {
          const authentication = (event.currentTarget as HTMLSelectElement).value as AuditFilters['authentication'];
          update({...filters, authentication, firstRecordId: undefined});
        }}>
          <option value="all">All methods</option>
          <option value="gateway">Gateway</option>
          <option value="session">Session</option>
          <option value="none">None</option>
        </select>
      </label>
      ${filters.query || filterOutcome || filterMethod
        ? renderClearFilters(() => update(defaultAuditFilters)) : nothing}
    </div>
    ${paged ? html`
      <div class="event-filters audit-pages" role="group" aria-label="Audit pages">
        ${newer > 0 ? html`
          <button class="secondary" type="button"
            @click=${(event: MouseEvent) => showPage(event, 0)}>Latest</button>
        ` : nothing}
        <button class="secondary" type="button" ?disabled=${start === 0}
          @click=${(event: MouseEvent) => showPage(event, newer)}>Newer</button>
        <span class="list-filter-summary" role="status" tabindex="-1">${start + 1}–${start + rows.length} of ${auditEntries.length}</span>
        <button class="secondary" type="button" ?disabled=${older >= auditEntries.length}
          @click=${(event: MouseEvent) => showPage(event, older)}>Older</button>
      </div>` : nothing}
    ${historyWarning(error, receivedAt)}
    ${auditEntries.length === 0 ? html`
      <div class="metrics-message" role="status">${lookupOnly
        ? 'No record for this request in the recent audit history.'
        : 'No audit records match the current filters.'}</div>
    ` : html`
      <div class="event-list" role="list" aria-label="Management audit" @click=${trackDetails}>
        ${repeat(rows, entry => entry.id, entry => {
          const remainingTargets = Math.max(0, entry.targetCount - entry.targets.length);
          return html`
            <article class="audit-row" role="listitem">
              <time class="event-time" datetime=${new Date(entry.occurredAtUnixMs).toISOString()}>
                ${new Date(entry.occurredAtUnixMs).toLocaleString()}
              </time>
              <span class="event-severity" data-tone=${entry.outcome}>${auditOutcomeLabel(entry.outcome)}</span>
              <div class="audit-operation">
                <strong>${auditOperationLabel(entry)}</strong>
                ${renderAuditPaths(entry.targets, query)}
                ${remainingTargets ? html`<small>${remainingTargets} ${remainingTargets === 1 ? 'path' : 'paths'} omitted</small>` : nothing}
                ${entry.targetCount === 0 ? html`<small>No accepted target path</small>` : nothing}
                <details class="audit-details"
                  ?open=${entry.authentication === query || matchesTechnicalField(query, entry.requestId, entry.operation)}>
                  <summary @click=${revealLogDetails}>Technical details</summary>
                  <dl>
                    <dt>Request ID</dt><dd><code>${entry.requestId}</code></dd>
                    <dt>Operation</dt><dd><code>${entry.operation}</code></dd>
                    <dt>Authentication</dt><dd>${displayState(entry.authentication)}</dd>
                  </dl>
                </details>
              </div>
            </article>
          `;
        })}
      </div>
    `}
  `;
}
