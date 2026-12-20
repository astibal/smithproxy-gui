import {html, nothing} from 'lit';
import type {NeighborEntrySnapshot} from '../api/system-client';
import {neighborTotals, orderNeighbors, type NeighborOrder} from '../monitoring/neighbor-order';

interface NeighborFilters {
  order: NeighborOrder;
  query: string;
  activity: 'all' | 'today' | 'week';
  page: number;
}

export const defaultNeighborFilters: NeighborFilters = {query: '', activity: 'all', order: 'reported', page: 0};
const pageSize = 50;

function matches(entry: NeighborEntrySnapshot, activity: NeighborFilters['activity'], query: string) {
  // Use the collector's relative days, even when viewing a retained snapshot.
  if (activity === 'today' && !entry.samples.some(sample => sample.relativeDays === 0)) return false;
  if (activity === 'week' && !entry.samples.some(sample => sample.relativeDays <= 6)) return false;
  if (!query) return true;
  const includes = (value: string) => value.toLocaleLowerCase().includes(query);
  return includes(entry.hostname) || includes(entry.tags) ||
    entry.samples.some(sample => sample.labels.some(includes));
}

export function renderNeighbors(
  entries: readonly NeighborEntrySnapshot[], filters: NeighborFilters, current: boolean,
  update: (filters: NeighborFilters) => void, formatBytes: (value: number) => string,
  timeLabel: (time: number) => string,
) {
  const query = filters.query.trim().toLocaleLowerCase();
  const filtered = Boolean(query) || filters.activity !== 'all';
  const canClear = Boolean(filters.query) || filters.activity !== 'all';
  const matching = filtered ? entries.filter(entry => matches(entry, filters.activity, query)) : entries;
  const results = orderNeighbors(matching, filters.order);
  const pages = Math.ceil(results.length / pageSize);
  const page = Math.max(0, Math.min(filters.page, pages - 1));
  const start = page * pageSize;
  const rows = results.slice(start, start + pageSize);
  function changePage(event: Event, page: number) {
    const button = event.currentTarget as HTMLButtonElement;
    button.closest('section')?.querySelector('.neighbor-filters')?.scrollIntoView({block: 'start'});
    update({...filters, page});
  }

  const range = pages > 1 ? `${start + 1}–${start + rows.length} of ` : '';
  return html`
    ${entries.length || canClear ? html`
      <div class="list-filters neighbor-filters">
        <label class="list-filter">Endpoint, tag or label
          <input type="search" maxlength="128" .value=${filters.query}
            @input=${(event: Event) => update({...filters, page: 0,
              query: (event.currentTarget as HTMLInputElement).value})} />
        </label>
        <label class="list-filter">Endpoint activity
          <select .value=${filters.activity} @change=${(event: Event) => {
            const activity = (event.currentTarget as HTMLSelectElement).value as NeighborFilters['activity'];
            update({...filters, activity, page: 0});
          }}>
            <option value="all">All endpoints</option>
            <option value="today">${current ? 'Active today' : 'Active on sample day'}</option>
            <option value="week">Active in 7 days</option>
          </select>
        </label>
        ${entries.length > 1 ? html`
          <label class="list-filter">Order by
            <select .value=${filters.order} @change=${(event: Event) => {
              const order = (event.currentTarget as HTMLSelectElement).value as NeighborOrder;
              update({...filters, order, page: 0});
            }}>
              <option value="reported">Reported order</option>
              <option value="traffic">Most traffic</option>
              <option value="observations">Most observations</option>
              <option value="recent">Last seen</option>
              <option value="endpoint">Endpoint A–Z</option>
            </select>
          </label>
        ` : nothing}
        ${canClear ? html`
          <button type="button" class="secondary" @click=${() => update({...defaultNeighborFilters, order: filters.order})}>Clear filter</button>
        ` : nothing}
      </div>
    ` : nothing}
    ${filters.activity !== 'all' && results.length ? html`
      <span class="list-filter-summary">Traffic and observations include all available samples.</span>
    ` : nothing}
    ${pages > 1 || filtered ? html`
      <div class="neighbor-results">
        <span class="list-filter-summary" role="status">${range}${results.length}
          ${filtered ? 'matching' : ''} ${results.length === 1 ? 'endpoint' : 'endpoints'}</span>
        ${pages > 1 ? html`
          <button class="secondary" type="button" ?disabled=${page === 0}
            @click=${(event: Event) => changePage(event, page - 1)}>Previous</button>
          <button class="secondary" type="button" ?disabled=${page + 1 >= pages}
            @click=${(event: Event) => changePage(event, page + 1)}>Next</button>
        ` : nothing}
      </div>
    ` : nothing}
    <div class="table network-config-table neighbor-table" tabindex="0">
      <table class="listener-table" aria-label="Observed network neighbors">
        <thead><tr><th>Endpoint</th><th>Tags</th><th>Last seen</th><th>Observations</th><th>Traffic</th><th>Labels</th></tr></thead>
        <tbody>
          ${rows.map(entry => {
            const labels = [...new Set(entry.samples.flatMap(sample => sample.labels))];
            const {observations, traffic} = neighborTotals(entry);
            return html`<tr>
              <td><strong>${entry.hostname}</strong></td>
              <td data-label="Tags">${entry.tags || 'None'}</td>
              <td data-label="Last seen">${timeLabel(entry.lastSeenUnixSeconds * 1000)}</td>
              <td data-label="Observations">${observations.toLocaleString()}</td>
              <td data-label="Traffic">${formatBytes(traffic)}</td>
              <td data-label="Labels">${labels.length > 0 ? labels.join(' · ') : 'None'}</td>
            </tr>`;
          })}
          ${rows.length === 0 ? html`
            <tr><td colspan="6">${entries.length ? 'No matching endpoints' : 'No neighborhood endpoints have been reported.'}</td></tr>` : nothing}
        </tbody>
      </table>
    </div>
  `;
}
