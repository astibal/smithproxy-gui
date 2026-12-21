import {html, nothing} from 'lit';
import type {ListenerMetrics} from '../api/system-client';
import {orderListenerWorkloads} from '../monitoring/listener-order';

type ListenerView = {kind: 'traffic'} | {kind: 'workload'; current: boolean};

function workloadState(listener: ListenerMetrics, current: boolean) {
  const active = current && listener.sessionsActive > 0;
  let state = 'Last known';
  if (current) {
    state = listener.workers ? 'Idle' : 'No workers';
    if (active) state = 'Active';
  }
  return html`<td data-label="State"><span class="status ${active ? '' : 'disabled'}">${state}</span></td>`;
}

/** Network prioritizes active workloads. Traffic preserves the collector order. */
export function renderListenerMetrics(
  listeners: readonly ListenerMetrics[],
  view: ListenerView,
  formatBytes: (value: number) => string,
) {
  if (!listeners.length) return html`<div class="metrics-message">No listener samples are available yet.</div>`;

  const workload = view.kind === 'workload';
  const rows = workload ? orderListenerWorkloads(listeners) : listeners;
  return html`
    <div class="table traffic-listeners">
      <table class="listener-table" aria-label=${workload ? 'Runtime listener workload' : 'Traffic by listener'}>
        <thead><tr>
          <th>Listener</th>${workload ? html`<th>State</th>` : nothing}
          <th>Workers</th>
          <th aria-sort=${workload ? 'descending' : nothing}>Active sessions</th>
          <th>Total sessions</th><th>Upload</th><th>Download</th>
        </tr></thead>
        <tbody>${rows.map(listener => {
          const unused = workload && listener.workers === 0;
          const idle = workload && listener.sessionsActive === 0;
          return html`
            <tr class=${unused ? 'listener-unused' : idle ? 'listener-idle' : ''}>
              <td class="listener-name">${listener.name}</td>
              ${workload ? workloadState(listener, view.current) : nothing}
              <td data-label="Workers">${listener.workers.toLocaleString()}</td>
              <td data-label="Active sessions">${listener.sessionsActive.toLocaleString()}</td>
              <td data-label="Total sessions">${listener.sessionsTotal.toLocaleString()}</td>
              <td data-label="Upload">${formatBytes(listener.bytesUp)}</td>
              <td data-label="Download">${formatBytes(listener.bytesDown)}</td>
            </tr>`;
        })}</tbody>
      </table>
    </div>`;
}
