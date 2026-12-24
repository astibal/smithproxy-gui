import {html, nothing} from 'lit';
import type {LiveSessionSnapshot} from '../api/system-client';

type Entries = LiveSessionSnapshot['entries'];
type Category = 'source' | 'label' | 'protocol';

// The inventory is bounded. Its active subset may be smaller than the global
// counter, so both charts and drill-downs use the same observed connections.
type Observation = Pick<Entries[number],
  'active' | 'sourceAddress' | 'protocol' | 'siftClassifications' | 'loredClassifications'>;

export function sessionBreakdown(entries: readonly Observation[]) {
  const sources = new Map<string, number>();
  const labels = new Map<string, number>();
  const protocols = new Map<string, number>();
  let total = 0;
  function count(group: Map<string, number>, key: string) {
    if (key) group.set(key, (group.get(key) ?? 0) + 1);
  }
  for (const entry of entries) {
    if (!entry.active) continue;
    total++;
    count(sources, entry.sourceAddress);
    count(protocols, entry.protocol);
    // One session may carry the same classification from both collectors.
    for (const label of new Set([...entry.siftClassifications, ...entry.loredClassifications])) {
      count(labels, label);
    }
  }
  const rank = (group: Map<string, number>) =>
    [...group].sort(([a, x], [b, y]) => y - x || a.localeCompare(b));
  return {total, sources: rank(sources), labels: rank(labels), protocols: rank(protocols)};
}

export function renderSessionBreakdown(
  entries: Entries, open: (category: Category, key: string) => void,
) {
  const {total, sources, labels, protocols} = sessionBreakdown(entries);
  if (!total) return nothing;
  const colors = ['brand', 'success', 'focus', 'muted'];
  const top = protocols.slice(0, colors.length);
  let offset = 0;
  const segments = top.map(([, count], index) => {
    const start = offset;
    offset += count;
    return `var(--app-${colors[index]}) ${100 * start / total}% ${100 * offset / total}%`;
  });
  const panel = (title: string, category: Category, items: typeof sources) => items.length ? html`
    <div class="session-rank">
      <h4>${title}</h4>
      ${items.slice(0, 5).map(([key, count]) => html`
        <button type="button" title=${key} @click=${() => open(category, key)}>
          <span>${key}</span><strong>${count}</strong>
          <i style=${`width:${100 * count / total}%`}></i>
        </button>`)}
    </div>` : nothing;
  return html`
    <section class="monitor-panel" aria-label="Observed active connections">
      <div class="runtime-heading"><h3>Observed active connections</h3></div>
      <div class="session-breakdown">
        <div>
          <h4>By transport</h4>
          <div class="session-mix">
            <div class="session-ring" aria-hidden="true"
              style=${`background:conic-gradient(${segments.join(',')},var(--app-border) 0)`}>
              <strong>${total}</strong>
            </div>
            <div>
              ${top.map(([key, count], index) => html`
                <button type="button" @click=${() => open('protocol', key)}>
                  <i style=${`background:var(--app-${colors[index]})`}></i>
                  <span>${key}</span><strong>${count}</strong>
                </button>`)}
              ${offset < total ? html`<span>Other · ${total - offset}</span>` : nothing}
            </div>
          </div>
        </div>
        ${panel('Top sources', 'source', sources)}
        ${panel('Top classifications', 'label', labels)}
      </div>
    </section>`;
}
