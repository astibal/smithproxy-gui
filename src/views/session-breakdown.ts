import {html, nothing} from 'lit';
import type {LiveSessionSnapshot} from '../api/system-client';
import {sessionBreakdown} from '../monitoring/session-breakdown';

type Entries = LiveSessionSnapshot['entries'];
type Category = 'source' | 'label' | 'protocol';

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
