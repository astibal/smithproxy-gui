import {html, nothing, type TemplateResult} from 'lit';
import type {RuntimeMetricsSample} from '../api/system-client';
import {displayState} from '../state/system-status';

export type Direction = 'Aggregate' | 'Upload' | 'Download';
type Samples = readonly RuntimeMetricsSample[];
type Rates = readonly (number | null)[];
type Format = (value: number) => string;

export function renderTrafficHistory(
  history: Samples, showSamples: boolean, toggle: () => void, formatBytes: Format, timeLabel: Format,
  direction: Direction, changeDirection: (value: Direction) => void,
  daily: boolean, period: TemplateResult | typeof nothing,
) {
  const ready = history.filter(sample => sample.state === 'ready');
  if (ready.length < 2) return nothing;
  const rates = history.map((sample, index) => {
    const previous = index > 0 ? history[index - 1] : undefined;
    if (!previous || sample.breakBefore || sample.state !== 'ready' || previous.state !== 'ready') return null;
    const elapsed = (sample.checkedAtUnixMs - previous.checkedAtUnixMs) / 1000;
    const up = sample.bytesUp - previous.bytesUp;
    const down = sample.bytesDown - previous.bytesDown;
    // A reset in one direction can be hidden by traffic in the other.
    if (elapsed <= 0 || up < 0 || down < 0) return null;
    if (direction === 'Upload') return up / elapsed;
    if (direction === 'Download') return down / elapsed;
    return (up + down) / elapsed;
  });
  const missing = history.length - ready.length;
  return html`
    <section class="monitor-panel" aria-label="Runtime history">
      <div class="runtime-heading history-heading">
        <h3>${daily ? 'Traffic · 5-minute samples' : 'Recent traffic'}</h3>
        ${period}
        ${missing ? html`<span class="runtime-state warning">
          ${missing} missing ${missing === 1 ? 'sample' : 'samples'}
        </span>` : nothing}
        <select class="history-switch" aria-label="Throughput direction"
          @change=${(event: Event) => changeDirection((event.currentTarget as HTMLSelectElement).value as Direction)}>
          ${(['Aggregate', 'Upload', 'Download'] as const).map(value => html`
            <option value=${value} .selected=${value === direction}>${value === 'Aggregate' ? 'Total' : value}</option>`)}
        </select>
        <button type="button" class="history-switch" @click=${toggle}>
          ${showSamples ? 'Charts' : 'Samples'}
        </button>
      </div>
      ${showSamples
        ? renderSamples(history, rates, timeLabel, direction)
        : renderCharts(history, rates, ready, formatBytes, timeLabel, direction)}
    </section>
  `;
}

// Hold the same timestamp and offset until the operator scrolls again. Measuring
// a fresh offset after every poll would accumulate subpixel rounding errors.
export class SamplePosition {
  private panel: HTMLElement | null = null;
  private timestamp: string | undefined;
  private offset = 0;
  private scrollTop = 0;

  remember(root: ParentNode): void {
    const panel = root.querySelector<HTMLElement>('.sample-scroll');
    if (panel === this.panel && panel?.scrollTop === this.scrollTop && this.timestamp) return;
    this.panel = panel;
    this.timestamp = undefined;
    if (!panel || panel.scrollTop <= 0) return; // Follow the newest row at the top.

    const header = panel.querySelector('thead th');
    if (!header) return;
    const top = header.getBoundingClientRect().bottom;
    for (const row of panel.querySelectorAll('tbody tr')) {
      const bounds = row.getBoundingClientRect();
      if (bounds.bottom <= top) continue;
      this.timestamp = row.querySelector('time')?.dateTime;
      this.offset = bounds.top - panel.getBoundingClientRect().top;
      return;
    }
  }

  restore(): void {
    if (!this.panel?.isConnected) {
      this.panel = null;
      return;
    }
    if (!this.timestamp) return;
    const current = this.panel.querySelector(`time[datetime="${this.timestamp}"]`)?.closest('tr');
    if (!current) {
      this.timestamp = undefined;
      return;
    }
    const next = current.getBoundingClientRect().top - this.panel.getBoundingClientRect().top;
    this.panel.scrollTop = Math.round(this.panel.scrollTop + next - this.offset);
    this.scrollTop = this.panel.scrollTop;
  }
}

function renderSamples(history: Samples, rates: Rates, timeLabel: Format, direction: Direction) {
  // History is chronological. Keep the date per row only across a local midnight.
  const first = new Date(history[0]!.checkedAtUnixMs);
  const last = new Date(history.at(-1)!.checkedAtUnixMs);
  const sameDay = first.toDateString() === last.toDateString();
  return html`
    <div class="sample-scroll" tabindex="0" role="region" aria-label="Recent traffic samples">
      <table aria-label="Traffic samples, newest first">
        <thead><tr>
          <th>Time${sameDay ? html` <small>${first.toLocaleDateString()}</small>` : nothing}</th>
          <th>Active sessions</th><th>${direction === 'Aggregate' ? 'Throughput' : direction} (B/s)</th>
        </tr></thead>
        <tbody>
          ${history.map((sample, index) => {
            const rate = rates[index];
            const time = sample.checkedAtUnixMs;
            return html`<tr>
              <th scope="row">
                <time datetime=${new Date(time).toISOString()} title=${timeLabel(time)}>
                  ${sameDay ? new Date(time).toLocaleTimeString(undefined, {hourCycle: 'h23'}) : timeLabel(time)}
                </time>
              </th>
              ${sample.state === 'ready' ? html`
                <td>${sample.sessionsActive.toLocaleString()}</td>
                <td>${rate == null ? '—' : rate.toLocaleString()}</td>
              ` : html`<td class="runtime-state warning" colspan="2">${displayState(sample.state)}</td>`}
            </tr>`;
          }).reverse()}
        </tbody>
      </table>
    </div>
  `;
}

function renderCharts(history: Samples, rates: Rates, ready: Samples, formatBytes: Format, timeLabel: Format, direction: Direction) {
  const validRates = rates.filter((rate): rate is number => rate !== null);
  const throughputPeak = Math.max(0, ...validRates);
  const sessionPeak = Math.max(...ready.map(sample => sample.sessionsActive));
  const latestRate = rates.at(-1);
  const start = history[0]!.checkedAtUnixMs;
  const end = history.at(-1)!.checkedAtUnixMs;
  const today = new Date(Date.now()).toDateString();
  const showDates = [start, end].some(time => new Date(time).toDateString() !== today);
  const range = `From ${timeLabel(start)} to ${timeLabel(end)}.`;
  const tick = (time: number) => {
    const date = new Date(time);
    return html`<time datetime=${date.toISOString()}>
      ${showDates ? html`${date.toLocaleDateString()}<br>` : nothing}${date.toLocaleTimeString()}
    </time>`;
  };
  const axis = html`<div class="trend-axis-x" aria-hidden="true">${tick(start)}${tick(end)}</div>`;
  const sessionHeight = (value: number) => sessionPeak === 0 ? 0 : value / sessionPeak * 100;
  const trafficHeight = (value: number) => throughputPeak === 0 ? 0 : value / throughputPeak * 100;
  return html`
    <div class="trend-grid" style=${`--sample-count:${history.length}`}>
      <div class="trend-chart" role="img"
        aria-label="Active session trend. Peak ${sessionPeak} sessions across ${ready.length} valid samples. ${range}">
        <header><strong>Active sessions</strong><span>peak ${sessionPeak.toLocaleString()}</span></header>
        <div class="trend-plot"><div class="trend-axis-y" aria-hidden="true"><span>${sessionPeak}</span><span>0</span></div>
          <div class="trend-bars">
            ${history.map(sample => {
              const measured = sample.state === 'ready';
              const label = measured ? `${sample.sessionsActive} sessions` : displayState(sample.state);
              return html`<span class="trend-bar ${measured ? '' : 'unavailable'}"
                style=${measured ? `--bar-height:${sessionHeight(sample.sessionsActive).toFixed(2)}%` : nothing}
                title="${label} · ${timeLabel(sample.checkedAtUnixMs)}"
                aria-hidden="true"></span>`;
            })}
          </div>
        </div>${axis}
      </div>
      ${validRates.length ? html`<div class="trend-chart" role="img"
        aria-label="${direction} throughput trend. Peak ${formatBytes(throughputPeak)} per second. ${range}">
        <header><strong>${direction === 'Aggregate' ? 'Processed throughput' : direction}</strong>
          ${latestRate != null ? html`<span>Last interval · ${formatBytes(latestRate)}/s</span>` : nothing}
        </header>
        <div class="trend-plot"><div class="trend-axis-y" aria-hidden="true"><span>${formatBytes(throughputPeak)}/s</span><span>0</span></div>
          <div class="trend-bars">
            ${history.map((sample, index) => {
              const rate = rates[index] ?? null;
              const unavailable = sample.state !== 'ready';
              return html`<span class="trend-bar traffic ${unavailable ? 'unavailable' : rate === null ? 'empty' : ''}"
                style=${`--bar-height:${trafficHeight(rate ?? 0).toFixed(2)}%`}
                title="${rate === null ? 'No rate' : `${formatBytes(rate)}/s`} · ${displayState(sample.state)} · ${timeLabel(sample.checkedAtUnixMs)}"
                aria-hidden="true"></span>`;
            })}
          </div>
        </div>${axis}
      </div>` : nothing}
    </div>
  `;
}
