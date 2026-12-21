import {html, nothing} from 'lit';
import type {JobRecord, JobSnapshot} from '../api/system-client';

function operationRow(job: JobRecord) {
  const running = job.state === 'running';
  const failed = job.state === 'failed';
  const updated = new Date(job.updatedAtUnixMs);
  const phase = {
    refreshing: 'Refreshing configuration',
    'waiting-for-control-plane': 'Waiting for Smithproxy',
    'waiting-for-revision': 'Confirming new revision',
  }[job.phase] ?? 'In progress';

  return html`<div class="job-row">
    <span><strong>Configuration refresh</strong>
      <small><time datetime=${updated.toISOString()}>${updated.toLocaleString()}</time></small>
    </span>
    ${running ? html`
      <span>${phase}<small>Deadline ${new Date(job.deadlineAtUnixMs).toLocaleString()}</small></span>
      <span class="job-progress"><progress aria-label="Configuration refresh" max="100"
        .value=${job.progressPercent}></progress><small>${job.progressPercent}%</small></span>
    ` : html`
      <span>${job.result}</span>
      <span class="system-state ${failed ? 'danger' : 'success'}">${failed ? 'Failed' : 'Succeeded'}</span>
    `}
  </div>`;
}

export function renderBackgroundOperations(snapshot: JobSnapshot, available: boolean, error?: string) {
  const received = snapshot.generatedAtUnixMs > 0;
  const ready = available && !error && received;
  // The status bar counts the entire queue. Keep all active and failed jobs
  // visible even when newer successes would push them out of a recent list.
  const newest = [...snapshot.jobs].reverse();
  const attention = newest.filter(job => job.state !== 'succeeded');
  const completed = newest.filter(job => job.state === 'succeeded');
  const recent = Math.max(0, 5 - attention.length);
  const older = completed.slice(recent);

  return html`<article class="domain-card job-card" data-system-section="operations">
    <header>
      <h3>Background operations</h3>
      ${ready ? html`<small>Updated ${new Date(snapshot.generatedAtUnixMs).toLocaleString()}</small>` : nothing}
    </header>
    ${error ? html`<p role="alert">${error}</p>` : nothing}
    ${!available && !error ? html`<p>Operation history is unavailable.</p>` : nothing}
    ${available && !error && !received ? html`<p role="status">Loading operations…</p>` : nothing}
    ${ready && !newest.length ? html`<p>No recent operations.</p>` : nothing}
    ${newest.length ? html`
      ${!ready ? html`<p class="impact">Last known states from ${new Date(snapshot.generatedAtUnixMs).toLocaleString()}.</p>` : nothing}
      <div class="job-list">
        ${attention.map(operationRow)}
        ${completed.slice(0, recent).map(operationRow)}
        ${older.length ? html`<details>
          <summary>More successful operations (${older.length})</summary>
          <div class="job-list">${older.map(operationRow)}</div>
        </details>` : nothing}
      </div>
    ` : nothing}
  </article>`;
}
