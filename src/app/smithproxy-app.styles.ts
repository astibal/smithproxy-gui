import {css} from 'lit';

// Kept separate from the application controller so page extraction does not
// leave one monolithic component containing both behavior and presentation.
export const smithproxyAppStyles = css`
  :host {
    --app-canvas: var(--st-canvas, #0c1923);
    --app-surface: var(--st-surface, #122b36);
    --app-raised: var(--st-surface-raised, #173440);
    --app-text: var(--st-text, #e8eff1);
    --app-muted: var(--st-muted, #a6bac3);
    --app-border: var(--st-border, #2c4855);
    --app-border-strong: var(--st-border-strong, #6b818c);
    --app-brand: var(--st-brand, #d99152);
    --app-on-brand: var(--st-on-brand, #20160e);
    --app-input: var(--st-input, #0c1923);
    --app-focus: var(--st-focus, #a2c3ca);
    --app-success: var(--st-success, #58d68d);
    --app-success-bg: var(--st-success-bg, #142c20);
    --app-warning: var(--st-warning, #f5b942);
    --app-warning-bg: var(--st-warning-bg, #342b1d);
    --app-danger: var(--st-danger, #ff7892);
    display: block;
    min-width: 0;
    color: var(--app-text);
    background: var(--app-canvas);
    font: 14px/1.45 Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  }

  :host([mode='standalone']) {
    min-height: 100dvh;
  }

  * { box-sizing: border-box; }
  button, input, select, textarea { font: inherit; }
  button, a, input, select, textarea { outline-color: var(--app-focus); }
  button { color: inherit; }
  summary { min-height: 24px; cursor: pointer; }

  .shell {
    display: grid;
    grid-template: minmax(0, 1fr) auto / 216px minmax(0, 1fr);
    min-height: inherit;
    height: 100dvh;
    overflow: hidden;
    background: var(--app-canvas);
  }

  :host([mode='embedded']) .shell { height: min(860px, 100dvh); }

  .sidebar {
    grid-row: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 18px 12px;
    border-right: 1px solid var(--app-border);
    background: var(--app-surface);
  }

  .brand { display: flex; gap: 10px; align-items: center; margin: 0 8px 24px; font-weight: 700; }
  .brand-mark { display: grid; width: 30px; height: 30px; place-items: center; border-radius: 4px; background: var(--app-brand); color: var(--app-on-brand); }
  nav { display: grid; gap: 4px; }
  .nav-item { position: relative; min-width: 0; }
  nav button { display: grid; grid-template-columns: 18px minmax(0, 1fr); gap: 7px; align-items: center; width: 100%; padding: 10px 42px 10px 12px; border: 0; border-radius: 3px; background: transparent; color: var(--app-muted); text-align: left; cursor: pointer; }
  nav button:hover { background: var(--app-raised); color: var(--app-text); }
  nav button[aria-current='page'] { background: var(--app-raised); color: var(--app-text); box-shadow: inset 3px 0 var(--app-brand); }
  .nav-icon { color: var(--app-muted); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; text-align: center; }
  svg.nav-icon { width: 18px; height: 18px; color: inherit; }
  .nav-label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .nav-badge { position: absolute; top: 20px; right: 10px; min-width: 20px; padding: 1px 5px; translate: 0 -50%; border: 1px solid var(--app-border); border-radius: 9px; color: var(--app-muted); font-size: 10px; font-variant-numeric: tabular-nums; pointer-events: none; text-align: center; }
  nav button[aria-current='page'] + .nav-badge { border-color: color-mix(in srgb, var(--app-brand) 55%, var(--app-border)); color: var(--app-text); }
  .nav-expand { position: absolute; right: 34px; rotate: 0deg; transition: rotate 120ms ease; }
  nav button[aria-expanded='true'] .nav-expand { rotate: 90deg; }
  .object-subnav { display: grid; gap: 2px; margin: 2px 0 6px 8px; padding-left: 5px; border-left: 1px solid var(--app-border); }
  .object-subnav[hidden] { display: none; }
  .object-subnav button { grid-template-columns: 14px minmax(0, 1fr) auto; padding: 8px; border-radius: 2px; font-size: 13px; }
  .object-subnav button[aria-current='page'] { box-shadow: none; color: var(--app-text); }
  .object-subnav .nav-count { min-width: 20px; padding: 1px 5px; border: 1px solid var(--app-border); border-radius: 9px; color: var(--app-muted); font-size: 10px; font-variant-numeric: tabular-nums; text-align: center; }

  .main { display: grid; grid-template-columns: minmax(0, 1fr); grid-template-rows: 58px minmax(0, 1fr) var(--console-height, 0px); min-width: 0; min-height: 0; }
  .shell.console-available { --console-height: 32px; }
  .shell.console-expanded { --console-height: min(46dvh, 430px); }
  .topbar { display: flex; gap: 16px; align-items: center; padding: 0 20px; border-bottom: 1px solid var(--app-border); background: color-mix(in srgb, var(--app-surface) 88%, transparent); }
  .header-tools { display: contents; }
  .header-tools button { white-space: nowrap; }
  .header-tools button.secondary:has(small) { flex: none; padding-block: 2px; }
  .header-tools small {
    display: block;
    max-width: 10ch;
    margin: auto;
    overflow: hidden;
    text-overflow: ellipsis;
    font-size: 12px;
    color: var(--app-muted);
  }
  @media (min-width: 1200px) {
    .header-tools small { max-width: 28ch; }
  }
  .topbar h1 { margin: 0; font-size: 18px; }
  .topbar p { flex: 1; margin: 0; color: var(--app-muted); }
  .config-workflow { display: flex; flex: 0 0 auto; gap: 7px; align-items: center; }
  .config-workflow button { min-height: 38px; white-space: nowrap; }
  .config-workflow .save-required { border-color: var(--app-warning); background: var(--app-warning); color: #17120a; }
  .config-workflow .restart-required { border-color: var(--app-warning); color: var(--app-warning); }
  .config-saved { color: var(--app-muted); font-size: 12px; white-space: nowrap; }
  .config-saved.compact { display: none; }
  .config-refresh { min-width: 28px; padding: 4px; border: 0; background: transparent; font-size: 19px; }
  .config-refresh:hover { background: transparent; color: var(--app-text); }
  .config-refresh.drift { color: var(--app-warning); animation: config-attention 2.4s ease-in-out infinite; }
  .auth-shell {
    display: grid;
    min-height: 100dvh;
    place-items: center;
    padding: 24px;
    background: var(--app-canvas);
  }

  .auth-card {
    display: grid;
    width: min(520px, 100%);
    gap: 18px;
    padding: 28px;
    border: 1px solid var(--app-border);
    border-radius: 5px;
    background: var(--app-surface);
  }

  .auth-card h1,
  .auth-card p {
    margin: 0;
  }

  .auth-card label {
    display: grid;
    gap: 7px;
    color: var(--app-muted);
  }

  .auth-card input {
    width: 100%;
    min-height: 42px;
    padding: 8px 10px;
    border: 1px solid var(--app-border);
    border-radius: 3px;
    background: var(--app-input);
    color: var(--app-text);
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  }

  .auth-card small {
    color: var(--app-muted);
    line-height: 1.45;
  }

  .auth-card code {
    color: var(--app-text);
  }

  .auth-card .error {
    color: var(--app-danger);
  }

  .trust-failure-card {
    width: min(680px, 100%);
  }

  .trust-failure-summary {
    margin: 0;
    border-collapse: collapse;
  }

  .trust-failure-summary th,
  .trust-failure-summary td {
    padding: 8px 12px;
    border-bottom: 1px solid var(--app-border);
    text-align: left;
  }

  .trust-failure-summary th {
    color: var(--app-muted);
    font-weight: 500;
  }

  .trust-failure-summary td {
    color: var(--app-text);
  }

  .trust-failure-detail {
    color: var(--app-danger);
  }
  @keyframes config-attention { 0%, 100% { opacity: .55; } 50% { opacity: 1; } }
  .config-toast { position: fixed; z-index: 20; top: 16px; left: 50%; width: min(440px, calc(100vw - 32px)); overflow: hidden; translate: -50% 0; border: 1px solid var(--app-warning); border-radius: 4px; background: var(--app-surface); box-shadow: 0 10px 32px #0008; }
  .config-toast-content { display: flex; gap: 14px; align-items: center; padding: 11px 13px; }
  .config-toast-content strong { flex: 1; }
  .config-toast button { padding: 2px 7px; border: 0; background: transparent; color: var(--app-muted); font-size: 18px; }
  .config-toast-progress { height: 3px; background: var(--app-warning); transform-origin: left; animation: toast-expiry 5s linear forwards; }
  @keyframes toast-expiry { from { transform: scaleX(1); } to { transform: scaleX(0); } }
  .search { width: min(300px, 32vw); padding: 8px 10px; border: 1px solid var(--app-border); border-radius: 3px; background: var(--app-input); color: var(--app-text); }

  .workspace { position: relative; min-width: 0; min-height: 0; overflow: hidden; }
  .content-layer { height: 100%; }
  .content { height: 100%; overflow: auto; padding: 22px; }
  .content:focus-visible { outline: 2px solid var(--app-focus); outline-offset: -2px; }
  .section-head { display: flex; flex-wrap: wrap; gap: 16px; align-items: end; justify-content: space-between; margin-bottom: 16px; }
  .section-head h2 { margin: 0 0 3px; font-size: 20px; }
  .section-head p { margin: 0; color: var(--app-muted); }
  .inventory-tabs { display: flex; flex-wrap: wrap; gap: 7px; margin: 0 0 14px; }
  .inventory-tabs button { min-height: 38px; padding: 8px 14px; border: 1px solid var(--app-border); border-radius: 3px; background: transparent; color: var(--app-muted); font-size: 13px; cursor: pointer; }
  .inventory-tabs button:hover { background: var(--app-raised); color: var(--app-text); }
  .inventory-tabs button[aria-pressed='true'] { border-color: var(--app-brand); background: var(--app-raised); color: var(--app-text); }
  .inventory-tabs small { color: var(--app-muted); font-variant-numeric: tabular-nums; }
  .structural-action { display: grid; max-width: 260px; gap: 4px; justify-items: end; text-align: right; }
  .object-structural-action { max-width: 520px; }
  .structural-buttons { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; }
  .structural-action small { color: var(--app-muted); }
  .list-filters { display: flex; flex-wrap: wrap; gap: 10px; align-items: end; margin: 0 0 12px; }
  .object-create-button { width: 42px; height: 38px; padding: 0; font-size: 22px; line-height: 1; }
  .object-create-button + .list-filter { margin-left: 8px; }
  .list-filter { display: grid; min-width: 150px; gap: 4px; color: var(--app-muted); font-size: 12px; }
  .list-filters > .list-filter:first-of-type { flex: 1 1 260px; }
  .list-filter input, .list-filter select,
  .gui-config-section input:not([type='checkbox']) { width: 100%; min-height: 36px; padding: 7px 9px; border: 1px solid var(--app-border); border-radius: 3px; background: var(--app-input); color: var(--app-text); }
  .session-policy { max-width: min(220px, 100%); grid-template-columns: minmax(0, 1fr); }
  .list-filter-summary { align-self: center; color: var(--app-muted); font-size: 12px; white-space: nowrap; }
  .policy-bulk-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 0 0 12px; padding: 10px 12px; border: 1px solid var(--app-border); background: var(--app-raised); }
  .policy-bulk-actions strong { margin-right: auto; }
  .policy-bulk-actions select { min-height: 34px; padding: 6px 9px; border: 1px solid var(--app-border); border-radius: 3px; background: var(--app-input); color: var(--app-text); }
  .deletion-review { flex-basis: 100%; min-width: 0; }
  .deletion-review ul { max-height: 12rem; overflow: auto; margin: 0 0 10px; padding: 0; list-style: none; }
  .deletion-review li { padding: 5px 8px; overflow-wrap: anywhere; border-bottom: 1px solid var(--app-border); }
  .deletion-review li span { display: inline-block; min-width: 90px; color: var(--app-muted); }
  .policy-bulk-actions .validation { flex-basis: 100%; }
  .policy-view-options { display: flex; gap: 8px; align-items: end; }
  .policy-view-options label { display: grid; gap: 3px; color: var(--app-muted); font-size: 11px; }
  .policy-view-options select { min-height: 34px; padding: 5px 8px; border: 1px solid var(--app-border); background: var(--app-input); color: var(--app-text); }
  .policy-bulk-primary, .policy-bulk-fields { display: flex; flex-wrap: wrap; gap: 7px; align-items: center; }
  .policy-bulk-primary { flex-basis: 100%; }
  .policy-bulk-primary:has(+ .policy-bulk-fields) { padding-bottom: 8px; border-bottom: 1px solid var(--app-border); }
  .policy-bulk-primary strong { margin-right: auto; }
  .policy-bulk-fields { flex-basis: 100%; min-width: 0; gap: 10px 20px; }
  .policy-bulk-field { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; max-width: 100%; }
  .policy-bulk-field select { min-width: 0; max-width: 100%; }
  @media (max-width: 600px) {
    .policy-bulk-field { width: 100%; }
    .policy-bulk-field select { flex: 1 1 110px; }
    .policy-bulk-field:has(button + button) select { flex-basis: 100%; }
  }
  .policy-icon-action { min-width: 34px; padding-inline: 8px; font-size: 16px; }
  .primary { padding: 8px 13px; border: 1px solid var(--app-brand); border-radius: 3px; background: var(--app-brand); color: var(--app-on-brand); font-weight: 650; cursor: pointer; }
  button:disabled { cursor: not-allowed; opacity: .55; }

  .dashboard { display: grid; align-content: start; gap: 14px; }
  .dashboard > .section-head { margin-bottom: 0; }
  .dashboard-shortcuts { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
  .dashboard-shortcuts button { width: auto; min-height: 38px; }
  .dashboard-shortcut-count {
    display: inline-flex; align-items: center; justify-content: center; min-width: 1.5rem;
    margin-left: 6px; padding: 1px 6px; border-radius: 999px;
    background: var(--app-raised); color: var(--app-muted); font-size: 12px;
    font-variant-numeric: tabular-nums;
  }
  .operational-health > summary { cursor: pointer; list-style: none; }
  .operational-health > summary::-webkit-details-marker { display: none; }
  .operational-health > summary::before { content: '›'; color: var(--app-muted); font-size: 20px; line-height: 1; }
  .operational-health[open] > summary::before { rotate: 90deg; }
  .operational-health > summary > div { margin-right: auto; }
  .diagnostic-section > summary { display: flex; gap: 12px; align-items: center; cursor: pointer; list-style: none; }
  .diagnostic-section > summary::-webkit-details-marker { display: none; }
  .diagnostic-section > summary::before { content: '›'; color: var(--app-muted); font-size: 20px; line-height: 1; }
  .diagnostic-section[open] > summary::before { rotate: 90deg; }
  .diagnostic-section > summary > div { flex: 1; min-width: 0; }
  .diagnostic-section > summary :is(h3, h4) { margin: 0; }
  .diagnostic-section > summary p { margin: 3px 0 0; color: var(--app-muted); }
  .diagnostic-content { margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--app-border); }
  .diagnostic-actions { display: flex; justify-content: flex-end; margin-bottom: 12px; }
  .management-diagnostics { grid-column: 1 / -1; }
  .management-diagnostics > summary { display: flex; gap: 12px; align-items: center; cursor: pointer; list-style: none; }
  .management-diagnostics > summary::-webkit-details-marker { display: none; }
  .management-diagnostics > summary::before { content: '›'; color: var(--app-muted); font-size: 20px; line-height: 1; }
  .management-diagnostics[open] > summary::before { rotate: 90deg; }
  .management-diagnostics > summary > div { flex: 1; min-width: 0; }
  .management-diagnostics > summary h3 { margin: 0; }
  .management-diagnostics > summary p { margin: 3px 0 0; color: var(--app-muted); }
  .management-diagnostics-actions { display: flex; justify-content: flex-end; margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--app-border); }
  .management-diagnostics-grid { display: grid; grid-template-columns: repeat(2, minmax(260px, 1fr)); gap: 12px; margin-top: 14px; padding-top: 14px; border-top: 1px solid var(--app-border); }
  .management-diagnostics-grid .domain-card { margin: 0; background: var(--app-canvas); }
  .management-diagnostics-stream { grid-column: 1 / -1; }
  .metric-grid { display: grid; grid-template-columns: repeat(4, minmax(150px, 1fr)); gap: 12px; }
  .metric, .monitor-panel { border: 1px solid var(--app-border); border-radius: 4px; background: var(--app-surface); }
  .metric { min-height: 116px; padding: 15px 16px; }
  .metric-action { appearance: none; color: inherit; font: inherit; text-align: left; width: 100%; cursor: pointer; }
  .metric-action:hover { border-color: var(--app-accent); background: var(--app-surface-hover); }
  .metric-action:focus-visible { outline: 2px solid var(--app-accent); outline-offset: 2px; }
  .metric-label { color: var(--app-muted); font-size: 12px; font-weight: 650; letter-spacing: .03em; text-transform: uppercase; }
  .metric-value { display: block; margin-top: 8px; font-size: 25px; font-weight: 700; }
  .metric-value.success { color: var(--app-success); }
  .metric-value.warning { color: var(--app-warning); }
  .metric-value.danger { color: var(--app-danger); }
  .metric-note { display: block; margin-top: 5px; color: var(--app-muted); font-size: 12px; }
  .traffic-summary .metric-note { overflow-wrap: anywhere; }
  .neighbor-table, .interface-inventory, .role-rules { container-type: inline-size; }
  .role-heading, .interception-heading { flex-wrap: wrap; }
  .interception-heading > div:first-child { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .role-heading > div { flex: 1 1 280px; }
  .role-heading button { white-space: nowrap; }
  .role-priority { grid-column: 1 / -1; overflow-wrap: anywhere; }
  .role-rules button.transport-link { max-width: 100%; overflow-wrap: anywhere; text-align: right; }
  .role-rules td { overflow-wrap: anywhere; }
  @container (max-width: 560px) {
    .role-rules thead { position: absolute; clip-path: inset(50%); }
    .role-rules tbody tr {
      display: grid;
      grid-template-columns: auto minmax(0, 1fr) minmax(0, 1fr);
      gap: 6px 10px;
      padding: 10px;
    }
    .role-rules tbody tr + tr { border-top: 1px solid var(--app-border); }
    .role-rules tbody td { border: 0; padding: 0; text-align: left; }
    .role-rules tbody td:first-child { grid-row: 1 / 3; color: var(--app-muted); }
    .role-rules tbody td:last-child { grid-area: 1 / 3; text-align: right; }
    .role-rules tbody td:nth-child(4) { text-align: right; }
    .role-rules tbody td[colspan] { grid-column: 1 / -1; text-align: left; }
  }
  .list-filters.interface-filters { margin: 0; }
  .interface-inventory summary { cursor: pointer; }
  .interface-inventory small { overflow-wrap: anywhere; display: block; color: var(--app-muted); }
  .interface-addresses { display: grid; gap: 6px; }
  .interface-address code { overflow-wrap: anywhere; }
  @container (max-width: 720px) {
    .interface-inventory thead { position: absolute; clip-path: inset(50%); }
    .interface-inventory tbody tr { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); padding: 10px; gap: 8px; }
    .interface-inventory tbody tr + tr { border-top: 1px solid var(--app-border); }
    .interface-inventory tbody td { border: 0; padding: 0; overflow-wrap: anywhere; }
    .interface-inventory tbody td:nth-child(3), .interface-inventory tbody td:last-child {
      grid-column: 1 / -1;
      text-align: left;
    }
  }
  .neighbor-summary { color: var(--app-muted); line-height: 1.5; }
  .neighbor-filters { margin: 0; }
  .neighbor-filters + .list-filter-summary { white-space: normal; }
  .neighbor-results { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .neighbor-results:has(button) {
    position: sticky;
    top: 0;
    z-index: 1;
    background: var(--app-canvas);
    padding-block: 4px;
  }
  .neighbor-results > span { margin-right: auto; }
  .table.neighbor-table { margin-top: 0; }
  .neighbor-table td { overflow-wrap: anywhere; }
  .neighbor-table summary { cursor: pointer; white-space: nowrap; }
  .neighbor-table details div { color: var(--app-muted); font-size: 12px; margin-top: 4px; }
  @container (max-width: 720px) {
    .neighbor-table thead { position: absolute; clip-path: inset(50%); }
    .neighbor-table tbody tr { display: grid; padding: 10px; gap: 5px; }
    .neighbor-table tbody tr + tr { border-top: 1px solid var(--app-border); }
    .neighbor-table tbody td { display: flex; justify-content: space-between; gap: 8px; border: 0; padding: 0; }
    .neighbor-table td[data-label]::before { content: attr(data-label); color: var(--app-muted); flex: none; }
  }
  .interface-name { display: grid; gap: 2px; }
  .diagnostic-table td:last-child { text-align: right; font-variant-numeric: tabular-nums; }
  .monitor-panel { padding: 16px; }
  .monitor-panel h3 { margin: 0; font-size: 15px; }
  .monitor-panel p { margin: 4px 0 0; color: var(--app-muted); }
  .probe-history { display: grid; grid-template-columns: repeat(60, minmax(3px, 1fr)); gap: 3px; height: 52px; margin-top: 16px; align-items: end; }
  .probe { min-height: 12px; height: 100%; border-radius: 1px; background: var(--app-border); }
  .probe.ready { background: var(--app-success); }
  .probe.starting, .probe.unreachable, .probe.unconfigured { background: var(--app-warning); }
  .probe.unauthorized, .probe.error { background: var(--app-danger); }
  .runtime-heading.history-heading { align-items: center; flex-wrap: wrap; gap: 8px; }
  .history-switch {
    margin: -4px 0 -4px auto;
    min-height: 26px;
    padding: 2px 8px;
    border: 1px solid var(--app-border);
    border-radius: 3px;
    background: var(--app-raised);
    color: var(--app-text);
    cursor: pointer;
  }
  .history-switch:hover { border-color: var(--app-brand); }
  .sample-scroll { max-height: 260px; overflow: auto; margin-top: 16px; }
  .sample-scroll table { width: 100%; border-collapse: collapse; font-size: 13px; font-variant-numeric: tabular-nums; }
  .sample-scroll :is(th, td) { padding: 7px; text-align: right; border-bottom: 1px solid var(--app-border); }
  .sample-scroll th:first-child { text-align: left; }
  .sample-scroll small { font-weight: normal; color: var(--app-muted); }
  .sample-scroll tbody th { font-weight: normal; color: var(--app-muted); }
  .sample-scroll thead th { position: sticky; top: 0; background: var(--app-raised); }
  .trend-grid { display: grid; grid-template-columns: repeat(2, minmax(260px, 1fr)); gap: 14px; margin-top: 16px; }
  .trend-chart { min-width: 0; padding: 13px; border: 1px solid var(--app-border); background: var(--app-canvas); }
  .trend-chart header { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; }
  .trend-chart header strong { font-size: 13px; }
  .trend-chart header span { color: var(--app-muted); font-size: 12px; }
  .trend-plot { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 7px; align-items: stretch; margin-top: 12px; }
  .trend-axis-y { display: flex; flex-direction: column; justify-content: space-between; color: var(--app-muted); font-size: 10px; font-variant-numeric: tabular-nums; text-align: right; }
  .trend-chart:only-child { grid-column: 1 / -1; }
  .trend-bars { display: grid; grid-auto-flow: column; grid-auto-columns: minmax(0, 1fr); align-items: end; gap: min(2px, calc(30% / var(--sample-count))); height: 100px; border-bottom: 1px solid var(--app-border); }
  .trend-axis-x { display: flex; justify-content: space-between; margin: 4px 0 0 36px; color: var(--app-muted); font-size: 10px; }
  .trend-axis-x time:last-child { text-align: right; }
  .trend-bar { height: max(2px, var(--bar-height)); background: var(--app-brand); opacity: .88; }
  .trend-bar.traffic { background: var(--app-success); }
  .trend-bar.unavailable { height: 100%; background: repeating-linear-gradient(135deg, var(--app-danger) 0 2px, transparent 2px 5px); opacity: .65; }
  .trend-bar.empty { height: 2px; background: var(--app-border); opacity: .55; }
  .scope-note { padding: 12px 14px; border-left: 3px solid var(--app-brand); background: var(--app-raised); color: var(--app-muted); }
  .runtime-summary { display: grid; gap: 12px; }
  #listener-workload { scroll-margin-block-start: 12px; }
  .runtime-heading { display: flex; gap: 16px; align-items: end; justify-content: space-between; }
  .runtime-heading h3 { margin: 0; font-size: 16px; }
  #observed-connections .runtime-heading h3 { overflow-wrap: anywhere; }
  .runtime-heading p { margin: 3px 0 0; color: var(--app-muted); }
  .runtime-state { color: var(--app-muted); font-size: 12px; }
  .runtime-state.success { color: var(--app-success); }
  .runtime-state.warning { color: var(--app-warning); }
  .runtime-state.danger { color: var(--app-danger); }
  /* Keep the scrollable dashboard from shrinking the table below its rows. */
  .dashboard:has(> .traffic-listeners) { grid-auto-rows: max-content; }
  .traffic-listeners th[aria-sort="descending"]::after { content: " ↓"; }
  .traffic-listeners, .traffic-summary { container-type: inline-size; }
  @container (max-width: 620px) {
    .traffic-summary .metric-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
    .traffic-summary .metric { min-height: 0; padding: 10px; overflow-wrap: anywhere; }
    .traffic-summary .metric-value { font-size: 20px; }
  }
  @container (min-width: 520px) and (max-width: 700px) {
    .traffic-listeners .listener-table :is(th, td) { padding: 9px 6px; overflow-wrap: anywhere; }
  }
  @container (width < 520px) {
    .traffic-listeners thead { position: absolute; clip-path: inset(50%); }
    .traffic-listeners tbody tr { display: grid; padding: 12px; gap: 6px; }
    .traffic-listeners tbody tr + tr { border-top: 1px solid var(--app-border); }
    .traffic-listeners tbody td { border: 0; padding: 0; overflow-wrap: anywhere; }
    .traffic-listeners td[data-label] { display: flex; justify-content: space-between; gap: 8px; }
    .traffic-listeners td[data-label]::before { content: attr(data-label); color: var(--app-muted); }
  }
  .listener-table { width: 100%; border-collapse: collapse; }
  .listener-table th, .listener-table td { padding: 11px 13px; border-bottom: 1px solid var(--app-border); text-align: right; }
  .listener-table th:first-child, .listener-table td:first-child { text-align: left; }
  .listener-table th { color: var(--app-muted); font-size: 12px; font-weight: 600; }
  .listener-table tbody tr:last-child td { border-bottom: 0; }
  .listener-table tr.listener-idle td { color: var(--app-muted); }
  .listener-table tr.muted td { color: var(--app-muted); }
  .listener-table tr.listener-unused { opacity: .62; }
  .health-link { padding: 0; border: 0; background: transparent; color: var(--app-text);
    font: inherit; font-weight: 650; cursor: pointer; }
  .health-link::after { content: ' ›'; color: var(--app-muted); }
  .health-link:hover { color: var(--app-brand); }
  .transport-link { padding: 3px 0; min-height: 28px; border: 0; background: transparent; color: var(--app-brand); font: inherit; text-decoration: underline; cursor: pointer; }
  .session-sort { padding: 2px 0; min-height: 28px; border: 0; background: transparent; font: inherit; white-space: nowrap; cursor: pointer; }
  .session-sort:hover, th[aria-sort] .session-sort { color: var(--app-text); text-decoration: underline; }
  .session-inspect { padding: 4px 8px; border: 1px solid var(--app-border); border-radius: 2px;
    background: transparent; color: var(--app-text); cursor: pointer; }
  .monitoring-totals { display: flex; flex-wrap: wrap; gap: 4px 16px; }
  .monitoring-totals span { color: var(--app-muted); }
  .connection-list, .transport-summary { container-type: inline-size; }
  .connection-list td[data-label], .transport-summary td { overflow-wrap: anywhere; }
  .connection-list td:is([data-label="Rate"], [data-label="Last rate"], [data-label="Transferred"]) { white-space: nowrap; }
  @container (min-width: 961px) and (max-width: 1160px) {
    .connection-list :is(th, td) { padding-inline: 7px; }
  }
  @container (min-width: 961px) {
    .connection-list td > code { display: inline-block; min-width: 17ch; }
    .connection-list td[data-label="Policy"] { min-width: 9ch; }
    .connection-list td[data-label="Seen"] { min-width: 10ch; }
  }
  .transport-summary th .compact { display: none; }
  @container (max-width: 400px) {
    .transport-summary th span { display: none; }
    .transport-summary th .compact { display: inline; }
  }
  @container (max-width: 580px) {
    .transport-summary th, .transport-summary td { padding: 6px 3px; font-size: 12px; }
    .transport-summary th { overflow-wrap: normal; }
  }
  @container (max-width: 960px) {
    .connection-list :is(table, thead, tbody) { display: block; }
    .connection-list thead tr { display: flex; justify-content: flex-end; }
    .connection-list th { padding: 4px 10px; border: 0; }
    .connection-list th:not([scope]) { position: absolute; clip-path: inset(50%); }
    .connection-list tbody tr {
      display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px 16px;
      padding: 10px; border-top: 1px solid var(--app-border);
    }
    .connection-list tbody td { border: 0; padding: 0; min-width: 0; }
    .connection-list td[colspan] { grid-column: 1 / -1; text-align: left; }
    .connection-list td:last-child:not([colspan]) { grid-area: 1 / 2; }
    .connection-list td[data-label] { display: flex; justify-content: space-between; gap: 6px; }
    .connection-list td[data-label]::before { content: attr(data-label); color: var(--app-muted); flex: none; }
    .connection-list td code { min-width: 0; }
  }
  @container (max-width: 660px) {
    .connection-list td[data-label] { grid-column: 1 / -1; }
  }
  .session-detail-cell { padding: 0 !important; text-align: left !important; }
  .session-detail { margin: 0; display: grid; grid-template-columns: repeat(4, minmax(130px, 1fr)); gap: 1px;
    padding: 1px; background: var(--app-border); }
  .session-detail div { display: grid; gap: 3px; min-width: 0; padding: 10px 12px;
    background: var(--app-canvas); }
  .session-detail time span { display: inline-block; max-width: 100%; }
  .session-detail dt { color: var(--app-muted); font-size: 11px; }
  .session-detail dd { min-width: 0; margin: 0; overflow-wrap: anywhere; }
  @container (max-width: 960px) {
    .session-detail { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .session-detail .session-context { display: none; }
    .session-detail div:last-child { grid-column: 1 / -1; }
  }
  @container (max-width: 480px) {
    .session-detail div { padding: 7px 8px; }
  }
  .listener-before { display: block; margin-top: 3px; font-size: 12px; color: var(--app-muted); }
  .listener-name { font-weight: 650; }
  .dashboard:has(> .diagnostic-section) { grid-template-columns: minmax(0, 1fr); }
  :is(.collector-table, .health-table) { container-type: inline-size; margin-top: 14px; }
  :is(.collector-table, .health-table) td { overflow-wrap: anywhere; }
  @container (max-width: 760px) {
    :is(.collector-table, .health-table) thead { position: absolute; clip-path: inset(50%); }
    :is(.collector-table, .health-table) tbody tr { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; padding: 12px; }
    :is(.collector-table, .health-table) tbody tr + tr { border-top: 1px solid var(--app-border); }
    :is(.collector-table, .health-table) tbody td { border: 0; padding: 0; text-align: left; }
    .health-table tbody tr { align-items: center; }
    .health-table tbody td:nth-child(even) { text-align: right; }
    .collector-table td:first-child, .collector-table td:last-child { grid-column: 1 / -1; }
    :is(.collector-table, .health-table) td[data-label]::before { display: block; content: attr(data-label); color: var(--app-muted); font-size: 12px; }
    :is(.collector-table, .health-table) .health-link { min-height: 32px; text-align: left; }
  }
  .metrics-message { padding: 11px 13px; border: 1px solid var(--app-border); border-radius: 3px; color: var(--app-muted); }
  .privacy-note { padding: 10px 13px; border-left: 3px solid var(--app-success); background: var(--app-success-bg); color: var(--app-muted); }
  .address-insight { display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; justify-content: space-between; padding: 9px 12px; border-left: 3px solid var(--app-success); background: var(--app-success-bg); color: var(--app-muted); }
  .address-insight[data-valid="false"] { border-left-color: var(--app-warning); background: var(--app-warning-bg); }
  .address-insight .secondary { padding: 5px 10px; }
  .origin-note { padding: 9px 11px; border-left: 3px solid var(--app-warning); background: var(--app-warning-bg); color: var(--app-muted); font-size: 12px; }
  .origin-note strong { color: var(--app-text); }
  .origin-card { margin-top: 10px; padding: 12px; border: 1px solid color-mix(in srgb, var(--app-warning) 45%, var(--app-border)); border-radius: 2px; background: var(--app-warning-bg); }
  .origin-head { display: flex; gap: 12px; align-items: center; justify-content: space-between; }
  .origin-head code { overflow-wrap: anywhere; color: var(--app-text); font-weight: 700; }
  .origin-owner { color: var(--app-muted); font-size: 12px; }
  .origin-owner.locked, .origin-active { color: var(--app-warning); font-weight: 700; }
  .origin-chain { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 1px; margin: 12px 0 0; padding: 0; list-style: none; background: var(--app-border); }
  .origin-step { display: grid; min-width: 0; gap: 4px; padding: 10px; background: var(--app-surface); }
  .origin-step.effective { background: color-mix(in srgb, var(--app-success-bg) 70%, var(--app-surface)); }
  .origin-step.pending { border: 1px dashed var(--app-brand); }
  .origin-kind { color: var(--app-muted); font-size: 10px; font-weight: 700; letter-spacing: .05em; text-transform: uppercase; }
  .origin-value, .origin-id { overflow-wrap: anywhere; color: var(--app-text); }
  .origin-id { font-size: 12px; }
  .logs-content { grid-auto-rows: max-content; }
  .event-list { container-type: inline-size; display: grid; overflow: hidden; border: 1px solid var(--app-border); border-radius: 4px; background: var(--app-surface); }
  .event-row { display: grid; grid-template-columns: 150px 78px minmax(180px, 1fr) 254px; gap: 14px; align-items: center; padding: 12px 14px; border-bottom: 1px solid var(--app-border); }
  .event-row:last-child { border-bottom: 0; }
  .event-time, .event-source { color: var(--app-muted); font-size: 12px; }
  .event-context { min-width: 0; text-align: right; }
  .event-context .audit-details { margin-top: 3px; }
  .event-context .audit-details summary { margin-left: auto; }
  .event-context .audit-details dl { text-align: left; }
  .event-severity { font-size: 12px; font-weight: 700; letter-spacing: .03em; text-transform: uppercase; }
  .event-severity:is([data-tone=info], [data-tone=succeeded]) { color: var(--app-success); }
  .event-severity:is([data-tone=notice], [data-tone=warning], [data-tone=conflict]) { color: var(--app-warning); }
  .event-severity:is([data-tone=error], [data-tone=critical], [data-tone=rejected]) { color: var(--app-danger); }
  .event-filters { display: flex; flex-wrap: wrap; gap: 8px; margin: 14px 0; }
  .event-filters button[aria-pressed='true'] { border-color: var(--app-brand); color: var(--app-text); }
  .logs-content .privacy-note, .logs-content .origin-note { padding-block: 7px; }
  .log-safety-note { display: block; margin-top: 4px; color: var(--app-muted); font-size: 12px; }
  .logs-content .event-filters { gap: 6px; margin: 4px 0; }
  .logs-content:has(.audit-pages) { scroll-padding-top: 56px; }
  .logs-content .audit-pages {
    position: sticky; top: 0; z-index: 1; align-items: center; flex-wrap: nowrap;
    background: var(--app-canvas); padding: 5px 0;
    box-shadow: 0 -22px var(--app-canvas);
  }
  .audit-pages .list-filter-summary {
    display: flex; flex-wrap: wrap; column-gap: 4px; justify-content: center; white-space: normal;
  }
  .audit-cached { color: var(--app-warning); }
  .logs-content .event-filters button { min-height: 30px; padding: 4px 9px; }
  .logs-content .event-row, .logs-content .audit-row { padding-block: 8px; }
  .audit-row { display: grid; grid-template-columns: 150px 82px minmax(180px, 1fr); gap: 14px; align-items: start; padding: 12px 14px; border-bottom: 1px solid var(--app-border); }
  .audit-row:last-child { border-bottom: 0; }
  .audit-operation { min-width: 0; }
  .audit-operation small, .audit-path { display: block; margin-top: 4px; color: var(--app-muted); }
  .audit-path { overflow-wrap: anywhere; font-size: 12px; }
  .audit-details { margin-top: 7px; color: var(--app-muted); font-size: 12px; }
  .audit-details summary { width: fit-content; cursor: pointer; }
  .audit-details dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 4px 10px; margin: 8px 0 0; }
  .audit-details dt, .audit-details dd { margin: 0; }
  .audit-details code { overflow-wrap: anywhere; color: var(--app-muted); }
  @container (max-width: 760px) {
    .event-row { grid-template-columns: minmax(110px, 1fr) 72px; }
    .event-row > strong { grid-column: 1 / -1; }
    .event-context { grid-column: 1 / -1; text-align: left; }
    .event-context .audit-details summary { margin-left: 0; }
  }
  @container (max-width: 520px) {
    .audit-row { grid-template-columns: minmax(110px, 1fr) 82px; }
    .audit-operation { grid-column: 1 / -1; }
  }
  .alert-list { display: grid; margin-top: 14px; border: 1px solid var(--app-border); background: var(--app-surface); }
  .alert-row { display: grid; grid-template-columns: 76px minmax(0, 1fr) auto; gap: 14px; align-items: center; padding: 12px 14px; border-left: 3px solid var(--app-warning); border-bottom: 1px solid var(--app-border); }
  .alert-row:last-child { border-bottom: 0; }
  .alert-row.critical { border-left-color: var(--app-danger); }
  .alert-row p { margin: 3px 0 0; color: var(--app-muted); }
  .alert-action { min-height: 30px; padding: 4px 10px; white-space: nowrap; }
  .incident-list { display: grid; margin-top: 14px; border: 1px solid var(--app-border); background: var(--app-surface); }
  .incident-row { display: grid; grid-template-columns: 150px minmax(150px, 1fr) 110px 100px; gap: 14px; align-items: center; padding: 12px 14px; border-left: 3px solid var(--app-muted); border-bottom: 1px solid var(--app-border); }
  .incident-row:last-child { border-bottom: 0; }
  .incident-row.active { border-left-color: var(--app-danger); background: color-mix(in srgb, var(--app-danger) 10%, var(--app-surface)); }
  .incident-state { min-width: 0; }
  .incident-state strong, .incident-state small { display: block; }
  .incident-state small, .incident-time, .incident-duration { color: var(--app-muted); font-size: 12px; }
  .incident-state small { overflow: hidden; margin-top: 3px; text-overflow: ellipsis; white-space: nowrap; }
  .incident-duration { text-align: right; }

  .card-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 12px; }
  .domain-card { padding: 16px; border: 1px solid var(--app-border); border-radius: 4px; background: var(--app-surface); }
  .domain-card header { display: flex; gap: 12px; align-items: start; justify-content: space-between; }
  .domain-card h3 { margin: 0; font-size: 16px; }
  .domain-card p { margin: 5px 0 0; color: var(--app-muted); }
  .domain-card dl { display: grid; grid-template-columns: 1fr auto; gap: 8px 16px; margin: 18px 0 0; }
  .domain-card dt { color: var(--app-muted); }
  .domain-card dd { margin: 0; font-variant-numeric: tabular-nums; text-align: right; }
  .row.object-row {
    grid-template-columns: minmax(0, 1fr) 115px minmax(0, 1.5fr) 100px;
    overflow-wrap: anywhere;
  }
  .uses-label { position: absolute; clip-path: inset(50%); }
  .draft-uses { display: block; color: var(--app-muted); }
  @container (max-width: 700px) {
    .row.usage-heading { display: none; }
    .uses-label { position: static; clip-path: none; }
    .row.object-row { grid-template-columns: minmax(0, 1fr) minmax(0, 38%); gap: 6px 12px; }
    .object-row > :nth-child(even) { justify-self: end; justify-content: end; text-align: right; }
    .object-row > :nth-child(3) { color: var(--app-muted); }
    .object-row .object-value { white-space: normal; }
    .search-results .row.heading, .search-results .object-row > :last-child { display: none; }
    .search-results .object-value { grid-column: 1 / -1; overflow-wrap: anywhere; }
  }
  .object-value { overflow: hidden; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; text-overflow: ellipsis; white-space: nowrap; }
  .object-section { border: 1px solid var(--app-border); background: var(--app-surface); }
  .object-section + .object-section { margin-top: 12px; }
  .object-section > summary { display: flex; gap: 12px; align-items: center; padding: 11px 13px; }
  .object-section > summary::before { content: '›'; color: var(--app-muted); font-size: 18px; line-height: 1; rotate: 0deg; transition: rotate 120ms ease; }
  .object-section[open] > summary::before { rotate: 90deg; }
  .object-section > summary:hover { background: var(--app-raised); }
  .object-section[open] > summary { border-bottom: 1px solid var(--app-border); }
  .object-section > summary h3 { flex: 1; margin: 0; font-size: 15px; }
  .object-section > summary small { color: var(--app-muted); font-variant-numeric: tabular-nums; }
  .object-section > .table, .search-results { container-type: inline-size; }
  .search-results button { scroll-margin-block: 6px; }
  .search-results button:focus-visible { outline: 2px solid var(--app-focus); outline-offset: -2px; }
  .object-section > .table { border: 0; }
  .object-section-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; padding: 10px 12px; }
  .system-grid { display: grid; grid-template-columns: repeat(2, minmax(260px, 1fr)); gap: 12px; }
  .system-grid .domain-card header { flex-wrap: wrap; }
  .system-grid .domain-card dl { grid-template-columns: minmax(0, 2fr) minmax(0, 3fr); }
  .system-grid .domain-card dt { overflow-wrap: anywhere; }
  .system-grid .domain-card dd { overflow-wrap: anywhere; }
  .capture-settings, .integration-settings { grid-column: 1 / -1; }
  .capture-settings .preflight-actions { align-items: center; }
  .summary-groups {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 290px), 1fr));
    gap: 20px;
    margin-top: 16px;
  }
  .summary-groups h4 { margin: 0; padding-top: 12px; border-top: 1px solid var(--app-border); }
  .capture-settings h4 { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .system-grid .summary-groups dl { margin-top: 12px; }
  .system-grid .capture-settings dl { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }
  .system-grid .job-card { grid-column: 1 / -1; }
  /* Only an active archive file selection survives a System tab change. */
  .system-grid:not([data-view='configuration']) > [data-system-section='configuration'] { display: none; }
  .archive-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-top: 16px; }
  :is(.archive-actions, .archive-resource-actions) a.secondary { color: var(--app-text); text-decoration: none; }
  :is(.archive-actions, .archive-resource-actions) a.secondary:hover { text-decoration: underline; }
  .backup-picker { display: grid; gap: 5px; min-width: 0; max-width: 100%; }
  .archive-actions input[type='file'] { max-width: 100%; min-width: min(100%, 280px); color: var(--app-muted); }
  .archive-confirm { display: flex; gap: 8px; align-items: start; margin-top: 14px; color: var(--app-muted); }
  .archive-confirm input { margin-top: 2px; }
  .archive-restored { margin-top: 12px; overflow-wrap: anywhere; }
  .archive-restored strong { display: block; margin-top: 6px; color: var(--app-text); }
  .archive-comparison { margin: 12px 0 0; }
  .archive-hashes { margin-top: 10px; color: var(--app-muted); }
  .archive-hashes .revision-value { display: block; overflow-wrap: anywhere; margin-top: 6px; }
  .archive-hashes summary { width: fit-content; cursor: pointer; }
  .system-grid .archive-hashes dl { grid-template-columns: minmax(0, 1fr); gap: 4px; margin-top: 10px; }
  .archive-hashes code { color: var(--app-text); user-select: all; }
  .system-grid .archive-hashes dd { text-align: left; margin-bottom: 6px; }
  .archive-filter { margin: 12px 0 0; }
  .archive-filter > .list-filter:first-of-type { flex-basis: 160px; }
  .archive-pager { display: flex; gap: 6px; margin-left: auto; }
  .archive-filter input { min-width: 0; }
  .archive-resources { max-height: 190px; overflow: auto; margin-top: 14px; border: 1px solid var(--app-border); }
  .archive-resource { display: grid; grid-template-columns: minmax(180px, 1fr) auto auto; gap: 12px; align-items: center; padding: 7px 10px; border-bottom: 1px solid var(--app-border); }
  .archive-resource:last-child { border-bottom: 0; }
  .archive-resource code { overflow-wrap: anywhere; }
  .resource-target { white-space: pre-wrap; overflow-wrap: anywhere; }
  .archive-resource span { color: var(--app-muted); font-variant-numeric: tabular-nums; }
  .archive-removal {
    display: flex; flex-wrap: wrap; align-items: center; gap: 8px;
    margin-top: 12px; overflow-wrap: anywhere;
  }
  .archive-removal span { flex: 1 1 280px; min-width: 0; }
  .archive-removal .danger {
    padding: 8px 13px; border-radius: 3px; cursor: pointer;
    background: transparent; color: var(--app-danger); border: 1px solid currentColor;
  }
  .archive-resource-actions { display: flex; gap: 6px; }
  .archive-resource-actions .secondary, .archive-resource-actions .danger { padding: 4px 8px; }
  .archive-resource-editor { display: grid; grid-template-columns: minmax(190px, 1fr) minmax(220px, 1fr) auto; gap: 8px; align-items: center; margin-top: 14px; }
  .archive-resource-editor:not(.gui-config-editor) { align-items: end; }
  .archive-resource-editor:not(.gui-config-editor) label { display: grid; min-width: 0; gap: 5px; }
  .archive-resource-editor:not(.gui-config-editor) input { width: 100%; min-width: 0; }
  .archive-resource-editor:not(.gui-config-editor) input[type=text] {
    background: var(--app-input); color: var(--app-text); padding: 8px; border: 1px solid var(--app-border);
  }
  .gui-config-editor { grid-template-columns: repeat(2, minmax(240px, 1fr)); align-items: end; }
  .gui-config-editor label { display: grid; gap: 6px; min-width: 0; }
  .gui-config-editor input { width: 100%; min-width: 0; }
  .gui-config-editor > .metrics-message, .gui-config-editor > .metric-note,
  .gui-config-editor > .archive-actions { grid-column: 1 / -1; }
  .gui-config-section { grid-column: 1 / -1; min-width: 0; margin: 0; padding: 14px; border: 1px solid var(--app-border); }
  .gui-config-section input[aria-invalid='true'] { outline: 2px solid var(--app-danger); outline-offset: 1px; }
  .gui-changes { margin-top: 12px; }
  .gui-changes summary { cursor: pointer; }
  .gui-changes h4 { margin: 14px 0 4px; }
  .gui-change {
    display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 4px 12px;
    padding: 8px 0; border-top: 1px solid var(--app-border);
  }
  .gui-change button {
    grid-column: 1 / -1; justify-self: start; padding: 4px 0; border: 0; background: transparent;
    color: var(--app-text); text-align: left; text-decoration: underline; text-underline-offset: 3px; cursor: pointer;
  }
  .gui-change details { grid-column: 1 / -1; }
  .gui-change span { color: var(--app-muted); }
  .gui-change code { overflow-wrap: anywhere; user-select: all; }
  .gui-validation {
    display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 12px;
    color: var(--app-danger);
  }
  .gui-field-error { color: var(--app-danger); }
  .gui-config-toggle .gui-field-error { grid-column: 2; }
  .gui-config-section legend { padding: 0 6px; font-weight: 650; }
  .gui-config-fields { display: grid; grid-template-columns: repeat(2, minmax(220px, 1fr)); gap: 12px; align-items: start; }
  .gui-config-fields > p { grid-column: 1 / -1; margin: 0; }
  .gui-config-editor .gui-config-toggle { grid-column: 1 / -1; grid-template-columns: auto minmax(0, 1fr); gap: 8px; align-items: start; color: var(--app-muted); }
  .gui-config-toggle input { width: auto; margin-top: 2px; }
  .administrator-password { grid-template-columns: repeat(2, minmax(0, 1fr)); align-items: start; }
  .administrator-password label:first-child { grid-column: 1 / -1; max-width: 440px; }
  .administrator-password input {
    padding: 8px; background: var(--app-input); color: var(--app-text);
    border: 1px solid var(--app-border); border-radius: 3px;
  }
  .administrator-password input:read-only { background: transparent; color: var(--app-muted); }
  .administrator-password input[aria-invalid=true] { border-color: var(--app-danger); }
  .administrator-password input[aria-invalid=true] + small,
  .administrator-password .danger { color: var(--app-danger); }
  .administrator-password .archive-actions { margin-top: 4px; }
  .administrator-keys { grid-column: 1 / -1; overflow-wrap: anywhere; }
  .administrator-keys textarea {
    width: 100%; min-width: 0; resize: vertical; padding: 9px;
    font: 13px/1.5 monospace; background: var(--app-input); color: var(--app-text);
    border: 1px solid var(--app-border); border-radius: 3px;
  }
  .administrator-filter { display: flex; flex-wrap: wrap; flex: 1 1 430px; min-width: 0; align-items: end; gap: 8px; }
  .administrator-filter .list-filter { flex: 1 1 120px; min-width: 0; }
  .administrator-filter select, .administrator-filter input { min-width: 0; }
  .administrator-list { container-type: inline-size; display: grid; margin-top: 12px; }
  .administrator-row {
    display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 10px;
    align-items: center; padding: 12px 0; border-top: 1px solid var(--app-border);
  }
  .administrator-identity {
    display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 4px 10px;
  }
  [data-system-section="administrators"] code { overflow-wrap: anywhere; }
  .administrator-identity small { grid-column: 1 / -1; color: var(--app-muted); }
  .administrator-row button { min-height: 30px; padding: 3px 8px; }
  .administrator-actions { display: flex; flex-wrap: wrap; gap: 6px; }
  @container (max-width: 900px) {
    .administrator-row { grid-template-columns: minmax(0, 1fr); }
  }
  @container (max-width: 560px) {
    .administrator-actions { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .administrator-actions button { min-height: 38px; font-size: 13px; }
  }
  .job-list { container-type: inline-size; display: grid; gap: 8px; margin-top: 16px; }
  .job-row { display: grid; grid-template-columns: minmax(0, .9fr) minmax(0, 1.2fr) minmax(128px, .7fr); overflow-wrap: anywhere; gap: 14px; align-items: center; padding: 10px 12px; border: 1px solid var(--app-border); background: var(--app-canvas); }
  .job-row small { display: block; color: var(--app-muted); }
  .job-progress { display: grid; grid-template-columns: minmax(80px, 1fr) 38px; gap: 8px; align-items: center; }
  @container (max-width: 500px) {
    .job-row { grid-template-columns: minmax(0, 1fr); gap: 7px; }
  }
  .job-progress progress { width: 100%; accent-color: var(--app-brand); }

  .table { overflow: hidden; border: 1px solid var(--app-border); border-radius: 4px; background: var(--app-surface); }
  .interception-panel { min-width: 0; overflow-wrap: anywhere; }
  .interception-panel .listener-table :is(th, td) { white-space: normal; }
  .network-listeners { min-width: 0; }
  .network-config-table { margin-top: 12px; overflow-x: auto; }
  .row { display: grid; grid-template-columns: minmax(130px, 1.2fr) minmax(130px, 1fr) minmax(110px, 1fr) 90px 80px; gap: 16px; align-items: center; width: 100%; padding: 12px 14px; border: 0; border-bottom: 1px solid var(--app-border); background: transparent; text-align: left; cursor: pointer; }
  .row:last-child { border-bottom: 0; }
  .row:not(.heading):hover { background: var(--app-raised); }
  .row.heading { color: var(--app-muted); font-size: 12px; cursor: default; }
  .row strong { font-weight: 650; }
  .policy-table-row { display: grid; grid-template-columns: 42px minmax(0, 1fr); border-bottom: 1px solid var(--app-border); }
  .policy-table-row:last-child { border-bottom: 0; }
  .policy-table-row:not(.heading):hover { background: var(--app-raised); }
  .policy-row-select { display: grid; place-items: center; }
  .policy-row-select input { width: 16px; height: 16px; margin: 0; accent-color: var(--app-brand); }
  .policy-row-main { display: grid; grid-template-columns: var(--policy-columns, minmax(130px, 1.2fr) minmax(130px, 1fr) minmax(110px, 1fr) 90px 80px minmax(170px, .9fr)); gap: 16px; align-items: center; min-width: max-content; padding: 12px 14px 12px 0; border: 0; background: transparent; color: var(--app-text); text-align: left; cursor: pointer; }
  .policy-row-main.heading { color: var(--app-muted); font-size: 12px; cursor: default; }
  .policy-row-main strong { font-weight: 650; }
  .policy-column-heading { position: relative; min-width: 0; }
  .policy-column-resizer { position: absolute; top: -8px; right: -9px; bottom: -8px; width: 10px; padding: 0; border: 0; background: transparent; cursor: col-resize; touch-action: none; }
  .policy-column-resizer::after { position: absolute; top: 20%; bottom: 20%; left: 4px; width: 1px; background: var(--app-border); content: ''; }
  .policy-column-resizer:hover::after { background: var(--app-brand); }
  .table.policy-density-dense .policy-row-main { gap: 8px; padding-block: 5px; font-size: 12px; }
  .table.policy-density-dense .policy-row-main small { font-size: 10px; }
  .table.policy-density-dense .policy-row-select { min-height: 30px; }
  .table.policy-density-comfortable .policy-row-main { gap: 20px; padding-block: 17px; }
  .table.policy-density-comfortable .policy-identity small { margin-top: 5px; }
  .table[class*='policy-density-'] { overflow-x: auto; }
  .policy-identity { display: grid; min-width: 0; gap: 2px; }
  .policy-identity strong, .policy-identity small { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .policy-identity small { color: var(--app-muted); font-size: 11px; }
  .action-badge { justify-self: start; padding: 2px 7px; border: 1px solid var(--app-border); border-radius: 2px; font-size: 12px; font-weight: 650; text-transform: capitalize; }
  .action-badge.accept { border-color: color-mix(in srgb, var(--app-success) 55%, var(--app-border)); color: var(--app-success); }
  .action-badge.deny, .action-badge.reject { border-color: color-mix(in srgb, var(--app-danger) 55%, var(--app-border)); color: var(--app-danger); }
  .policy-transport { overflow: hidden; color: var(--app-muted); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; text-overflow: ellipsis; white-space: nowrap; }
  .draft-row { display: grid; grid-template-columns: minmax(220px, .8fr) minmax(260px, 1.2fr) 156px; gap: 18px; align-items: center; padding: 12px 14px; border-bottom: 1px solid var(--app-border); }
  .draft-table { container-type: inline-size; }
  @container (max-width: 720px) {
    .draft-row { grid-template-columns: minmax(0, 1fr); gap: 8px; }
    .draft-row.heading { position: absolute; width: 1px; height: 1px; padding: 0; overflow: hidden; clip-path: inset(50%); }
  }
  .draft-row:focus { outline: 2px solid var(--app-focus); outline-offset: -2px; }
  .draft-usage summary { margin-top: 6px; cursor: pointer; font: 13px system-ui, sans-serif; }
  .draft-dependencies, .draft-policy-action { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 8px; margin-top: 6px; font: 12px system-ui, sans-serif; }
  .draft-policy-action { margin-bottom: 6px; }
  .draft-dependencies button { min-height: 28px; max-width: 100%; padding: 3px 6px; font: 12px monospace; overflow-wrap: anywhere; }
  .draft-row:last-child { border-bottom: 0; }
  .draft-row.heading > :last-child { text-align: right; }
  .draft-row.heading { color: var(--app-muted); font-size: 12px; }
  .draft-path { overflow-wrap: anywhere; color: var(--app-muted); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; }
  .draft-path strong { display: block; margin-bottom: 4px; color: var(--app-text); font: 600 14px system-ui, sans-serif; }
  .draft-actions { display: flex; flex-wrap: wrap; gap: 7px; justify-content: end; }
  .draft-value { overflow-wrap: anywhere; }
  .draft-transition { display: grid; grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr); gap: 9px; align-items: center; }
  .draft-transition-value { min-width: 0; overflow-wrap: anywhere; }
  .draft-transition-value small { display: block; margin-bottom: 2px; color: var(--app-muted); font-size: 10px; text-transform: uppercase; }
  .draft-transition:has(details[open]) { align-items: start; }
  .draft-full-value[open] summary span:first-child,
  .draft-full-value:not([open]) summary span:last-child { display: none; }
  .draft-full-value summary { cursor: pointer; color: var(--app-focus); }
  .draft-full-value :is(ol, pre) { margin: 6px 0 0; max-height: 14rem; overflow: auto; white-space: pre-wrap; }
  .draft-full-value ol { padding-inline-start: 2em; }
  .draft-identity, .draft-identity strong { display: block; }
  .draft-identity + .draft-identity { margin-top: 8px; }
  .draft-transition-arrow { color: var(--app-muted); }
  @container (max-width: 290px) {
    .draft-transition { grid-template-columns: minmax(0, 1fr); }
    .draft-transition-arrow { rotate: 90deg; justify-self: center; }
  }
  .preflight { padding: 15px; border: 1px solid var(--app-border); border-radius: 3px; background: var(--app-surface); }
  .preflight h3 { margin: 0; font-size: 15px; }
  .draft-failure { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
  .draft-failure span { flex: 1 1 280px; overflow-wrap: anywhere; }
  .draft-failure .secondary { color: var(--app-text); }
  .preflight-heading { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .preflight-actions { display: flex; flex-wrap: wrap; gap: 8px; justify-content: flex-end; }
  .preflight-sections { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; margin-top: 12px; color: var(--app-muted); font-size: 12px; }
  .secondary.preflight-section { min-height: 32px; padding: 4px 8px; color: var(--app-text); font-size: 12px; }
  .preflight-blockers { margin: 12px 0 0; padding-left: 20px; color: var(--app-warning); }
  .danger-button { border-color: var(--app-danger); background: transparent; color: var(--app-danger); }
  .status { display: inline-flex; width: fit-content; gap: 6px; align-items: center; color: var(--app-success); }
  .status::before { width: 7px; height: 7px; border-radius: 50%; background: currentColor; content: ''; }
  .status.disabled { color: var(--app-muted); }
  .row-meta { display: flex; min-width: 0; flex-wrap: wrap; gap: 5px; align-items: center; }
  .overlay-badge { padding: 1px 5px; border: 1px solid color-mix(in srgb, var(--app-warning) 55%, var(--app-border)); border-radius: 2px; background: var(--app-warning-bg); color: var(--app-warning); font-size: 10px; font-weight: 700; white-space: nowrap; }
  .pending-badge { padding: 1px 5px; border: 1px solid color-mix(in srgb, var(--app-brand) 60%, var(--app-border)); border-radius: 2px; color: var(--app-brand); font-size: 10px; font-weight: 700; white-space: nowrap; }
  .action { text-transform: capitalize; }

  .drawer {
    position: absolute;
    z-index: 10;
    /* Reduce the stack offset before it can push the close and save actions off screen. */
    inset: 0 0 0 clamp(0px, 20% + var(--drawer-depth, 0) * 52px, 100% - 620px);
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    grid-template-rows: auto minmax(0, 1fr) auto;
    border-left: 1px solid var(--app-border-strong);
    background: var(--app-surface);
    box-shadow: -18px 0 44px var(--st-shadow, #0008);
    animation: slide-in 150ms ease-out;
  }
  .drawer[data-depth='1'] { z-index: 11; --drawer-depth: 1; }
  .drawer[data-depth='2'] { z-index: 12; --drawer-depth: 2; }
  .drawer[data-depth='3'] { z-index: 13; --drawer-depth: 3; }
  .drawer[data-depth='4'] { z-index: 14; --drawer-depth: 4; }
  .drawer[data-depth='5'] { z-index: 15; --drawer-depth: 5; }
  .drawer.drawer.focus-mode { left: 0; min-width: 0; }
  .drawer.contextual-console-open { grid-template-rows: auto auto minmax(0, 1fr) auto; }
  .drawer-head { display: flex; gap: 12px; align-items: center; padding: 15px 18px; border-bottom: 1px solid var(--app-border); background: var(--app-raised); }
  .drawer-title { flex: 1; min-width: 0; }
  .drawer-title small { display: block; color: var(--app-muted); }
  .drawer-title h2 { overflow: hidden; margin: 1px 0 0; font-size: 18px; text-overflow: ellipsis; white-space: nowrap; }
  .icon-button { display: grid; width: 34px; height: 34px; place-items: center; border: 1px solid var(--app-border); border-radius: 3px; background: transparent; cursor: pointer; }
  .cli-button { color: var(--app-brand); font: 700 13px ui-monospace, monospace; }
  .drawer-body { --body-inset: 22px; container: editor-body / inline-size; overflow: auto; padding: var(--body-inset) 24px 32px; }
  .edit-lock-note { margin: 0 0 18px; padding: 10px 12px; border-left: 3px solid var(--app-brand); background: var(--app-canvas); color: var(--app-muted); }
  .drawer-foot { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; background: var(--app-raised); }
  .drawer-foot:has(button, .validation:not(:empty)) { padding: 12px 18px; border-top: 1px solid var(--app-border); }
  .drawer-foot .validation:empty { flex-basis: 0; }
  .drawer-foot .validation { flex: 1 1 150px; overflow-wrap: anywhere; color: var(--app-success); }
  .drawer-foot .validation.warning { color: var(--app-warning); }
  .secondary { padding: 8px 13px; border: 1px solid var(--app-border-strong); border-radius: 3px; background: transparent; cursor: pointer; }
  .form-grid { display: grid; grid-template-columns: minmax(120px, 0.35fr) minmax(240px, 1fr); gap: 18px 24px; max-width: 920px; }
  .form-grid.wide-form-grid { grid-template-columns: minmax(120px, .3fr) minmax(170px, 1fr) minmax(120px, .3fr) minmax(170px, 1fr); max-width: none; }
  /* Two label/control pairs and three gaps need 652px inside the drawer. */
  @container editor-body (width < 652px) {
    .form-grid.wide-form-grid { grid-template-columns: minmax(120px, .35fr) minmax(220px, 1fr); max-width: 920px; }
  }
  .editor-group { grid-column: 1 / -1; min-width: 0; margin: 2px 0 12px; padding: 18px; border: 1px solid var(--app-border); border-radius: 3px; }
  .editor-group legend { padding: 0 7px; color: var(--app-text); font-weight: 700; }
  .editor-group > summary { margin: -4px 0 12px; color: var(--app-text); font-weight: 700; }
  .editor-group > p { margin: 0 0 16px; color: var(--app-muted); }
  .editor-group .form-grid { max-width: none; }
  .drawer-body:has(.settings-section-nav) {
    --section-bar-height: 56px;
    scroll-padding-top: var(--section-bar-height);
  }
  .settings-section-nav {
    position: sticky; top: calc(-1 * var(--body-inset)); z-index: 2;
    display: flex; flex-wrap: nowrap; gap: 6px; align-items: center; overflow-x: auto; scrollbar-width: thin;
    height: var(--section-bar-height); box-sizing: border-box; white-space: nowrap;
    margin: 0 0 16px; padding: 4px; border-bottom: 1px solid var(--app-border); background: var(--app-surface); }
  .settings-section-nav button { flex: none; min-height: 32px; display: block; width: auto; padding: 5px 8px; border: 1px solid var(--app-border);
    border-radius: 3px; background: var(--app-canvas); color: var(--app-muted); font: inherit; font-size: 11px;
    text-align: center; cursor: pointer; }
  .settings-section-nav button:hover, .settings-section-nav button:focus-visible {
    border-color: var(--app-brand); color: var(--app-text); }
  .form-span { grid-column: 1 / -1; margin: var(--sp-space-3, 1rem) 0 0; }
  .form-grid label { align-self: center; color: var(--app-muted); }
  .drawer-body [data-jump-target] {
    color: var(--app-text);
    box-shadow: -3px 0 var(--app-accent);
    padding-inline-start: 8px;
  }
  .form-grid input, .form-grid select, .form-grid textarea { width: 100%; padding: 9px 10px; border: 1px solid var(--app-border); border-radius: 3px; background: var(--app-input); color: var(--app-text); }
  .choice-group { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 7px 12px; padding: 10px; border: 1px solid var(--app-border); background: var(--app-input); }
  .choice-group label, .form-grid .policy-toggle { display: flex; gap: 7px; align-items: center; color: var(--app-text); }
  .choice-group input, .policy-toggle input { width: auto; margin: 0; padding: 0; }
  .choice-group:has(input:disabled) { border-style: dashed; opacity: .8; }
  .write-only-control { display: grid; grid-template-columns: minmax(150px, .35fr) minmax(180px, 1fr); gap: 8px; }
  .identity-editor { display: grid; gap: 16px; }
  .identity-toolbar { display: flex; flex-wrap: wrap; gap: 10px; align-items: end; justify-content: space-between; }
  .identity-toolbar label { display: grid; min-width: 220px; gap: 6px; color: var(--app-muted); }
  .identity-toolbar select, .identity-row input, .identity-row select { width: 100%; padding: 9px 10px; border: 1px solid var(--app-border); border-radius: 3px; background: var(--app-input); color: var(--app-text); }
  .identity-list { display: grid; gap: 10px; }
  .identity-row { display: grid; grid-template-columns: minmax(150px, 1.2fr) repeat(4, minmax(130px, 1fr)) auto; gap: 8px; align-items: end; padding: 12px; border: 1px solid var(--app-border); background: var(--app-canvas); }
  .identity-field { display: grid; gap: 5px; }
  .identity-field small { color: var(--app-muted); }
  .form-grid input[readonly], .form-grid select:disabled { border-style: dashed; opacity: .8; }
  .editor-context { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 0 0 16px; padding: 9px 11px; border: 1px solid var(--app-border); background: var(--app-canvas); }
  .editor-context span { padding-right: 9px; border-right: 1px solid var(--app-border); color: var(--app-muted); font-size: 12px; }
  .editor-context span:last-child { padding-right: 0; border-right: 0; }
  .editor-context .policy-route { flex-basis: 100%; overflow-wrap: anywhere; }
  .policy-route .transport-link { margin-inline-start: 10px; }
  .editor-context strong { color: var(--app-text); }
  .editor-context code { color: var(--app-text); font: 12px ui-monospace, SFMono-Regular, Consolas, monospace; }
  .editor-section { padding: 16px 0 18px; border-top: 1px solid var(--app-border); }
  .editor-section:first-of-type { padding-top: 0; border-top: 0; }
  .scope-note + .editor-section { margin-top: 16px; }
  .editor-section-head { display: flex; gap: 16px; align-items: baseline; justify-content: space-between; margin-bottom: 13px; }
  .editor-section-head h3 { margin: 0; font-size: 14px; }
  .editor-section-head p { margin: 0; color: var(--app-muted); font-size: 12px; text-align: right; }
  .editor-section .form-grid { max-width: none; }
  .reference-stack { display: grid; gap: 7px; }
  .reference-list-editor { display: grid; gap: 8px; }
  .reference-list-values { display: grid; gap: 7px; }
  .reference-list-row { display: grid; grid-template-columns: minmax(0, 1fr) 38px; gap: 7px; align-items: stretch; }
  .reference-list-row .reference, .reference-list-row .reference-advisory { min-width: 0; }
  .reference-list-remove { display: grid; place-items: center; padding: 0; border: 1px solid var(--app-border); border-radius: 3px; background: transparent; color: var(--app-muted); cursor: pointer; }
  .reference-list-remove:hover:not(:disabled) { border-color: var(--app-danger); color: var(--app-danger); }
  .reference-list-add { display: grid; grid-template-columns: minmax(0, 1fr) 38px; gap: 7px; }
  .reference-list-add select { width: 100%; min-width: 0; padding: 9px 10px; border: 1px solid var(--app-border); border-radius: 3px; background: var(--app-input); color: var(--app-text); }
  .reference-list-add button { padding: 0; font-size: 20px; line-height: 1; }
  .reference-list-empty { padding: 10px 12px; border: 1px dashed var(--app-border); color: var(--app-muted); }
  .form-label { align-self: center; color: var(--app-muted); }
  .reference-edit { display: grid; grid-template-columns: minmax(160px, 1fr) auto; gap: 7px; align-items: center; }
  .single-reference { display: flex; flex-wrap: wrap; gap: 7px; min-width: 0; }
  .single-reference select { flex: 1 1 0; min-width: 0; }
  .single-reference .open-reference { width: 38px; justify-content: center; padding: 0; }
  .single-reference > :is(.reference-advisory, .reference:not(.open-reference)) {
    flex-basis: 100%; min-width: 0; overflow-wrap: anywhere;
  }
  .reference { display: flex; align-items: center; justify-content: space-between; width: 100%; padding: 10px 12px; border: 1px solid var(--app-border); border-radius: 3px; background: var(--app-input); cursor: pointer; }
  .reference-main { display: flex; min-width: 0; gap: 8px; align-items: center; }
  .reference-kind { flex: 0 0 auto; padding: 2px 5px; border: 1px solid var(--app-border); border-radius: 2px; color: var(--app-muted); font: 10px/1.2 ui-monospace, SFMono-Regular, Consolas, monospace; letter-spacing: .04em; }
  .address-kind { display: inline-flex; gap: 5px; align-items: center; color: var(--app-muted); font: 11px/1.2 ui-monospace, SFMono-Regular, Consolas, monospace; letter-spacing: .04em; text-transform: uppercase; }
  .address-kind-symbol { width: 1.2em; color: var(--app-accent); text-align: center; }
  .reference-builtin { display: flex; align-items: center; gap: 8px; padding: 8px 10px; background: var(--app-input); }
  .reference-builtin small { color: var(--app-muted); }
  .reference-advisory { display: flex; min-width: 0; gap: 10px; align-items: center; justify-content: space-between; padding: 8px 10px; border-left: 2px solid var(--app-warning); background: var(--app-warning-bg); color: var(--app-warning); }
  .reference-advisory strong { overflow-wrap: anywhere; color: var(--app-text); }
  .reference-advisory small { flex: 0 0 auto; color: inherit; }
  .section { margin-top: 28px; padding-top: 20px; border-top: 1px solid var(--app-border); }
  .section h3 { margin: 0 0 12px; font-size: 15px; }
  .impact { padding: 12px 14px; border: 1px solid color-mix(in srgb, var(--app-warning) 48%, var(--app-border)); border-radius: 3px; background: var(--app-warning-bg); color: var(--app-warning); }
  .usage { margin: 12px 0 0; padding: 0; list-style: none; }
  .usage li { border-bottom: 1px solid var(--app-border); }
  .usage li:last-child { border-bottom: 0; }
  .usage strong { overflow-wrap: anywhere; }
  .usage-static, .usage-link { display: flex; width: 100%; gap: 12px; align-items: center; justify-content: space-between; padding: 9px 0; }
  .usage-link { border: 0; background: transparent; color: var(--app-text); text-align: left; cursor: pointer; }
  .usage-link:hover { color: var(--app-brand); }
  .usage-kind { color: var(--app-muted); font-size: 12px; }

  .statusbar {
    grid-column: 1 / -1;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 2px 14px;
    min-height: 30px;
    /* Keep two rows visible even when several services report problems at once. */
    max-height: 56px;
    padding: 2px 12px;
    overflow: auto;
    overscroll-behavior: contain;
    scrollbar-width: thin;
    border-top: 1px solid var(--app-border);
    background: var(--app-raised);
    color: var(--app-muted);
    font-size: 12px;
  }
  .statusbar > * {
    display: inline-flex;
    align-items: center;
    min-height: 24px;
    max-width: 100%;
    overflow-wrap: anywhere;
  }
  .system-state { color: var(--app-muted); }
  .system-state.success { color: var(--app-success); }
  .system-state.warning { color: var(--app-warning); }
  .system-state.danger { color: var(--app-danger); }
  .draft { color: var(--app-warning); }
  .status-action { min-width: 24px; min-height: 24px; padding: 0 3px; border: 0; background: transparent; color: inherit; font: inherit; cursor: pointer; }
  .status-action:hover { color: var(--app-text); }
  .status-action:focus-visible { outline: 2px solid var(--app-focus); outline-offset: 0; }

  .error { margin: 24px; padding: 16px; border: 1px solid var(--app-danger); border-radius: 3px; color: var(--app-danger); }
  .empty-state { display: grid; height: 100%; place-content: center; padding: 24px; color: var(--app-muted); text-align: center; }
  .empty-state h2 { margin: 0 0 6px; color: var(--app-text); }
  .empty-state p { max-width: 460px; margin: 0; }

  @keyframes slide-in { from { translate: 32px 0; } }

  @media (max-width: 1320px) {
    .topbar:has(.header-tools button) p { display: none; }
    .topbar:has(.header-tools button) .search { margin-left: auto; }
  }

  @media (max-width: 1120px) {
    .config-saved { display: none; }
    .config-saved.compact { display: inline; }
  }
  @media (min-width: 621px) and (max-width: 1120px) {
    .topbar { gap: 8px; padding: 0 12px; }
    .topbar p { display: none; }
    .topbar h1 { min-width: 0; overflow: hidden; white-space: nowrap; text-overflow: ellipsis; }
    .topbar .search { flex: 1 1 150px; min-width: 80px; max-width: 300px; margin-left: auto; }
    .config-workflow button { padding-inline: 8px; font-size: 13px; }
  }

  @media (max-width: 900px) {
    .shell { grid-template-columns: 144px minmax(0, 1fr); }
    .brand span:last-child { display: none; }
    .brand { justify-content: center; margin-inline: 0; }

    .drawer { left: calc(8% + var(--drawer-depth, 0) * 18px); }
    .row { grid-template-columns: minmax(110px, 1fr) minmax(110px, 1fr) 80px; }
    .row:where(:not(.object-row)) > :nth-child(3), .row > :nth-child(5) { display: none; }
    .policy-row-main { min-width: 0; grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr) 72px; }
    .policy-row-main > :nth-child(2) { overflow-wrap: anywhere; }
    .policy-column-resizer { display: none; }
    .policy-row-main > :nth-child(3), .policy-row-main > :nth-child(5), .policy-row-main > :nth-child(6) { display: none; }
    .metric-grid { grid-template-columns: repeat(2, minmax(150px, 1fr)); }
    .trend-grid { grid-template-columns: 1fr; }
    .system-grid { grid-template-columns: minmax(0, 1fr); }
    .system-grid [data-system-section='configuration'] { min-width: 0; }
    .archive-resource { grid-template-columns: minmax(0, 1fr) auto; gap: 6px; }
    .archive-resource-actions { grid-column: 1 / -1; flex-wrap: wrap; }
    .archive-resource-editor:not(.gui-config-editor) { grid-template-columns: minmax(0, 1fr); }
    .archive-resource-editor input { min-width: 0; max-width: 100%; }
    [data-system-section='configuration'] .diagnostic-section > summary { flex-wrap: wrap; }
    [data-system-section='configuration'] .diagnostic-section > summary > div { flex-basis: 145px; }
    .management-diagnostics-grid { grid-template-columns: 1fr; }
    .gui-config-editor { grid-template-columns: 1fr; }
    .gui-config-fields { grid-template-columns: 1fr; }
    .identity-row { grid-template-columns: repeat(2, minmax(170px, 1fr)); }
    .status-tertiary { display: none; }
  }

  @media (min-width: 621px) and (max-width: 900px) {
    .sidebar { padding: 14px 6px; }
    .nav-badge, .nav-icon, .object-subnav .nav-count { display: none; }
    .nav-expand { right: 8px; }
    nav button, .object-subnav button { grid-template-columns: minmax(0, 1fr); min-height: 40px; }
    nav button { padding: 8px 20px 8px 10px; }
    .nav-label { white-space: normal; overflow-wrap: anywhere; }
    .object-subnav { margin-left: 5px; padding-left: 2px; }
  }

  /* Keep the account and search together when configuration actions fill the first row. */
  @media (min-width: 621px) {
    .main:has(.config-workflow .restart-required, .config-workflow button + button) {
      grid-template-rows: auto minmax(0, 1fr) var(--console-height, 0px);

      & .topbar { flex-wrap: wrap; gap: 6px 8px; padding-block: 8px; }
      & .topbar h1 { flex: none; }
      & .topbar p { display: none; }
      & .header-tools { display: flex; flex: 1 0 auto; align-items: center; gap: 8px; }
      & .header-tools .search { flex: 1; min-width: 120px; max-width: 300px; margin-left: auto; }
    }
  }

  @media (max-width: 359px) {
    .topbar .config-workflow button { padding-inline: 5px; }
  }

  /* A pending restart can coexist with both draft review and startup save. */
  @media (max-width: 620px) {
    .main:has(.config-workflow .primary ~ .restart-required) {
      grid-template-rows: auto minmax(0, 1fr) var(--console-height, 0px);
    }
    .topbar:has(.primary ~ .restart-required) {
      display: grid; grid-template-columns: minmax(0, 1fr) auto auto; gap: 5px 8px; padding: 8px 12px;
    }
    .config-workflow:has(.primary ~ .restart-required) {
      grid-column: 1 / -1; grid-row: 2; flex-wrap: wrap; justify-self: start;
    }
    .topbar:has(.primary ~ .restart-required) .config-refresh { grid-column: 3; grid-row: 1; }
    .topbar:has(.primary ~ .restart-required) .header-tools {
      display: flex; grid-column: 1 / -1; gap: 8px;
    }
    .topbar:has(.primary ~ .restart-required) .search { max-width: none; flex: 1; }
  }

  @media (max-width: 620px) {
    /* The mobile header already names the active inventory. Keep all category
       choices visible and place creation beside the local search field. */
    .content:has(> .inventory-tabs) > .section-head {
      position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%);
    }
    .inventory-tabs { gap: 5px; margin-bottom: 8px; }
    .inventory-tabs button { padding: 6px 8px; }
    .list-filters > .object-create-button + .list-filter { flex-basis: 185px; margin-left: 0; }

    .shell { grid-template: 52px minmax(0, 1fr) auto / minmax(0, 1fr); }
    /* Keep primary actions in place while the active category row scrolls independently. */
    .shell:has(nav button[aria-current='page'][aria-expanded='true']) {
      grid-template-rows: 96px minmax(0, 1fr) auto;
    }
    .sidebar { display: flex; align-items: start; padding: 5px 8px; border-right: 0; border-bottom: 1px solid var(--app-border); }
    .brand { margin: 6px 6px 0 0; }
    nav { display: flex; flex-wrap: wrap; flex: 1; min-width: 0; gap: 2px; }
    .nav-item { display: contents; }
    .nav-item > button { display: grid; place-items: center; grid-template-columns: 1fr; flex: 1; min-width: 0; height: 42px; padding: 0; }
    svg.nav-icon { width: 21px; height: 21px; }
    .nav-item > button[aria-current='page'] { box-shadow: inset 0 -3px var(--app-brand); }
    .nav-badge, .nav-expand, .nav-item > button .nav-label { display: none; }
    .object-subnav { display: flex; order: 1; flex: 0 0 100%; min-width: 0; overflow-x: auto; margin: 0; padding: 0; border-left: 0; }
    .object-subnav button { display: flex; flex: none; width: auto; min-height: 42px; padding: 0 10px; }
    .object-subnav .nav-icon, .object-subnav .nav-count { display: none; }
    .object-subnav .nav-label { display: block; }
    .main { grid-row: 2; grid-template-rows: 94px minmax(0, 1fr) var(--console-height, 0px); }
    .topbar { display: grid; grid-template: auto auto / minmax(0, 1fr) auto auto; gap: 5px 8px; padding: 8px 12px; }
    .section-head { align-items: start; }
    .audit-filters { gap: 6px; margin-bottom: 0; }
    .audit-filters > .list-filter:first-of-type { flex-basis: 100%; }
    .audit-filters > .list-filter:has(select) { flex: 1 1 120px; min-width: 0; }
    .audit-filters select, .audit-filters button { padding-inline: 5px; }
    .audit-filters button { font-size: 13px; min-height: 36px; }
    .structural-action { max-width: 190px; }
    .policy-view-options { display: grid; width: 100%; align-items: stretch; }
    .policy-view-options label { width: 100%; }
    .policy-view-options select { width: 100%; }
    .policy-view-options .structural-action { max-width: none; justify-items: stretch; text-align: left; }
    .policy-view-options .structural-action button { width: 100%; }
    .topbar h1 { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .topbar p { display: none; }
    .config-workflow { grid-column: 2; justify-self: end; }
    .config-workflow button { min-height: 34px; padding: 6px 9px; font-size: 12px; }
    .config-refresh { grid-row: 1; grid-column: 3; }
    .header-tools { display: flex; grid-column: 1 / -1; gap: 8px; }
    .header-tools .search { min-width: 0; width: 100%; max-width: none; }
    .header-tools button { padding: 6px 9px; font-size: 12px; }
    .content { padding: 14px; }
    .drawer { inset: 0; }
    .drawer-foot .validation[data-error] { flex-basis: 100%; }
    .workspace .drawer[data-depth] { inset: 0; left: 0; }
    .form-grid { grid-template-columns: 1fr; gap: 7px; }
    .form-grid.wide-form-grid { grid-template-columns: 1fr; }
    .write-only-control { grid-template-columns: 1fr; }
    .identity-row { grid-template-columns: 1fr; }
    .form-grid > *, .reference-edit { min-width: 0; }
    .form-grid label:not(:first-child) { margin-top: 10px; }
    .editor-section-head { display: block; }
    .editor-section-head p { margin-top: 2px; text-align: left; }
    .statusbar { grid-row: 3; min-height: 36px; column-gap: 9px; padding-inline: 8px; }
    .metric-grid { grid-template-columns: 1fr; }
    .incident-row { grid-template-columns: minmax(100px, .7fr) minmax(140px, 1fr); }
    .incident-duration, .incident-time { display: none; }
    .alert-row { grid-template-columns: 72px minmax(0, 1fr); }
    .alert-action { grid-column: 2; justify-self: start; }
    .preflight-heading { align-items: stretch; flex-direction: column; }
    .preflight-actions { justify-content: stretch; }
    .interception-heading .preflight-actions { width: 100%; }
    .preflight-actions button { flex: 1; }
    .event-source { display: none; }
    .probe-history { gap: 2px; }
  }

  @media (max-width: 520px) {
    .network-listeners { padding: 10px; }
    .network-listeners .runtime-heading { flex-wrap: wrap; gap: 8px; }
    .network-config-table :is(th, td) { padding: 9px 5px; font-size: 13px; overflow-wrap: anywhere; }
    .network-config-table .listener-name { overflow-wrap: normal; font-size: 12px; }
    .network-config-table .status { white-space: nowrap; gap: 4px; }
    .drawer-head { flex-wrap: wrap; justify-content: flex-end; gap: 6px; padding: 8px 12px; }
    .drawer-title { display: flex; flex: 1 0 100%; align-items: baseline; gap: 8px; }
    .drawer-title small { flex: none; font-size: 11px; }
    .drawer-title h2 { margin: 0; font-size: 16px; white-space: normal; overflow-wrap: anywhere; max-height: 3lh; }
    .drawer-head .primary, .drawer-head .secondary { min-height: 34px; padding: 6px 9px; }
    .drawer-body { --body-inset: 12px; padding-inline: 12px; }
  }

  @media (prefers-reduced-motion: reduce) {
    .drawer { animation: none; }
  }
`;
