import {html} from 'lit';

export function renderClearFilters(reset: () => void, disabled = false) {
  function clear(event: MouseEvent) {
    // Reset removes or disables this button. Keep keyboard focus in the same filter bar.
    const button = event.currentTarget as HTMLButtonElement;
    const search = button.parentElement?.querySelector<HTMLInputElement>('input[type="search"]');
    reset();
    // A pointer reset should not summon the on-screen keyboard.
    if (event.detail !== 0) return;

    // An empty history also removes its search field on the next Lit update.
    const panel = button.closest<HTMLElement>('.content[tabindex]');
    queueMicrotask(() => {
      const target = search?.isConnected ? search : panel;
      target?.focus();
    });
  }

  return html`<button class="secondary" type="button" ?disabled=${disabled}
    @click=${clear}>Clear filters</button>`;
}

// Both pagers stay above the results. At a boundary the pressed button
// becomes disabled, so leave keyboard focus on the new range instead.
export function revealPage(event: MouseEvent, atBoundary: boolean, firstRow: string) {
  const pager = (event.currentTarget as HTMLButtonElement).parentElement;
  const panel = pager?.closest('.content');
  if (!pager || !panel) return;
  if (atBoundary && event.detail === 0) {
    pager.querySelector<HTMLElement>('[role="status"]')?.focus({preventScroll: true});
  }

  // Wait for keyed rows to settle before measuring the space below the filters.
  requestAnimationFrame(() => {
    if (!pager.isConnected) return;
    const first = panel.querySelector(firstRow);
    if (!first) return;
    const filters = pager.parentElement?.querySelector('.list-filters');
    if (filters) filters.scrollIntoView({block: 'start'});
    else panel.scrollTop = 0;
    const bounds = panel.getBoundingClientRect();
    if (first.getBoundingClientRect().bottom > bounds.bottom) {
      panel.scrollTop += pager.getBoundingClientRect().top - bounds.top;
    }
  });
}
