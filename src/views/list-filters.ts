import {html} from 'lit';

export function renderClearFilters(reset: () => void, disabled = false) {
  function clear(event: MouseEvent) {
    // Reset removes or disables this button. Keep keyboard focus in the same filter bar.
    const button = event.currentTarget as HTMLButtonElement;
    const search = button.parentElement?.querySelector<HTMLInputElement>('input[type="search"]');
    reset();
    // A pointer reset should not summon the on-screen keyboard.
    if (event.detail === 0) search?.focus();
  }

  return html`<button class="secondary" type="button" ?disabled=${disabled}
    @click=${clear}>Clear filters</button>`;
}
