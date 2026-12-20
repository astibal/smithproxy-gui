import {html, nothing} from 'lit';
import type {DraftCreateOperation, DraftPosition} from '../api/draft-client';

export function placementValue(position: DraftPosition): string {
  return position.reference === null ? position.kind : `${position.kind}:${position.reference}`;
}

export function parsePlacement(value: string): DraftPosition | undefined {
  if (value === 'first' || value === 'last') return {kind: value, reference: null};

  // Split once. Pending and live references can themselves contain colons.
  const separator = value.indexOf(':');
  if (separator <= 0) return undefined;
  const kind = value.slice(0, separator);
  const reference = value.slice(separator + 1);
  if (!reference || (kind !== 'before' && kind !== 'after')) return undefined;
  return {kind, reference};
}

function relativeOptions(reference: string, label: string, selected: string) {
  return html`
    <option value=${`before:${reference}`} ?selected=${selected === `before:${reference}`}>Before ${label}</option>
    <option value=${`after:${reference}`} ?selected=${selected === `after:${reference}`}>After ${label}</option>
  `;
}

export function renderPlacementOptions(
  unit: 'policy' | 'rule' | 'step', selected: string,
  live: ReadonlyArray<{id: string; name?: string}>, pending: ReadonlyArray<DraftCreateOperation>,
  movingId?: string,
) {
  return html`
    <option value="first" ?selected=${selected === 'first'}>First ${unit}</option>
    ${live.map((item, index) => {
      if (item.id === movingId) return nothing;
      const label = unit === 'policy' && item.name ? item.name : `${unit} ${index + 1}`;
      return relativeOptions(item.id, label, selected);
    })}
    ${pending.map((item, index) => {
      const name = item.fields['name'];
      const label = unit === 'policy' && typeof name === 'string' && name
        ? `${name} (pending)` : `pending ${unit} ${index + 1}`;
      return relativeOptions(`client:${item.clientId}`, label, selected);
    })}
    <option value="last" ?selected=${selected === 'last'}>Last ${unit}</option>
  `;
}
