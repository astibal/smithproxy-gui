import {html, nothing} from 'lit';
import type {DraftCreateOperation} from '../api/draft-client';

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
