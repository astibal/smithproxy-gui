import {html, nothing} from 'lit';
import {repeat} from 'lit/directives/repeat.js';
import {renderClearFilters} from './list-filters';
import type {InterfaceAddressSnapshot, InterfaceInventoryEntry} from '../api/system-client';

function addressLabel(address: InterfaceAddressSnapshot) {
  return `${address.family} · ${interfaceScopeLabel(address.scope)}`;
}

function matches(item: InterfaceInventoryEntry, query: string) {
  const values = [item.name, item.role || 'Unassigned', '#' + item.index, interfaceFlagsLabel(item.flags)];
  if (item.uplink) values.push('Default-route uplink');
  if (!item.addresses.length) values.push('No addresses');
  const includes = (value: string) => value.toLowerCase().includes(query);
  return values.some(includes) || item.addresses.some(address =>
    includes(addressLabel(address)) || includes(`${address.address}/${address.prefixLength}`));
}

export interface InterfaceFilters {
  query: string;
  state: 'all' | 'up' | 'down';
}

export const defaultInterfaceFilters: InterfaceFilters = {query: '', state: 'all'};

// IFF_UP is independent of carrier, device type and default route.
function adminState(flags: number) {
  return (flags & 0x1) !== 0 ? 'up' : 'down';
}

export function renderInterfaceInventory(
  inventory: readonly InterfaceInventoryEntry[], filters: InterfaceFilters, update: (filters: InterfaceFilters) => void,
) {
  const byState = filters.state !== 'all';
  const hasFilters = byState || Boolean(filters.query);
  const mixedStates = inventory.some(item => adminState(item.flags) === 'up') &&
    inventory.some(item => adminState(item.flags) === 'down');
  const query = filters.query.trim().toLowerCase();
  // Only an explicit hex prefix searches the flags hidden in link details.
  const searchFlags = /^0x[0-9a-f]+$/.test(query);
  const rows = hasFilters ? inventory.filter(item => {
    if (byState && adminState(item.flags) !== filters.state) return false;
    if (!query) return true;
    if (matches(item, query)) return true;
    if (!searchFlags) return false;
    return hexFlags(item.flags).startsWith(query) ||
      item.addresses.some(address => hexFlags(address.flags).startsWith(query));
  }) : inventory;
  return html`
    ${inventory.length > 1 || hasFilters ? html`
      <div class="list-filters interface-filters">
        <label class="list-filter">Interface, role, link or address
          <input type="search" maxlength="128" .value=${filters.query}
            @input=${(event: Event) => update({...filters, query: (event.currentTarget as HTMLInputElement).value})} />
        </label>
        ${mixedStates || byState ? html`
          <label class="list-filter">Admin state
            <select .value=${filters.state} @change=${(event: Event) => {
              const state = (event.currentTarget as HTMLSelectElement).value as InterfaceFilters['state'];
              update({...filters, state});
            }}>
              <option value="all">All states</option>
              <option value="up">Up</option>
              <option value="down">Down</option>
            </select>
          </label>
        ` : nothing}
        ${hasFilters ? html`
          <span class="list-filter-summary" role="status">${rows.length} of ${inventory.length}</span>
          ${renderClearFilters(() => update(defaultInterfaceFilters))}
        ` : nothing}
      </div>
    ` : nothing}
    <div class="table network-config-table interface-inventory" tabindex="0">
      <table class="listener-table" aria-label="Observed network interfaces">
        <thead><tr><th>Interface</th><th>Role</th><th>Link</th><th>Addresses</th></tr></thead>
        <tbody>
          ${repeat(rows, item => item.index, item => html`<tr>
            <td><span class="interface-name">
              <strong>${item.name} · #${item.index}</strong>
              ${item.uplink ? html`<small>Default-route uplink</small>` : nothing}
            </span></td>
            <td><strong>${item.role || 'Unassigned'}</strong></td>
            <td>
              <details ?open=${searchFlags}>
                <summary aria-label=${`${item.name} link flags: ${interfaceFlagsLabel(item.flags)}`}>
                  ${interfaceFlagsLabel(item.flags)}
                </summary>
                <small>Link flags ${hexFlags(item.flags)}</small>
                ${item.addresses.map(address => html`<small>${address.address} · ${hexFlags(address.flags)}</small>`)}
              </details>
            </td>
            <td><span class="interface-addresses">
              ${item.addresses.map(address => html`<span class="interface-address">
                <code>${address.address}/${address.prefixLength}</code>
                <small>${addressLabel(address)}</small>
              </span>`)}
              ${item.addresses.length === 0 ? html`<span class="runtime-state">No addresses</span>` : nothing}
            </span></td>
          </tr>`)}
          ${rows.length === 0 ? html`
            <tr><td colspan="4">${inventory.length ? 'No matching interfaces' : 'No interface inventory has been reported.'}</td></tr>
          ` : nothing}
        </tbody>
      </table>
    </div>
  `;
}

function hexFlags(flags: number): string {
  return `0x${flags.toString(16).padStart(4, '0')}`;
}

function interfaceFlagsLabel(flags: number): string {
  const isUp = adminState(flags) === 'up';
  const attributes = [
    [0x8, 'Loopback'], [0x40, 'Running'], [0x10000, 'Lower up'],
  ] as const;
  const active = attributes.filter(([mask]) => (flags & mask) !== 0).map(([, label]) => label);
  const labels = [isUp ? 'Up' : 'Down', ...active];
  return labels.join(' · ');
}

function interfaceScopeLabel(scope: number): string {
  if (scope === 0) return 'global';
  if (scope === 200) return 'site';
  if (scope === 253) return 'link';
  if (scope === 254) return 'host';
  if (scope === 255) return 'nowhere';
  return `scope ${scope}`;
}
