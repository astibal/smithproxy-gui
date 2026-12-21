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

export function renderInterfaceInventory(
  inventory: readonly InterfaceInventoryEntry[], filter: string, update: (filter: string) => void,
) {
  const query = filter.trim().toLowerCase();
  // Only an explicit hex prefix searches the flags hidden in link details.
  const searchFlags = /^0x[0-9a-f]+$/.test(query);
  const rows = query ? inventory.filter(item => {
    if (matches(item, query)) return true;
    if (!searchFlags) return false;
    return hexFlags(item.flags).startsWith(query) ||
      item.addresses.some(address => hexFlags(address.flags).startsWith(query));
  }) : inventory;
  return html`
    ${inventory.length > 1 || filter ? html`
      <div class="list-filters interface-filters">
        <label class="list-filter">Interface, role, link or address
          <input type="search" maxlength="128" .value=${filter}
            @input=${(event: Event) => update((event.currentTarget as HTMLInputElement).value)} />
        </label>
        ${filter ? html`
          <span class="list-filter-summary" role="status">${rows.length} of ${inventory.length}</span>
          ${renderClearFilters(() => update(''))}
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
  // IFF_UP is the administrative state, independent of carrier and device type.
  const isUp = (flags & 0x1) !== 0;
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
