import {describe, expect, it} from 'vitest';
import type {DraftCreateOperation, DraftPosition} from '../api/draft-client';
import {draftValueSummary, draftDependencyLabel, draftOperationSummary, draftEntityNames, draftResultSummary, matchFrequency} from '../state/draft-summary';

const anchor: DraftCreateOperation = {
  op: 'create', clientId: 'anchor', localId: 'create-anchor', collection: 'policy',
  fields: {name: 'Office'}, position: {kind: 'first', reference: null}, parentId: null,
};
const names = draftEntityNames(undefined, [anchor], () => undefined);

it('summarizes operations and warnings independently of the restart decision', () => {
  expect(draftResultSummary(1, {warningCount: 0, restart: 'not-required'}))
    .toBe('1 operation · 0 warnings · restart not required');
  expect(draftResultSummary(3, {warningCount: 1, restart: 'scheduled'}))
    .toBe('3 operations · 1 warning · restart scheduled');
});

describe('draft placement descriptions', () => {
  const cases: Array<[DraftPosition, string]> = [
    [{kind: 'first', reference: null}, 'First'],
    [{kind: 'last', reference: null}, 'Last'],
    [{kind: 'before', reference: 'client:anchor'}, 'Before Office (client:anchor)'],
    [{kind: 'after', reference: 'client:anchor'}, 'After Office (client:anchor)'],
    [{kind: 'after', reference: 'unresolved'}, 'After unresolved'],
  ];
  it.each(cases)('describes %o consistently for moves and creates', (position, expected) => {
    const move = draftOperationSummary({
      op: 'move', localId: 'move', collection: 'policy', entityId: 'source', position,
    }, names);
    const create = draftOperationSummary({
      ...anchor, clientId: 'new', localId: 'create-new', fields: {name: 'Guest'}, position,
    }, names);
    expect(move.after).toBe(expected);
    expect(create.after).toBe(`Guest · ${expected}`);
  });

  it('describes a single port and preserves protocol zero', () => {
    const port: DraftCreateOperation = {...anchor, collection: 'port_objects', fields: {name: 'web', start: 443, end: 443}};
    const proto: DraftCreateOperation = {...anchor, collection: 'proto_objects', fields: {name: 'zero', id: 0}};
    expect(draftOperationSummary(port, names).after).toBe('web · Port 443 · First');
    expect(draftOperationSummary(proto, names).after).toBe('zero · IP protocol 0 · First');
  });

  it('does not expose arbitrary fields from other collections', () => {
    const fields = {name: 'profile', type: 'private', value: 'hidden'};
    const other: DraftCreateOperation = {...anchor, collection: 'tls_profiles', fields};
    expect(draftOperationSummary(other, names).after).toBe('profile · 3 fields · First');
  });

  it('looks up deletions by collection and falls back to the original ID', () => {
    const labels = new Map([['port_objects:one', 'web'], ['tls_profiles:one', 'inspection']]);
    const remove = {op: 'delete', localId: 'remove', entityId: 'one'} as const;
    expect(draftOperationSummary({...remove, collection: 'port_objects'}, labels).before).toBe('web (one)');
    expect(draftOperationSummary({...remove, collection: 'tls_profiles'}, labels).before).toBe('inspection (one)');
    expect(draftOperationSummary({...remove, collection: 'address_objects'}, labels).before).toBe('one');
  });

  it('keeps policy names out of unrelated collections using the same identifier', () => {
    const move = draftOperationSummary({
      op: 'move', localId: 'move', collection: 'content_profiles.content_rules', entityId: 'rule',
      position: {kind: 'after', reference: 'client:anchor'},
    }, names);
    expect(move.after).toBe('After client:anchor');
  });
});

describe('content match frequency', () => {
  it.each([
    [0, 'every match'], [1, 'every match'], [2, 'every 2nd match'], [3, 'every 3rd match'],
    [11, 'every 11th match'], [12, 'every 12th match'], [13, 'every 13th match'], [21, 'every 21st match'],
  ] as const)('formats interval %i', (value, label) => {
    expect(matchFrequency(value)).toBe(label);
  });
});

describe('draft review previews', () => {
  it('distinguishes removing a value from setting a false or zero value', () => {
    expect(draftValueSummary('')).toBe('Cleared');
    expect(draftValueSummary([])).toBe('Cleared');
    expect(draftValueSummary(false)).toBe('false');
    expect(draftValueSummary(0)).toBe('0');
  });

  it('reports the operation and count for redacted changes', () => {
    expect(draftValueSummary('[redacted:clear]')).toBe('Cleared · redacted');
    expect(draftValueSummary('[redacted:replace]')).toBe('Replaced · redacted');
    expect(draftValueSummary('[redacted:replace:1]')).toBe('Replaced · redacted · 1 item');
    expect(draftValueSummary('[redacted:replace:12]')).toBe('Replaced · redacted · 12 items');
  });

  it('limits previews to three entries and identifies assignments by name', () => {
    expect(draftValueSummary([{name: 'office', tls_profile: 'inspect'}])).toBe('1 item · office');
    expect(draftValueSummary([0, 1, 2])).toBe('3 items · 0, 1, 2');
    expect(draftValueSummary(['a', 'b', 'c', 'd'])).toBe('4 items · a, b, c, …');
    const limit = 'a'.repeat(160);
    expect(draftValueSummary(limit)).toBe(limit);
    expect(draftValueSummary(limit + 'b')).toBe(limit.slice(0, 157) + '…');
  });

  it('identifies dependent edits even when a pending object has no name yet', () => {
    expect(draftDependencyLabel({path: 'policy.[0].disabled', value: true})).toBe('policy.[0].disabled');
    expect(draftDependencyLabel(anchor)).toBe('Office');
    expect(draftDependencyLabel({...anchor, fields: {}})).toBe('anchor');
  });
});
