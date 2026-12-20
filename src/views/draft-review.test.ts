import {describe, expect, it} from 'vitest';
import type {DraftCreateOperation, DraftPosition} from '../api/draft-client';
import {draftOperationSummary, draftPolicyNames} from './draft-review';

const anchor: DraftCreateOperation = {
  op: 'create', clientId: 'anchor', localId: 'create-anchor', collection: 'policy',
  fields: {name: 'Office'}, position: {kind: 'first', reference: null}, parentId: null,
};
const names = draftPolicyNames([], [anchor]);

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
    expect(create.after).toBe(`Guest · 1 field · ${expected}`);
  });

  it('keeps policy names out of unrelated collections using the same identifier', () => {
    const move = draftOperationSummary({
      op: 'move', localId: 'move', collection: 'content_profiles.content_rules', entityId: 'rule',
      position: {kind: 'after', reference: 'client:anchor'},
    }, names);
    expect(move.after).toBe('After client:anchor');
  });
});
