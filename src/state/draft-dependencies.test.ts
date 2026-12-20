import {describe, expect, it} from 'vitest';
import type {DraftCreateOperation, DraftSnapshot} from '../api/draft-client';
import {draftReferences, pendingCreateRemovalBlocker} from './draft-dependencies';

const policy: DraftCreateOperation = {
  op: 'create', collection: 'policy', clientId: 'web', localId: 'create-web', parentId: null,
  position: {kind: 'last', reference: null},
  fields: {name: 'web', src: ['office'], dst: ['office'], tls_profile: 'inspect'},
};

const draft: DraftSnapshot = {
  id: 'draft', version: 1, baseRevision: null,
  privateProfileReferencesComplete: true, privateProfileReferences: [],
  changes: [
    {path: 'policy.[0].src', value: ['office']},
    {path: 'routing.[0].dnat_address', value: ['office']},
    {path: 'policy.[0].sport', value: ['office']},
    {path: 'policy.[1].dst', value: ['office-west']},
  ],
  structuralOperations: [policy],
};

describe('draft dependencies', () => {
  it('counts each referencing row once and distinguishes fields, collections and exact names', () => {
    expect(draftReferences(draft, 'office', 'address_objects')).toEqual([...draft.changes.slice(0, 2), policy]);
    expect(draftReferences(draft, 'office', 'port_objects')).toEqual([draft.changes[2]]);
    expect(draftReferences(draft, 'inspect', 'tls_profiles')).toEqual([policy]);
    expect(draftReferences(draft, 'inspect', 'ssh_profiles')).toEqual([]);
    expect(draftReferences(draft, 'inspect', 'tls_profiles', policy.localId)).toEqual([]);
  });

  it('ignores a signature’s own flow steps but finds external position dependencies', () => {
    const signature: DraftCreateOperation = {
      ...policy, collection: 'starttls_signatures', clientId: 'sig', localId: 'create-sig', fields: {name: 'sig'},
    };
    const flow: DraftCreateOperation = {
      ...signature, collection: 'starttls_signatures.flow', clientId: 'step', localId: 'create-step',
      parentId: 'sig', fields: {}, position: {kind: 'before', reference: 'client:sig'},
    };
    const linked = {...draft, structuralOperations: [signature, flow]};
    expect(pendingCreateRemovalBlocker(linked, signature.localId)).toBeUndefined();
    const move = {
      op: 'move', localId: 'move-step', collection: 'starttls_signatures.flow', entityId: 'step-2',
      position: {kind: 'before', reference: 'client:step'},
    } as const;
    const anchored = {...draft, structuralOperations: [signature, flow, move]};
    for (const item of [signature, flow]) {
      expect(pendingCreateRemovalBlocker(anchored, item.localId)?.dependencies).toEqual([move]);
    }
  });
});
