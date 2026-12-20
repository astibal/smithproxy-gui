import type {
  DraftChange, DraftCreateOperation, DraftScalar, DraftSnapshot, DraftStructuralCollection, DraftStructuralOperation,
} from '../api/draft-client';

type DraftDependency = DraftChange | DraftStructuralOperation;

export interface RemovalBlocker {
  message: string;
  dependencies: ReadonlyArray<DraftDependency>;
}

function referenceSpecifications(collection: DraftCreateOperation['collection']): ReadonlyArray<{
  collection: DraftCreateOperation['collection'];
  fields: ReadonlyArray<string>;
}> {
  if (collection === 'address_objects') return [
    {collection: 'policy', fields: ['src', 'dst']},
    {collection: 'routing', fields: ['dnat_address']},
  ];
  if (collection === 'port_objects') return [
    {collection: 'policy', fields: ['sport', 'dport']},
    {collection: 'routing', fields: ['dnat_port']},
  ];
  if (collection === 'proto_objects') return [{collection: 'policy', fields: ['proto']}];
  const profileFields: Partial<Record<DraftCreateOperation['collection'], string>> = {
    routing: 'routing', tls_profiles: 'tls_profile', ssh_profiles: 'ssh_profile',
    detection_profiles: 'detection_profile', content_profiles: 'content_profile',
    auth_profiles: 'auth_profile', alg_dns_profiles: 'alg_dns_profile',
    script_profiles: 'script_profile',
  };
  const field = profileFields[collection];
  return field ? [{collection: 'policy', fields: [field]}] : [];
}

// Object usage badges and removal guards must agree, including references in new rows.
export function draftReferences(
  draft: DraftSnapshot | undefined, name: string, collection: DraftStructuralCollection, excludedLocalId?: string,
): DraftDependency[] {
  if (!draft) return [];
  const specifications = referenceSpecifications(collection);
  if (!specifications.length) return [];
  const references = (value: DraftScalar | undefined) =>
    value === name || (Array.isArray(value) && value.includes(name));
  const structuralReferences = draft.structuralOperations.filter(operation =>
    operation.op === 'create' && operation.localId !== excludedLocalId &&
    specifications.some(specification =>
      operation.collection === specification.collection &&
      specification.fields.some(field => references(operation.fields[field]))));
  const changedReferences = draft.changes.filter(change => specifications.some(specification =>
    change.path.startsWith(`${specification.collection}.[`) &&
    specification.fields.some(field => change.path.endsWith(`].${field}`)) &&
    references(change.value)));
  return [...changedReferences, ...structuralReferences];
}

export function pendingCreateRemovalBlocker(
  draft: DraftSnapshot | undefined, localId: string,
): RemovalBlocker | undefined {
  if (!draft) return undefined;
  const operation = draft.structuralOperations.find(item => item.localId === localId);
  if (operation?.op !== 'create') return undefined;
  const removedCreates = new Set<DraftCreateOperation>([operation]);
  const signatureCollection = operation.collection === 'starttls_signatures' ||
    operation.collection === 'detection_signatures';
  const flowCollection = operation.collection === 'starttls_signatures.flow' ||
    operation.collection === 'detection_signatures.flow';
  const linkedParent = flowCollection
    ? draft.structuralOperations.find(candidate => candidate.op === 'create' &&
        (candidate.collection === 'starttls_signatures' ||
          candidate.collection === 'detection_signatures') &&
        candidate.clientId === operation.parentId)
    : operation;
  if ((signatureCollection || flowCollection) && linkedParent?.op === 'create') {
    removedCreates.add(linkedParent);
    draft.structuralOperations.forEach(candidate => {
      if (candidate.op === 'create' && candidate.parentId === linkedParent.clientId &&
          (candidate.collection === 'starttls_signatures.flow' ||
            candidate.collection === 'detection_signatures.flow')) {
        removedCreates.add(candidate);
      }
    });
  }
  const removedReferences = new Set(
    [...removedCreates].map(candidate => `client:${candidate.clientId}`),
  );
  const removedLocalIds = new Set([...removedCreates].map(candidate => candidate.localId));
  const orderedDependents = draft.structuralOperations.filter(candidate =>
    !removedLocalIds.has(candidate.localId) &&
    (candidate.op === 'create' || candidate.op === 'move') &&
    candidate.position.reference !== null && removedReferences.has(candidate.position.reference));
  if (orderedDependents.length) {
    return {
      message: 'Remove dependent draft changes before removing this pending item.',
      dependencies: orderedDependents,
    };
  }
  const name = operation.fields['name'];
  if (typeof name !== 'string') return undefined;
  const dependencies = draftReferences(draft, name, operation.collection, localId);
  if (!dependencies.length) return undefined;
  return {message: 'Remove pending draft references before removing this create operation.', dependencies};
}

export function draftChangeRemovalBlocker(
  draft: DraftSnapshot | undefined, path: string,
): RemovalBlocker | undefined {
  const change = draft?.changes.find(item => item.path === path);
  if (!change || typeof change.value !== 'string' || !path.endsWith('].name')) return undefined;
  const collections: ReadonlyArray<DraftCreateOperation['collection']> = [
    'address_objects', 'port_objects', 'proto_objects', 'routing', 'tls_profiles',
    'content_profiles', 'ssh_profiles', 'detection_profiles', 'alg_dns_profiles',
    'script_profiles', 'auth_profiles',
  ];
  const collection = collections.find(candidate => path.startsWith(`${candidate}.[`));
  if (!collection) return undefined;
  const dependencies = draftReferences(draft, change.value, collection);
  if (!dependencies.length) return undefined;
  return {message: 'Remove pending references before removing this rename change.', dependencies};
}
