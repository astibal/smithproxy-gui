import type {DraftCreateOperation, DraftStructuralCollection, DraftStructuralOperation} from '../api/draft-client';
import type {DrawerKind} from './drawer-store';

type Editor = {
  kind: DrawerKind;
  title: string;
  signatureKind?: 'starttls' | 'detection';
};

const profile = {kind: 'profile', title: 'New profile'} as const;
const signature = {kind: 'signature', title: 'New signature'} as const;
const flow = {kind: 'signature-flow', title: 'New signature flow step'} as const;

// Draft badges and reopened editors must identify the same object. Inline
// collections belong to a system drawer and have no standalone editor.
export const draftEditors = {
  policy: {kind: 'policy', title: 'New policy'},
  address_objects: {kind: 'address', title: 'New address object'},
  port_objects: {kind: 'port', title: 'New port object'},
  proto_objects: {kind: 'protocol', title: 'New protocol object'},
  routing: profile,
  tls_profiles: profile,
  content_profiles: profile,
  ssh_profiles: profile,
  script_profiles: profile,
  auth_profiles: profile,
  detection_profiles: profile,
  alg_dns_profiles: profile,
  'content_profiles.content_rules': {kind: 'content-rule', title: 'New content rule'},
  tls_ca: {kind: 'authority', title: 'New certificate authority'},
  starttls_signatures: {...signature, signatureKind: 'starttls'},
  detection_signatures: {...signature, signatureKind: 'detection'},
  'starttls_signatures.flow': flow,
  'detection_signatures.flow': flow,
  'settings.interfaces': null,
  'networking.bypass': null,
} as const satisfies Record<DraftStructuralCollection, Editor | null>;

// A new signature owns its initial flow step in the same drawer.
export function draftSignatureParent(
  operations: readonly DraftStructuralOperation[], step: DraftCreateOperation,
) {
  return operations.find(candidate =>
    candidate.op === 'create' && draftEditors[candidate.collection]?.kind === 'signature' &&
    candidate.clientId === step.parentId);
}

export function hasMoveEditor(kind: DrawerKind): boolean {
  return kind === 'policy' || kind === 'content-rule' || kind === 'signature-flow';
}
