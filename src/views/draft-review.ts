import {html, nothing} from 'lit';
import type {ConfigSnapshot, ProfileObject} from '../api/models';
import type {DraftAuthIdentity, DraftCreateOperation, DraftPreflight, DraftScalar, DraftSnapshot, DraftStructuralOperation, DraftValidation} from '../api/draft-client';
import type {RemovalBlocker} from '../state/draft-dependencies';
import {displayState} from '../state/system-status';

type RevealRow = (key: string) => void;

export function draftResultSummary(
  operations: number, {warningCount, restart}: Pick<DraftValidation, 'warningCount' | 'restart'>,
): string {
  return `${operations} operation${operations === 1 ? '' : 's'} · ` +
    `${warningCount} warning${warningCount === 1 ? '' : 's'} · restart ${restart.replaceAll('-', ' ')}`;
}

export function draftValueSummary(value: DraftScalar): string {
  if (value === '[redacted:clear]') return 'Cleared · redacted';
  if (value === '[redacted:replace]') return 'Replaced · redacted';
  if (typeof value === 'string') {
    const redactedCollection = /^\[redacted:replace:(\d+)]$/.exec(value);
    if (redactedCollection) {
      const count = Number(redactedCollection[1]);
      return `Replaced · redacted · ${count} item${count === 1 ? '' : 's'}`;
    }
  }
  if (value === '' || (Array.isArray(value) && value.length === 0)) return 'Cleared';
  if (Array.isArray(value)) {
    const preview = value.slice(0, 3).map(item => typeof item === 'object' ? item.name : item).join(', ');
    return `${value.length} item${value.length === 1 ? '' : 's'}${preview ? ` · ${preview}` : ''}${value.length > 3 ? ', …' : ''}`;
  }
  const text = String(value);
  return text.length > 160 ? `${text.slice(0, 157)}…` : text;
}

function identityAssignment(identity: DraftAuthIdentity) {
  const profiles = [
    identity.detection_profile && `Detection: ${identity.detection_profile}`,
    identity.content_profile && `Content: ${identity.content_profile}`,
    identity.tls_profile && `TLS: ${identity.tls_profile}`,
    identity.alg_dns_profile && `DNS: ${identity.alg_dns_profile}`,
  ].filter(Boolean);
  return html`<span class="draft-identity"><strong>${identity.name}</strong>
    ${profiles.length ? profiles.join(' · ') : 'No profile overrides'}</span>`;
}

export function renderDraftValue(value: DraftScalar) {
  if (Array.isArray(value) && value.length && value.every(item => typeof item === 'object')) {
    return value.map(identityAssignment);
  }
  const summary = draftValueSummary(value);
  // A change can be entirely beyond the preview. Keep the complete value
  // next to its own revision without opening an editor or changing the draft.
  if (Array.isArray(value) && (value.length > 3 || summary.length > 160)) {
    return html`<details class="draft-full-value">
      <summary><span>${summary.length > 160 ? summary.slice(0, 157) + '…' : summary}</span>
        <span>${value.length} ${value.length === 1 ? 'item' : 'items'}</span></summary>
      <ol tabindex="0">${value.map(item => html`<li>${item}</li>`)}</ol>
    </details>`;
  }
  if (typeof value === 'string' && value.length > 160) {
    return html`<details class="draft-full-value">
      <summary><span>${summary}</span><span>Full value</span></summary>
      <pre tabindex="0">${value}</pre>
    </details>`;
  }
  return summary;
}

// IDs are local to a collection. Only index collections referenced by the draft.
export function draftEntityNames(
  snapshot: ConfigSnapshot | undefined, operations: ReadonlyArray<DraftStructuralOperation>,
  profileCollection: (profile: ProfileObject) => DraftStructuralOperation['collection'] | undefined,
): ReadonlyMap<string, string> {
  const names = new Map<string, string>();
  const deleted = new Set(operations.filter(item => item.op === 'delete').map(item => item.collection));
  if (snapshot && deleted.size) {
    if (deleted.has('address_objects')) {
      for (const item of snapshot.addresses) names.set(`address_objects:${item.id}`, item.name);
    }
    if (deleted.has('port_objects')) {
      for (const item of snapshot.ports) names.set(`port_objects:${item.id}`, item.name);
    }
    if (deleted.has('proto_objects')) {
      for (const item of snapshot.protocols) names.set(`proto_objects:${item.id}`, item.name);
    }
    const deletingProfiles = [...deleted].some(key => key === 'routing' || key.endsWith('_profiles'));
    for (const profile of deletingProfiles ? snapshot.profiles : []) {
      const collection = profileCollection(profile);
      if (collection && deleted.has(collection)) names.set(`${collection}:${profile.id}`, profile.name);
    }
  }

  // Positions here refer to the persistent order, before pending moves.
  // Never include match expressions or replacement values in labels.
  const collections = new Set(operations.map(item => item.collection));
  if (snapshot && collections.has('content_profiles.content_rules')) {
    for (const profile of snapshot.profiles) {
      if (!profile.content) continue;
      names.set(`content_profiles:${profile.id}`, profile.name);
      profile.content.rules.forEach((rule, index) => {
        names.set(`content_profiles.content_rules:${rule.id}`, `${profile.name} · Rule ${index + 1}`);
      });
    }
  }

  const assets = snapshot?.securityAssets;
  if (assets && deleted.has('tls_ca')) {
    for (const authority of assets.certificateAuthorities) names.set(`tls_ca:${authority.id}`, authority.name);
  }
  if (assets && operations.some(item => item.collection.includes('_signatures'))) {
    for (const signature of assets.signatures) {
      const collection = `${signature.kind}_signatures` as const;
      names.set(`${collection}:${signature.id}`, signature.name);
      if (!collections.has(`${collection}.flow`)) continue;
      signature.flow.forEach((step, index) => {
        names.set(`${collection}.flow:${step.id}`, `${signature.name} · Step ${index + 1}`);
      });
    }
  }

  // A signature and its first step can be created in the same draft.
  for (const item of operations) {
    if (item.op !== 'create') continue;
    const parent = item.collection === 'content_profiles' || item.collection.endsWith('_signatures');
    if (!parent) continue;
    const name = item.fields['name'];
    if (typeof name === 'string' && name) names.set(`parent:${item.collection}:${item.clientId}`, name);
  }

  if (!collections.has('policy')) return names;
  for (const policy of snapshot?.policies ?? []) names.set(`policy:${policy.id}`, policy.name);
  for (const item of operations) {
    if (item.collection !== 'policy' || item.op !== 'create') continue;
    const name = item.fields['name'];
    if (typeof name === 'string') names.set(`policy:client:${item.clientId}`, name);
  }
  return names;
}

export function draftOperationSummary(operation: DraftStructuralOperation, entityNames: ReadonlyMap<string, string>) {
  const describe = (id: string) => {
    const name = entityNames.get(`${operation.collection}:${id}`);
    return name && name !== id ? `${name} (${id})` : id;
  };
  if (operation.op === 'delete') return {before: describe(operation.entityId), after: 'Deleted'};

  const {kind, reference} = operation.position;
  const placement = reference === null ? displayState(kind) : `${displayState(kind)} ${describe(reference)}`;
  if (operation.op === 'move') {
    const label = describe(operation.entityId);
    const nested = operation.collection === 'content_profiles.content_rules' || operation.collection.endsWith('.flow');
    const hasOrdinal = nested && entityNames.has(`${operation.collection}:${operation.entityId}`);
    return {before: hasOrdinal ? label : `${label} · Current position`, after: placement};
  }

  if (operation.parentId && (operation.collection.endsWith('.flow') ||
      operation.collection === 'content_profiles.content_rules')) {
    const parent = operation.collection.split('.')[0];
    const key = `${parent}:${operation.parentId}`;
    const label = entityNames.get(`parent:${key}`) ?? entityNames.get(key) ?? operation.parentId;
    const {side, type, replace_each_nth: interval} = operation.fields;
    const parts = [label];
    if (parent === 'content_profiles') {
      if (typeof interval === 'number') parts.push(matchFrequency(interval));
    } else {
      if (side === 'r' || side === 'w') parts.push(side.toUpperCase());
      if (type === 'regex' || type === 'simple') parts.push(type);
    }
    const anchor = reference ? describe(reference) : "";
    const prefix = `${label} · `;
    const sameParent = anchor.startsWith(prefix);
    const position = sameParent ? `${displayState(kind)} ${anchor.slice(prefix.length)}` : placement;
    return {before: null, after: [...parts, position].join(' · ')};
  }

  const name = operation.fields['name'];
  const label = typeof name === 'string' && name ? name : operation.clientId;
  const detail = creationDetail(operation);
  return {before: null, after: [label, detail, placement].filter(Boolean).join(' · ')};
}

const ordinals = new Intl.PluralRules('en', {type: 'ordinal'});
const suffixes: Partial<Record<Intl.LDMLPluralRule, string>> = {one: 'st', two: 'nd', few: 'rd'};

export function matchFrequency(interval: number): string {
  if (interval <= 1) return 'every match';
  return `every ${interval}${suffixes[ordinals.select(interval)] ?? 'th'} match`;
}

function creationDetail({collection, fields}: DraftCreateOperation): string {
  if (collection === 'policy') return '';
  if (collection === 'address_objects' && typeof fields.type === 'string' && typeof fields.value === 'string') {
    return `${fields.type.toUpperCase()} ${fields.value}`;
  }
  if (collection === 'port_objects' && typeof fields.start === 'number' && typeof fields.end === 'number') {
    return fields.start === fields.end ? `Port ${fields.start}` : `Ports ${fields.start}–${fields.end}`;
  }
  if (collection === 'proto_objects' && typeof fields.id === 'number') return `IP protocol ${fields.id}`;

  const count = Object.keys(fields).length;
  return `${count} ${count === 1 ? 'field' : 'fields'}`;
}

export function actionTone(action: string): string {
  return action === 'accept' || action === 'deny' || action === 'reject' ? action : '';
}

function policyReferences(values: DraftScalar) {
  if (!Array.isArray(values) || !values.every(item => typeof item === 'string')) return 'Unavailable';
  return values.length > 3 ? renderDraftValue(values) : values.join(', ');
}

function policyEndpoint(addresses?: DraftScalar, ports?: DraftScalar, role?: DraftScalar) {
  const names = addresses === undefined ? 'Unavailable' : policyReferences(addresses);
  return html`
    ${names || 'No address objects'}
    ${Array.isArray(ports) && ports.length ? html`<div>Ports: ${policyReferences(ports)}</div>` : nothing}
    ${role ? html`<div>Role: ${role}</div>` : nothing}
  `;
}

function renderNewPolicy({fields}: DraftCreateOperation, title: string) {
  const action = typeof fields.action === 'string' && fields.action ? fields.action : 'Unknown action';
  const protocol = typeof fields.proto === 'string' ? fields.proto || 'any' : 'Protocol unavailable';
  return html`
    <strong>${title}</strong>
    <div class="draft-policy-action">
      ${fields.disabled === true ? html`<strong>Disabled</strong>` : nothing}
      <span class="action-badge ${actionTone(action)}">${action}</span>
      ${protocol} ${fields.nat ? html`· NAT: ${fields.nat}` : nothing}
    </div>
    <div class="draft-transition">
      <div class="draft-transition-value"><small>Source</small>
        ${policyEndpoint(fields.src, fields.sport, fields.ingress_role)}</div>
      <span class="draft-transition-arrow" aria-hidden="true">→</span>
      <div class="draft-transition-value"><small>Destination</small>
        ${policyEndpoint(fields.dst, fields.dport, fields.egress_role)}</div>
    </div>
  `;
}

export function renderDraftOperation(
  operation: DraftStructuralOperation, {before, after}: ReturnType<typeof draftOperationSummary>,
) {
  if (operation.op === 'create' && operation.collection === 'policy') return renderNewPolicy(operation, after);
  if (operation.op === 'create') return html`<strong>${after}</strong>`;
  return html`<span class="draft-transition">
    <span class="draft-transition-value"><small>Persistent</small>${before}</span>
    <span class="draft-transition-arrow" aria-hidden="true">→</span>
    <span class="draft-transition-value"><small>Pending</small>${after}</span>
  </span>`;
}

export function renderDraftSections(preflight: DraftPreflight, draft: DraftSnapshot | undefined, reveal: RevealRow) {
  if (!draft || preflight.sections.length < 2) return nothing;

  // Mirror the table order and the top-level section names used by preflight.
  // Jump without filtering: commit and discard always affect the entire draft.
  const firstRows = new Map<string, string>();
  for (const change of draft.changes) {
    const section = change.path.split('.', 1)[0];
    if (section && !firstRows.has(section)) firstRows.set(section, `field:${change.path}`);
  }
  for (const operation of draft.structuralOperations) {
    const section = operation.collection.split('.', 1)[0];
    if (section && !firstRows.has(section)) firstRows.set(section, `operation:${operation.localId}`);
  }

  return html`<div class="preflight-sections" role="group" aria-label="Affected configuration sections">
    Jump to
    ${preflight.sections.map(section => {
      const row = firstRows.get(section.name);
      const label = section.name.replaceAll('_', ' ');
      return html`<button type="button" class="secondary preflight-section"
        title=${`Jump to the first change in ${label}`} ?disabled=${!row}
        @click=${() => { if (row) reveal(row); }}>
        ${label} · ${section.changeCount}${section.sensitiveChangeCount ? ` · ${section.sensitiveChangeCount} protected` : ''}
      </button>`;
    })}
  </div>`;
}

export function draftDependencyLabel(item: RemovalBlocker['dependencies'][number]): string {
  if ('path' in item) return item.path;
  if (item.op === 'create') {
    const name = item.fields['name'];
    return typeof name === 'string' && name ? name : item.clientId;
  }
  return `${displayState(item.op)} ${item.entityId}`;
}

export function renderDraftDependencies(blocker: RemovalBlocker | undefined, reveal: RevealRow) {
  if (!blocker) return nothing;
  const links = blocker.dependencies.map(item => {
    const key = 'path' in item ? `field:${item.path}` : `operation:${item.localId}`;
    const label = draftDependencyLabel(item);
    return html`<button type="button" class="secondary"
      @click=${() => reveal(key)}>${label}</button>`;
  });
  if (links.length <= 2) return html`<span class="draft-dependencies">Used by ${links}</span>`;

  return html`<details class="draft-usage">
    <summary>Used by ${links.length} changes</summary>
    <span class="draft-dependencies">${links}</span>
  </details>`;
}
