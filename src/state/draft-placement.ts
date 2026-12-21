import type {DraftPosition} from '../api/draft-client';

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
