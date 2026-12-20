import type {NeighborEntrySnapshot} from '../api/system-client';

export type NeighborOrder = 'reported' | 'traffic' | 'observations' | 'recent' | 'endpoint';

const names = new Intl.Collator(undefined, {numeric: true});

export function neighborTotals(entry: NeighborEntrySnapshot) {
  let observations = 0;
  let traffic = 0;
  for (const sample of entry.samples) {
    observations += sample.observations;
    traffic += sample.bytesUp + sample.bytesDown;
  }
  return {observations, traffic};
}

export function orderNeighbors(entries: readonly NeighborEntrySnapshot[], order: NeighborOrder) {
  if (order === 'reported') return entries;
  if (order === 'endpoint') return [...entries].sort((a, b) => names.compare(a.hostname, b.hostname));

  // Compute one key per endpoint. Stable sorting preserves reported order on ties.
  return entries.map(entry => ({
    entry,
    key: order === 'recent' ? entry.lastSeenUnixSeconds : neighborTotals(entry)[order],
  })).sort((a, b) => b.key - a.key).map(row => row.entry);
}
