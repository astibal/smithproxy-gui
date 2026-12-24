import type {LiveSessionEntry} from '../api/system-client';

// The inventory is bounded. Its active subset may be smaller than the global
// counter, so both charts and drill-downs use the same observed connections.
type Observation = Pick<LiveSessionEntry,
  'active' | 'sourceAddress' | 'protocol' | 'siftClassifications' | 'loredClassifications'>;

export function sessionBreakdown(entries: readonly Observation[]) {
  const sources = new Map<string, number>();
  const labels = new Map<string, number>();
  const protocols = new Map<string, number>();
  let total = 0;
  function count(group: Map<string, number>, key: string) {
    if (key) group.set(key, (group.get(key) ?? 0) + 1);
  }
  for (const entry of entries) {
    if (!entry.active) continue;
    total++;
    count(sources, entry.sourceAddress);
    count(protocols, entry.protocol);
    // One session may carry the same classification from both collectors.
    for (const label of new Set([...entry.siftClassifications, ...entry.loredClassifications])) {
      count(labels, label);
    }
  }
  const rank = (group: Map<string, number>) =>
    [...group].sort(([a, x], [b, y]) => y - x || a.localeCompare(b));
  return {total, sources: rank(sources), labels: rank(labels), protocols: rank(protocols)};
}
