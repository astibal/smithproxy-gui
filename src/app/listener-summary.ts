import type {ListenerMetrics} from '../api/system-client';

type Listener = Pick<ListenerMetrics, 'name' | 'sessionsActive'>;

export function activeListenerSummary(total: number, listeners: readonly Listener[]): string {
  if (!total) return '';
  // Only rank listeners when their counts account for the whole sample.
  const counted = listeners.reduce((sum, listener) => sum + listener.sessionsActive, 0);
  if (counted !== total) return 'No listener breakdown';

  const peak = Math.max(...listeners.map(listener => listener.sessionsActive));
  const leaders = listeners.filter(listener => listener.sessionsActive === peak);
  const count = peak.toLocaleString();
  if (leaders.length > 1) return `Top ${leaders.length} listeners · ${count} each`;
  return `Top listener · ${leaders[0]!.name} (${count})`;
}
