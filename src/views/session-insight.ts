import type {LiveSessionSnapshot} from '../api/system-client';

type Session = LiveSessionSnapshot['entries'][number];

// Keep the compact summary, but show why a session matched even when the
// matching classification or LORED status normally appears only in Inspect.
export function sessionInsight(entry: Session, query: string): string {
  const labels = [...entry.siftClassifications, ...entry.loredClassifications];
  const summary = labels.slice(0, 2);
  if (!summary.length) return entry.loredStatus || '—';

  if (query) {
    const matches = (value: string) => query.startsWith('label:')
      ? value.toLocaleLowerCase() === query.slice(6)
      : value.toLocaleLowerCase().includes(query);
    if (!summary.some(matches)) {
      const match = labels.find(matches);
      if (match) summary[1] = match;
      else if (entry.loredStatus && matches(entry.loredStatus)) summary[1] = `LORED: ${entry.loredStatus}`;
    }
  }
  return summary.join(' · ');
}
