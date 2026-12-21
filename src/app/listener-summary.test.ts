import {expect, it} from 'vitest';
import {activeListenerSummary} from './listener-summary';

const tcp = {name: 'tcp', sessionsActive: 3};
const tls = {name: 'tls', sessionsActive: 1};

it('ranks the complete sample and preserves ties', () => {
  expect(activeListenerSummary(4, [tls, tcp])).toBe('Top listener · tcp (3)');
  expect(activeListenerSummary(7, [tls, tcp, {...tls, name: 'udp', sessionsActive: 3}]))
    .toBe('Top 2 listeners · 3 each');
});

it('does not infer a leader from an empty or inconsistent sample', () => {
  expect(activeListenerSummary(0, [])).toBe('');
  expect(activeListenerSummary(5, [tcp])).toBe('No listener breakdown');
  expect(activeListenerSummary(2, [tcp])).toBe('No listener breakdown');
});
