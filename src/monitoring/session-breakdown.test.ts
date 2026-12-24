import {expect, test} from 'vitest';
import {sessionBreakdown} from './session-breakdown';

test('counts active clients and each classification once per observed connection', () => {
  const entry = {
    active: true, sourceAddress: '2001:db8::1', protocol: 'tls',
    siftClassifications: ['HTTPS'], loredClassifications: ['HTTPS', 'Web'],
  };
  const observations = [
    entry, {...entry, loredClassifications: []},
    {...entry, sourceAddress: '192.0.2.1', protocol: 'tcp', siftClassifications: [], loredClassifications: []},
    {...entry, active: false, sourceAddress: '192.0.2.2'},
  ];
  expect(sessionBreakdown(observations)).toEqual({
    total: 3, sources: [['2001:db8::1', 2], ['192.0.2.1', 1]],
    labels: [['HTTPS', 2], ['Web', 1]], protocols: [['tls', 2], ['tcp', 1]],
  });
  expect(sessionBreakdown([])).toEqual({total: 0, sources: [], labels: [], protocols: []});
});
