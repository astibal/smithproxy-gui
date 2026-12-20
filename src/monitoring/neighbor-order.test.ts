import {expect, it} from 'vitest';
import {orderNeighbors, type NeighborOrder} from './neighbor-order';

const sample = {bytesUp: 5, bytesDown: 1, observations: 1, labels: [], relativeDays: 0};
const entries = [
  {hostname: 'pc10', tags: '', lastSeenUnixSeconds: 30, samples: []},
  {hostname: 'pc2', tags: '', lastSeenUnixSeconds: 20, samples: [{...sample, bytesDown: 6, observations: 3}]},
  {hostname: 'pc1', tags: '', lastSeenUnixSeconds: 20, samples: [sample, {...sample, relativeDays: 3}]},
];

it('orders neighbors across samples and directions without changing the snapshot or breaking ties', () => {
  const names = (order: NeighborOrder) => orderNeighbors(entries, order).map(entry => entry.hostname);
  expect(names('traffic')).toEqual(['pc1', 'pc2', 'pc10']);
  expect(names('upload')).toEqual(['pc1', 'pc2', 'pc10']);
  expect(names('download')).toEqual(['pc2', 'pc1', 'pc10']);
  expect(names('observations')).toEqual(['pc2', 'pc1', 'pc10']);
  expect(names('endpoint')).toEqual(['pc1', 'pc2', 'pc10']);
  expect(names('recent')).toEqual(['pc10', 'pc2', 'pc1']);
  expect(names('reported')).toEqual(['pc10', 'pc2', 'pc1']);
});
