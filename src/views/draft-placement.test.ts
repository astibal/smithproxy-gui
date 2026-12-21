import {describe, expect, it} from 'vitest';
import {parsePlacement, placementValue} from '../state/draft-placement';

describe('draft placement', () => {
  it.each(['first', 'last', 'before:policy-1', 'after:client:a:b'])('preserves %s', value => {
    const position = parsePlacement(value);
    expect(position).toBeDefined();
    expect(placementValue(position!)).toBe(value);
  });

  it.each(['', 'after', 'before:', 'after:', 'last:policy-1', 'unknown:policy-1'])(
    'rejects malformed option %s', value => expect(parsePlacement(value)).toBeUndefined(),
  );
});
