import {describe, expect, it} from 'vitest';
import {reviewAdministratorKeys} from '../app/administrator-editor';

describe('administrator key editor', () => {
  const inventory = {
    revision: '1', contentHash: 'test', restartRequired: false,
    administrators: [{
      name: 'operator', enabled: true, passwordAuthentication: true,
      authorizedKeys: ['first', 'second'],
    }],
  };
  const review = (authorizedKeys: string) =>
    reviewAdministratorKeys({name: 'operator', authorizedKeys}, inventory);

  it('uses the submitted order and ignores whitespace-only edits', () => {
    expect(review(' first \r\n\r\nsecond  ').canSave).toBe(false);
    expect(review('second\nfirst')).toMatchObject({canSave: true, keys: ['second', 'first']});
  });

  it('accepts both limits inclusively and rejects an excess without submitting a prefix', () => {
    const lines = Array.from({length: 32}, (_, i) => String(i).padEnd(4096, 'x'));
    expect(review(lines.join('\n'))).toMatchObject({canSave: true, keys: lines});
    expect(review(lines.join('\n') + 'x').canSave).toBe(false);
    expect(review(lines.join('\n') + '\nextra').canSave).toBe(false);
  });

  it('requires the edited account to remain in the inventory', () => {
    const draft = reviewAdministratorKeys({name: 'removed', authorizedKeys: 'key'}, inventory);
    expect(draft.canSave).toBe(false);
    expect(draft.error).toContain('Account unavailable');
  });
});
