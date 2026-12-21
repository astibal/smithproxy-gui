import {describe, expect, it} from 'vitest';
import {guiStartupChanges} from '../app/gui-startup-changes';
import {createGuiDraft} from './gui-configuration-view';

describe('GUI startup drafts', () => {
  const absent = {state: 'absent', restartRequired: false} as const;
  const backend = {bindAddress: '127.0.0.1', basePath: '/gui', port: 18082};

  it('starts each new configuration with independent defaults', () => {
    const first = createGuiDraft(absent);
    const second = createGuiDraft(absent);
    expect(first.smithproxy?.credentialEnabled).toBe(true);
    expect(first.smithproxy).not.toBe(second.smithproxy);
    expect(first.gateway).toBeUndefined();
  });

  it('keeps omitted sections absent when editing an existing listener', () => {
    const saved = {state: 'ready', restartRequired: false, backend} as const;
    const draft = createGuiDraft(saved);
    expect(draft.smithproxy).toBeUndefined();
    expect(guiStartupChanges(saved, draft)).toEqual([]);
  });

  it('keeps the saved comparison independent of edits to the core connection', () => {
    const smithproxy = {...createGuiDraft(absent).smithproxy!, credentialEnabled: false};
    const saved = {state: 'ready', restartRequired: false, backend, smithproxy} as const;
    const draft = createGuiDraft(saved);
    expect(guiStartupChanges(saved, draft)).toEqual([]);
    draft.smithproxy!.credentialEnabled = true;
    expect(saved.smithproxy.credentialEnabled).toBe(false);
    expect(guiStartupChanges(saved, draft)).toHaveLength(1);
  });
});
