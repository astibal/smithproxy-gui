import {describe, expect, it} from 'vitest';
import type {GuiBootstrapConfiguration, GuiConfiguration} from '../api/system-client';
import {guiStartupChanges} from './gui-startup-changes';

const backend = {bindAddress: '127.0.0.1', basePath: '/gui', port: 18082};
const saved: GuiConfiguration = {state: 'ready', restartRequired: true, backend};
const draft: GuiBootstrapConfiguration = {backend, frontend: undefined, gateway: undefined, smithproxy: undefined};

describe('GUI startup comparison', () => {
  it('ignores runtime data, disabled sections and fields outside the editor', () => {
    const current = {...saved, activeBackend: {...backend, port: 18080}};
    const pending = {...draft, backend: {...backend, extra: 'unexpected'}, disabled: {frontend: {assetRoot: '/private'}}};
    expect(guiStartupChanges(current, pending)).toEqual([]);
  });

  it('distinguishes removing a section from adding one', () => {
    const frontend = {assetRoot: '/srv/gui'};
    expect(guiStartupChanges({...saved, frontend}, draft)[0]?.rows).toEqual([
      {target: 'frontend', label: 'Frontend asset root', saved: '/srv/gui', draft: 'Not configured'},
    ]);
    expect(guiStartupChanges(saved, {...draft, frontend})[0]?.rows).toEqual([
      {target: 'frontend.assetRoot', label: 'Frontend asset root', saved: 'Not configured', draft: '/srv/gui'},
    ]);
  });

  it('compares the saved listener independently of the running one', () => {
    const activeBackend = {...backend, port: 18083};
    expect(guiStartupChanges({...saved, activeBackend}, {...draft, backend: activeBackend})).toEqual([
      {label: 'Listener', rows: [{target: 'backend.port', label: 'Backend port', saved: '18082', draft: '18083'}]},
    ]);
  });
});
