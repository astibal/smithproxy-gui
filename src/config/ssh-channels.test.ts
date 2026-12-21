import {describe, expect, it} from 'vitest';
import type {SshProfileDetails} from '../api/models';
import {channelAction, channelId, sshChannels} from './ssh-channels';

const profile: SshProfileDetails = {
  hostKeyConfigured: false, hostKey: '', hostKeyPolicy: 'strict',
  shell: true, exec: false, subsystem: false, pty: true, environment: false,
  localForward: true, remoteForward: false, x11: false, agent: false,
};

describe('SSH profile channel controls', () => {
  it('links each search result to a distinct editor field', () => {
    expect(sshChannels.map(channelId)).toEqual([
      'ssh-shell', 'ssh-exec', 'ssh-subsystem', 'ssh-pty', 'ssh-environment',
      'ssh-local-forward', 'ssh-remote-forward', 'ssh-x11', 'ssh-agent',
    ]);
  });

  it('uses the saved flags only when there is no draft override', () => {
    const allowed = sshChannels.filter(channel => channelAction(profile, channel, undefined) === 'pass');
    expect(allowed.map(channel => channel.field)).toEqual(['shell', 'pty', 'local_forward']);
  });

  it('applies both forms of draft changes even when they reverse the saved value', () => {
    for (const channel of sshChannels) {
      for (const value of [true, 'pass']) expect(channelAction(profile, channel, value)).toBe('pass');
      for (const value of [false, 'reject', 'unknown', null]) {
        expect(channelAction(profile, channel, value)).toBe('reject');
      }
    }
  });
});
