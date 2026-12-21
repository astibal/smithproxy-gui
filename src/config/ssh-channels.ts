import type {SshProfileDetails} from '../api/models';

export const sessionChannels = [
  {field: 'shell', key: 'shell', label: 'Shell'},
  {field: 'exec', key: 'exec', label: 'Exec'},
  {field: 'subsystem', key: 'subsystem', label: 'Subsystem'},
  {field: 'pty', key: 'pty', label: 'PTY'},
  {field: 'environment', key: 'environment', label: 'Environment'},
] as const;

export const forwardingChannels = [
  {field: 'local_forward', key: 'localForward', label: 'Local forwarding'},
  {field: 'remote_forward', key: 'remoteForward', label: 'Remote forwarding'},
  {field: 'x11', key: 'x11', label: 'X11 forwarding'},
  {field: 'agent', key: 'agent', label: 'Agent forwarding'},
] as const;

export const sshChannels = [...sessionChannels, ...forwardingChannels];
export type SshChannel = typeof sshChannels[number];

export function channelId(channel: SshChannel): string {
  return 'ssh-' + channel.field.replaceAll('_', '-');
}

// Snapshot flags and boolean overrides share the same meaning as pass/reject
// in the draft. Resolve precedence before decoding, regardless of type.
export function channelAction(
  profile: SshProfileDetails, channel: SshChannel, override: unknown,
): 'pass' | 'reject' {
  const value = override === undefined ? profile[channel.key] : override;
  return value === true || value === 'pass' ? 'pass' : 'reject';
}
