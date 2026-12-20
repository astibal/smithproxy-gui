import type {CaptureSettings} from '../api/models';

// Search and drawer labels use the same paths as draft collection.
export const captureBooleanFields = {
  'local-enabled': {path: 'local.enabled', label: 'Local capture', read: c => c.local.enabled},
  'remote-enabled': {path: 'remote.enabled', label: 'Remote capture', read: c => c.remote.enabled},
  'checksums': {path: 'options.calculate_checksums', label: 'Calculate checksums', read: c => c.calculateChecksums},
  'metadata': {path: 'options.metadata', label: 'Session metadata blocks', read: c => c.metadata},
  'statistics': {path: 'options.statistics', label: 'Flow statistics blocks', read: c => c.statistics},
  'transport': {path: 'options.transport', label: 'Transport security blocks', read: c => c.transport},
  'protocol-events': {path: 'options.protocol_events', label: 'Protocol lifecycle events', read: c => c.protocolEvents},
} as const satisfies Record<string, {
  path: string; label: string; read: (captures: CaptureSettings) => boolean;
}>;

export const captureTextFields = {
  'local-directory': {path: 'local.dir', kind: 'path',
    label: 'Local directory', read: c => c.local.directory},
  'local-prefix': {path: 'local.file_prefix', kind: 'filename',
    label: 'Local filename prefix', read: c => c.local.filePrefix},
  'local-suffix': {path: 'local.file_suffix', kind: 'filename',
    label: 'Local filename suffix', read: c => c.local.fileSuffix},
  'remote-destination': {path: 'remote.tun_dst', kind: 'host',
    label: 'Remote destination', read: c => c.remote.destination},
  'bind-interface': {path: 'remote.bind_interface', kind: 'interface',
    label: 'Bound interface', read: c => c.remote.bindInterface},
} as const satisfies Record<string, {
  path: string; label: string; kind: string; read: (captures: CaptureSettings) => string;
}>;

export const captureOptions = {
  'local-format': {path: 'local.format', label: 'Local format', read: c => c.local.format},
  'local-quota': {path: 'local.pcap_quota', label: 'Local quota (MiB)', read: c => c.local.quotaMiB},
  'tunnel-type': {path: 'remote.tun_type', label: 'Tunnel type', read: c => c.remote.tunnelType},
  'gre-format': {path: 'remote.gre_format', label: 'GRE format', read: c => c.remote.greFormat},
  'remote-ttl': {path: 'remote.tun_ttl', label: 'Tunnel TTL', read: c => c.remote.ttl},
} satisfies Record<string, {
  path: string; label: string; read: (captures: CaptureSettings) => string | number;
}>;
