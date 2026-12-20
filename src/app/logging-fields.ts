import {MAXIMUM_CAPTURE_QUOTA_MIB} from '../api/config-client';
import type {SystemSettings} from '../api/models';

export const logNumbers = {
  quota: {path: 'write_pcap_single_quota', id: 'logging-pcap-quota', label: 'Single PCAP quota (MiB)', key: 'pcapSingleQuota', max: MAXIMUM_CAPTURE_QUOTA_MIB},
  level: {path: 'log_level', id: 'logging-level', label: 'Log level', key: 'level', max: 8},
  port: {path: 'syslog_port', id: 'logging-syslog-port', label: 'Syslog port', key: 'syslogPort', max: 65535},
  facility: {path: 'syslog_facility', id: 'logging-syslog-facility', label: 'Syslog facility', key: 'syslogFacility', max: 32},
  severity: {path: 'syslog_level', id: 'logging-syslog-level', label: 'Syslog level', key: 'syslogLevel', max: 8},
} as const;

// Only index explicitly listed fields. Text may match a query, but its
// contents stay out of result descriptions.
export const logText = {
  directory: {path: 'write_payload_dir', id: 'payload-directory', label: 'Payload directory', kind: 'path',
    read: (s: SystemSettings) => s.logging.payloadDirectory},
  file: {path: 'log_file', id: 'log-file', label: 'Log file', kind: 'path',
    read: (s: SystemSettings) => s.logging.file},
  tlsFile: {path: 'sslkeylog_file', id: 'tls-key-log-file', label: 'TLS key log file', kind: 'path',
    read: (s: SystemSettings) => s.logging.sslKeyFile},
  server: {path: 'syslog_server', id: 'syslog-server', label: 'Syslog server', kind: 'host',
    read: (s: SystemSettings) => s.logging.syslogServer},
  prefix: {path: 'write_payload_file_prefix', id: 'payload-prefix', label: 'Payload filename prefix', kind: 'filename',
    read: (s: SystemSettings) => s.auxiliary.payloadFilePrefix},
  suffix: {path: 'write_payload_file_suffix', id: 'payload-suffix', label: 'Payload filename suffix', kind: 'filename',
    read: (s: SystemSettings) => s.auxiliary.payloadFileSuffix},
} as const;
