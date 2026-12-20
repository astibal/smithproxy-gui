export const navigation = [
  'Dashboard', 'Network', 'Objects', 'Policy', 'Monitoring', 'Logs', 'System',
] as const;
export type PrimaryNavigationItem = (typeof navigation)[number] | 'Draft';
export type ApplicationSection = PrimaryNavigationItem | 'Search';

export const navigationIcons: Readonly<Record<PrimaryNavigationItem, string>> = {
  Dashboard: '⌂', Network: '⌁', Objects: '◇', Policy: '≣', Draft: '✎',
  Monitoring: '⌁', Logs: '≡', System: '⚙',
};

export const sectionDescriptions: Readonly<Record<ApplicationSection, string>> = {
  Dashboard: 'Runtime activity and operational status',
  Network: 'Traffic activity, listeners, interfaces, and nearby systems',
  Objects: 'Reusable configuration, profiles, and trust assets',
  Policy: 'Ordered traffic decisions and inspection behavior',
  Monitoring: 'Traffic, sessions, operational health, and capacity',
  Logs: 'Operational events and administrative audit',
  System: 'Configuration, captures, access, and management health',
  Search: 'Configuration search results',
  Draft: 'Review and commit pending configuration changes',
};

export type ObjectKindFilter = 'all' | 'address' | 'port' | 'protocol' | 'profile' | 'security';
export type ObjectSectionKind = Exclude<ObjectKindFilter, 'all'>;
export type SecurityObjectFilter = 'all' | 'trust' | 'signatures' | 'starttls' | 'detection';
export type NetworkView = 'overview' | 'neighborhood' | 'interfaces' | 'configuration' | 'networking';
export type MonitoringView = 'overview' | 'traffic' | 'sessions' | 'tls';
export type LogsView = 'events' | 'audit';
export type SystemView = 'configuration' | 'settings' | 'captures' | 'administrators' |
  'gui-service' | 'integrations' | 'operations' | 'control-plane';
export type SettingsGroup = 'interfaces' | 'traffic' | 'workers' | 'listeners' | 'logging' |
  'administration' | 'resolution' | 'certificates' | 'assets' | 'tuning' |
  'management-api' | 'webhook' | 'debug';
export type ProfileCreateType =
  'routing' | 'tls' | 'detection' | 'dns' | 'authentication' | 'content' | 'ssh' | 'script';
export type ProfileObjectFilter = 'all' | Exclude<ProfileCreateType, 'authentication'>;

// Map draft paths to their editor sections. Unrelated or unknown settings
// must not mark the first card on the page as pending.
export function pendingSettingsGroups(changes: ReadonlyArray<{path: string}>): Set<SettingsGroup> {
  const groups = new Set<SettingsGroup>();
  for (const {path} of changes) {
    if (path.startsWith('debug.') || path === 'settings.tpool_log') groups.add('debug');
    if (!path.startsWith('settings.')) continue;

    const field = path.slice('settings.'.length);
    // The API listener toggle appears in both admission and management.
    if (field.startsWith('http_api.') || field === 'accept_api') groups.add('management-api');
    if (field.startsWith('webhook.')) groups.add('webhook');
    if (field.startsWith('cli.') || field === 'admin.group') groups.add('administration');
    if (field.startsWith('certs_') || field.startsWith('ca_bundle_') ||
        field === 'custom_cert_fallback_dir') groups.add('certificates');
    if (field === 'messages_dir' || field === 'web_rating.wot_key') groups.add('assets');

    if (field.startsWith('accept_') || field.startsWith('policy_') ||
        field === 'extended_local_destination_protection' ||
        field === 'socks.proxy_authorization' || field === 'http_connect.proxy_authorization') {
      groups.add('traffic');
    }
    if (field === 'nameservers' || field === 'udp_quick_ports' ||
        field === 'socks.async_dns' || field === 'socks.ipver_mixing' || field === 'socks.prefer_ipv6') {
      groups.add('resolution');
    }
    if (field.startsWith('tuning.') || field.startsWith('ssl_autodetect') || field === 'ssl_use_ktls') {
      groups.add('tuning');
    }
    if (field.startsWith('log_') || field.startsWith('syslog_') || field.startsWith('write_') ||
        field === 'default_write_payload' || field === 'sslkeylog_file') groups.add('logging');
    if (/^(plaintext|ssl|udp|dtls|quic|socks|http_connect)_workers$/u.test(field)) groups.add('workers');
    if (/^(plaintext|ssl|udp|dtls|quic|socks|http_connect)_port$/u.test(field) ||
        field === 'ssl_ocsp_status_ttl' || field === 'ssl_crl_status_ttl') groups.add('listeners');
  }
  return groups;
}

export const settingsEditorSections: ReadonlyArray<{group: SettingsGroup; label: string}> = [
  {group: 'interfaces', label: 'Interfaces'},
  {group: 'traffic', label: 'Traffic'},
  {group: 'workers', label: 'Workers'},
  {group: 'listeners', label: 'Listeners'},
  {group: 'logging', label: 'Logging'},
  {group: 'administration', label: 'Administration'},
  {group: 'resolution', label: 'DNS'},
  {group: 'certificates', label: 'Certificates'},
  {group: 'assets', label: 'Resources'},
  {group: 'tuning', label: 'Tuning'},
  {group: 'management-api', label: 'Management API'},
  {group: 'webhook', label: 'Webhook'},
  {group: 'debug', label: 'Diagnostics'},
];

export const objectNavigation: ReadonlyArray<{
  kind: ObjectKindFilter;
  label: string;
  icon: string;
  securityFilter?: SecurityObjectFilter;
}> = [
  {kind: 'all', label: 'All objects', icon: '◇'},
  {kind: 'address', label: 'Address objects', icon: '@'},
  {kind: 'port', label: 'Port objects', icon: ':'},
  {kind: 'protocol', label: 'Protocol objects', icon: '#'},
  {kind: 'profile', label: 'Profiles and routing', icon: '≋'},
  {kind: 'security', label: 'Trust', icon: '⌁', securityFilter: 'trust'},
  {kind: 'security', label: 'Signatures', icon: '≈', securityFilter: 'signatures'},
];

export const networkNavigation: ReadonlyArray<{kind: NetworkView; label: string; icon: string}> = [
  {kind: 'overview', label: 'Activity', icon: '≋'},
  {kind: 'neighborhood', label: 'Neighborhood', icon: '⌘'},
  {kind: 'interfaces', label: 'Interfaces', icon: '⇄'},
  {kind: 'configuration', label: 'Listeners', icon: '≡'},
  {kind: 'networking', label: 'Interception', icon: '↪'},
];

export const monitoringNavigation: ReadonlyArray<{kind: MonitoringView; label: string; icon: string}> = [
  {kind: 'overview', label: 'Health', icon: '●'},
  {kind: 'traffic', label: 'Traffic', icon: '↕'},
  {kind: 'sessions', label: 'Sessions', icon: '≈'},
  {kind: 'tls', label: 'TLS cache', icon: '◇'},
];

export const logsNavigation: ReadonlyArray<{kind: LogsView; label: string; icon: string}> = [
  {kind: 'events', label: 'Operational events', icon: '≡'},
  {kind: 'audit', label: 'Management audit', icon: '✓'},
];

export const systemNavigation: ReadonlyArray<{kind: SystemView; label: string; icon: string}> = [
  {kind: 'settings', label: 'System settings', icon: '≡'},
  {kind: 'captures', label: 'Captures', icon: '◉'},
  {kind: 'configuration', label: 'Startup & backups', icon: '◇'},
  {kind: 'administrators', label: 'Administrators', icon: '@'},
  {kind: 'gui-service', label: 'GUI service', icon: '▣'},
  {kind: 'integrations', label: 'Integrations', icon: '↗'},
  {kind: 'operations', label: 'Operations', icon: '⚙'},
  {kind: 'control-plane', label: 'Connectivity', icon: '⌘'},
];

export const systemViewPresentation: Readonly<Record<SystemView, {
  title: string;
  description: string;
}>> = {
  settings: {
    title: 'System settings',
    description: 'Listener, access, TLS, logging, and service behavior',
  },
  captures: {
    title: 'Traffic captures',
    description: 'Review and control local and remote traffic capture',
  },
  configuration: {
    title: 'Startup configuration & backups',
    description: 'Save, download, validate, and restore the startup configuration',
  },
  administrators: {
    title: 'Administrators',
    description: 'Manage identities and authenticated access to Smithproxy',
  },
  'gui-service': {
    title: 'GUI service',
    description: 'Configure the management frontend and its Smithproxy connection',
  },
  integrations: {
    title: 'Integrations',
    description: 'Configure external management and enrichment services',
  },
  operations: {
    title: 'Operations',
    description: 'Inspect background work and advanced management diagnostics',
  },
  'control-plane': {
    title: 'Connectivity',
    description: 'Inspect management connectivity and control-plane health',
  },
};

export const profileObjectNavigation: ReadonlyArray<{kind: ProfileObjectFilter; label: string}> = [
  {kind: 'all', label: 'All profiles'},
  {kind: 'tls', label: 'TLS'},
  {kind: 'content', label: 'Content'},
  {kind: 'detection', label: 'Detection'},
  {kind: 'routing', label: 'Routing'},
  {kind: 'ssh', label: 'SSH'},
  {kind: 'dns', label: 'DNS ALG'},
  {kind: 'script', label: 'Script'},
];

export const securityObjectNavigation: ReadonlyArray<{kind: SecurityObjectFilter; label: string}> = [
  {kind: 'signatures', label: 'All signatures'},
  {kind: 'starttls', label: 'STARTTLS signatures'},
  {kind: 'detection', label: 'Detection signatures'},
];

export const securityFilterNavigation: ReadonlyArray<{
  kind: SecurityObjectFilter;
  label: string;
}> = [
  {kind: 'all', label: 'All trust and signatures'},
  {kind: 'trust', label: 'Trust'},
  ...securityObjectNavigation,
];
