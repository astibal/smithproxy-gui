import type {
  AddressObject,
  CaptureSettings,
  ConfigAuthIdentity,
  DebugSettings,
  SecurityAssets,
  ConfigClient,
  ConfigReference,
  ConfigSnapshot,
  ConfigValue,
  ConfigUsage,
  InterfaceRoleRule,
  PolicySummary,
  NetworkingSettings,
  PortObject,
  ProfileObject,
  ProtocolObject,
  SystemSettings,
  ValueOrigin,
} from './models';
import {httpStatusError} from './http-error';
import {isConfigRevision, isConfigRevisionOrNull} from './revision';
import {boundedJson} from './bounded-json';
import {normalizeSameOriginPath} from '../security/deployment-path';

type JsonObject = Record<string, unknown>;
type Usage = ConfigUsage;
type MutableAddress = Omit<AddressObject, 'usedBy'> & {usedBy: Usage[]};
type MutablePort = Omit<PortObject, 'usedBy'> & {usedBy: Usage[]};
type MutableProtocol = Omit<ProtocolObject, 'usedBy'> & {usedBy: Usage[]};
type MutableProfile = Omit<ProfileObject, 'usedBy'> & {usedBy: Usage[]};

export interface ConfigSaveResult {
  state: 'saved';
  revision: string;
  savedRevision: string;
  changed: boolean;
}

const MAX_POLICIES = 4096;
const MAX_OBJECTS = 4096;
const MAX_REFERENCES = 256;
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;

const indexedProvenanceFields: Readonly<Record<string, ReadonlySet<string>>> = {
  policy: new Set([
    'name', 'disabled', 'proto', 'src', 'sport', 'dst', 'dport', 'features', 'action', 'nat',
    'routing', 'tls_profile', 'ssh_profile', 'detection_profile', 'content_profile',
    'auth_profile', 'alg_dns_profile', 'script_profile',
  ]),
  address_objects: new Set(['name', 'type', 'value']),
  port_objects: new Set(['name', 'start', 'end']),
  proto_objects: new Set(['name', 'id']),
  routing: new Set(['name', 'dnat_address', 'dnat_port', 'dnat_lb_method', 'rewrite_sni', 'rewrite_sni_to']),
  tls_profiles: new Set([
    'name', 'inspect', 'no_fallback_bypass', 'client_hello_timeout', 'handshake_timeout',
    'use_pfs', 'left_use_pfs', 'right_use_pfs', 'left_disable_reuse', 'right_disable_reuse', 'align_crypto_params',
    'allow_untrusted_issuers', 'allow_invalid_certs', 'allow_self_signed', 'ocsp_mode',
    'ocsp_stapling', 'ocsp_stapling_mode', 'ct_enable', 'alpn_block',
    'failed_certcheck_replacement', 'failed_certcheck_override',
    'failed_certcheck_override_timeout', 'failed_certcheck_override_timeout_type',
    'client_cert_action', 'sni_based_cert', 'ip_based_cert', 'only_custom_certs',
    'sni_filter_use_dns_cache', 'sni_filter_use_dns_domain_tree', 'redirect_warning_ports',
    'sslkeylog', 'alerts',
  ]),
  content_profiles: new Set([
    'name', 'write_payload', 'write_format', 'write_limit_client', 'write_limit_server',
    'webhook_enable', 'webhook_lock_traffic',
    'ja4_tls_ch', 'ja4_tls_ch_ignore_sni', 'ja4_tls_sh', 'ja4_http',
  ]),
  ssh_profiles: new Set([
    'name', 'hostkey_policy', 'shell', 'exec', 'subsystem', 'pty', 'environment',
    'local_forward', 'remote_forward', 'x11', 'agent',
  ]),
  script_profiles: new Set(['name', 'type']),
  auth_profiles: new Set(['name', 'authenticate', 'resolve']),
  detection_profiles: new Set(['name', 'mode', 'engines_enabled', 'kb_enabled']),
  alg_dns_profiles: new Set(['name', 'match_request_id', 'randomize_id', 'cached_responses']),
  tls_ca: new Set(['name']),
  starttls_signatures: new Set(['cat', 'name', 'side', 'severity', 'group', 'enables', 'engine', 'on_match_error']),
  detection_signatures: new Set(['cat', 'name', 'side', 'severity', 'group', 'enables', 'engine', 'on_match_error']),
};

const settingsProvenanceFields = new Set([
  'accept_tproxy', 'accept_redirect', 'accept_socks', 'accept_http_connect', 'accept_api',
  'extended_local_destination_protection',
  'policy_fail_open', 'policy_access_request_fail_open',
  'ssl_autodetect', 'ssl_autodetect_harder', 'ssl_use_ktls',
  'http_api.key_extend_on_access', 'http_api.loopback_only', 'http_api.pam_login',
  'http_api.allow_api_header', 'webhook.enabled', 'webhook.tls_verify', 'webhook.sift',
  'webhook.api_override', 'webhook.task_debug',
  'webhook.task_debug_dump', 'default_write_payload', 'log_console', 'tpool_log',
  'socks.async_dns', 'socks.ipver_mixing', 'socks.prefer_ipv6', 'socks.proxy_authorization',
  'http_connect.proxy_authorization', 'cli.ssh.enabled', 'plaintext_workers',
  'ssl_workers', 'udp_workers', 'dtls_workers', 'quic_workers', 'socks_workers',
  'http_connect_workers', 'plaintext_port', 'ssl_port', 'udp_port', 'dtls_port',
  'quic_port', 'socks_port', 'http_connect_port', 'ssl_ocsp_status_ttl', 'ssl_crl_status_ttl',
  'write_pcap_single_quota', 'log_level', 'syslog_port', 'syslog_facility', 'syslog_level',
  'syslog_family', 'cli.ssh.port', 'webhook.ping_interval',
  'webhook.nbr_update_interval',
  'webhook.nbr_tag_refresh_age', 'http_api.key_timeout', 'http_api.port',
  'tuning.host_bufsz_min', 'tuning.host_bufsz_max_multiplier', 'tuning.host_write_full',
  'tuning.host_io_batch', 'tuning.tls_write_chunk', 'tuning.host_open_timeout',
  'tuning.host_idle_timeout', 'tuning.nbr_cache_size', 'webhook.sift_payload_limit_per_direction',
  'nameservers', 'http_api.allowed_ips', 'udp_quick_ports',
]);

const captureProvenanceFields = new Set([
  'local.enabled', 'local.format', 'local.pcap_quota', 'remote.enabled',
  'remote.gre_format', 'remote.tun_ttl', 'options.calculate_checksums',
  'options.metadata', 'options.statistics', 'options.transport', 'options.protocol_events',
]);

const debugProvenanceFields = new Set([
  'log_data_crc', 'log_sockets', 'log_online_cx_name', 'log_srclines', 'log_srclines_always',
]);

const networkingProvenanceFields = new Set([
  'table', 'control_socket', 'placement', 'interfaces', 'tenant_index', 'tenant_ranges',
  'tcp_all', 'udp_all', 'ipv6_udp', 'tcp_ports', 'tls_ports', 'udp_ports', 'dtls_ports',
  'drop_udp_ports', 'redirect_tcp_port', 'redirect_tls_port', 'redirect_dns_port',
  'redirect_exempt_uids', 'redirect_exempt_lan', 'manage_routing', 'manage_sysctls',
  'routing_table', 'routing_priority', 'forwarding', 'nonlocal_bind', 'tcp_low_latency',
  'tcp_syn_retries', 'mark', 'mask', 'blackhole_max_ttl_ms',
]);

function isObject(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseConfigSave(value: unknown): ConfigSaveResult {
  if (!isObject(value) || value.source !== 'gui-core' || value.state !== 'saved' ||
      !isConfigRevision(value.revision) || value.saved_revision !== value.revision ||
      value.unsaved !== false || typeof value.changed !== 'boolean') {
    throw new Error('Invalid configuration save response.');
  }
  return {
    state: 'saved',
    revision: value.revision,
    savedRevision: value.saved_revision,
    changed: value.changed,
  };
}

function provenancePathAllowed(path: string): boolean {
  if (path.startsWith('settings.')) return settingsProvenanceFields.has(path.slice(9));
  if (path.startsWith('captures.')) return captureProvenanceFields.has(path.slice(9));
  if (path.startsWith('networking.')) {
    const field = path.slice('networking.'.length);
    if (networkingProvenanceFields.has(field)) return true;
    const nested = /^bypass\.\[(0|[1-9][0-9]{0,3})\]\.(source|destination|port)$/u.exec(field);
    return nested !== null && Number(nested[1]) < MAX_OBJECTS;
  }
  if (path.startsWith('debug.')) {
    const field = path.slice(6);
    return debugProvenanceFields.has(field) || /^log\.[A-Za-z0-9_-]+$/u.test(field);
  }
  const match = /^([a-z_]+)\.\[(0|[1-9][0-9]{0,3})\]\.(.+)$/u.exec(path);
  const section = match?.[1];
  const index = match?.[2];
  const field = match?.[3];
  if (!section || !index || !field || Number(index) >= MAX_OBJECTS) return false;
  if (indexedProvenanceFields[section]?.has(field)) return true;
  if (section === 'content_profiles') {
    const nested = /^content_rules\.\[(0|[1-9][0-9]{0,2})\]\.(fill_length|replace_each_nth)$/u.exec(field);
    return nested !== null && Number(nested[1]) < MAX_REFERENCES;
  }
  if (section === 'starttls_signatures' || section === 'detection_signatures') {
    const nested = /^flow\.\[(0|[1-9][0-9]{0,2})\]\.(side|type|bytes_start|bytes_max)$/u.exec(field);
    return nested !== null && Number(nested[1]) < MAX_REFERENCES;
  }
  return false;
}

function configScalar(value: unknown, label: string): boolean | number | string {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number' && Number.isSafeInteger(value)) return value;
  if (typeof value === 'string' && value.length <= 1024 && !/[\u0000-\u001f\u007f]/u.test(value)) return value;
  throw new Error(`Invalid ${label}.`);
}

function configValue(value: unknown, label: string): ConfigValue {
  if (!Array.isArray(value)) return configScalar(value, label);
  if (value.length > MAX_REFERENCES) throw new Error(`Invalid ${label}.`);
  if (value.length === 0) return [];
  const itemType = typeof value[0];
  if (itemType !== 'string' && itemType !== 'number') throw new Error(`Invalid ${label}.`);
  const items = value.map(item => configScalar(item, `${label} item`));
  if (items.some(item => typeof item !== itemType)) throw new Error(`Invalid ${label}.`);
  return itemType === 'string' ? items as string[] : items as number[];
}

function configValueType(value: ConfigValue): string {
  if (!Array.isArray(value)) return typeof value;
  return value.length === 0 ? 'empty-list' : `${typeof value[0]}-list`;
}

function configValueTypesAgree(values: ReadonlyArray<ConfigValue>): boolean {
  const types = new Set(values.map(configValueType).filter(type => type !== 'empty-list'));
  const hasList = values.some(Array.isArray);
  return hasList ? values.every(Array.isArray) && types.size <= 1 : types.size === 1;
}

function configValuesEqual(left: ConfigValue, right: ConfigValue): boolean {
  if (!Array.isArray(left) || !Array.isArray(right)) return Object.is(left, right);
  return left.length === right.length && left.every((item, index) => Object.is(item, right[index]));
}

function safeString(value: unknown, label: string, maximum = 1024): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > maximum || /[\u0000-\u001f\u007f]/u.test(value)) {
    throw new Error(`Invalid ${label}.`);
  }
  return value;
}

function optionalString(value: unknown, label: string, maximum = 128): string {
  if (typeof value !== 'string' || value.length > maximum || /[\u0000-\u001f\u007f]/u.test(value)) {
    throw new Error(`Invalid ${label}.`);
  }
  return value;
}

/** Matcher bodies are opaque engine input and may legitimately contain tabs or newlines. */
function matcherExpression(value: unknown): string {
  if (typeof value !== 'string' || value.length > 65536 || value.includes('\0')) {
    throw new Error('Invalid signature expression.');
  }
  return value;
}

/** Adds a stable location to a boundary-validation error without reflecting input data. */
function withParseContext<T>(context: string, parse: () => T): T {
  try {
    return parse();
  } catch (error) {
    const detail = error instanceof Error ? error.message : 'Invalid response data.';
    throw new Error(`${context}: ${detail}`, {cause: error});
  }
}

function safeInteger(value: unknown, label: string, maximum: number): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > maximum) {
    throw new Error(`Invalid ${label}.`);
  }
  return value;
}

function rangedInteger(value: unknown, label: string, minimum: number, maximum: number): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`Invalid ${label}.`);
  }
  return value;
}

function allowedInteger(value: unknown, label: string, allowed: ReadonlyArray<number>): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || !allowed.includes(value)) {
    throw new Error(`Invalid ${label}.`);
  }
  return value;
}

function allowedString(value: unknown, label: string, allowed: ReadonlyArray<string>): string {
  const parsed = safeString(value, label, 64);
  if (!allowed.includes(parsed)) throw new Error(`Invalid ${label}.`);
  return parsed;
}

function safeBoolean(value: unknown, label: string): boolean {
  if (typeof value !== 'boolean') throw new Error(`Invalid ${label}.`);
  return value;
}

export const MAXIMUM_CAPTURE_QUOTA_MIB = 8_796_093_022_207;

function nullableInteger(value: unknown, label: string): number | null {
  return value === null ? null : safeInteger(value, label, Number.MAX_SAFE_INTEGER);
}

function boundedArray(value: unknown, label: string, maximum: number): unknown[] {
  if (!Array.isArray(value) || value.length > maximum) throw new Error(`Invalid ${label}.`);
  return value;
}

function safeAuthIdentities(value: unknown): ReadonlyArray<ConfigAuthIdentity> {
  return boundedArray(value, 'authentication identities', MAX_REFERENCES).map((item, index) => {
    if (!isObject(item)) throw new Error(`Invalid authentication identity ${index + 1}.`);
    const optionalProfile = (field: string): string | undefined => {
      const parsed = optionalString(item[field], `authentication identity ${field}`);
      return parsed || undefined;
    };
    const detection = optionalProfile('detection_profile');
    const content = optionalProfile('content_profile');
    const tls = optionalProfile('tls_profile');
    const dns = optionalProfile('alg_dns_profile');
    return {
      name: safeString(item.name, 'authentication identity name', 128),
      ...(detection ? {detection_profile: detection} : {}),
      ...(content ? {content_profile: content} : {}),
      ...(tls ? {tls_profile: tls} : {}),
      ...(dns ? {alg_dns_profile: dns} : {}),
    };
  });
}

function stringArray(value: unknown, label: string): string[] {
  return boundedArray(value, label, MAX_REFERENCES).map(item => safeString(item, label, 128));
}

function integerArray(value: unknown, label: string, maximum: number): number[] {
  const result = boundedArray(value, label, MAX_REFERENCES)
    .map(item => safeInteger(item, label, maximum));
  if (new Set(result).size !== result.length) throw new Error(`Invalid ${label}.`);
  return result;
}

function parseAddress(value: unknown): MutableAddress {
  if (!isObject(value)) throw new Error('Invalid address object.');
  const type = safeString(value.type, 'address type', 16);
  if (type !== 'cidr' && type !== 'fqdn') throw new Error('Invalid address type.');
  return {
    id: safeString(value.id, 'address ID', 128),
    name: safeString(value.name, 'address name', 128),
    type,
    typeEditable: value.type_editable === true,
    value: safeString(value.value, 'address value'),
    usedBy: [],
  };
}

function references(values: string[], addresses: ReadonlyMap<string, AddressObject>): ConfigReference[] {
  return values.map(name => ({id: addresses.get(name)?.id ?? null, name}));
}

export function parseConfigSnapshot(value: unknown): ConfigSnapshot {
  if (!isObject(value) || typeof value.state !== 'string' ||
      !['ready', 'starting', 'unavailable', 'unconfigured'].includes(value.state) ||
      typeof value.detail !== 'string' || value.detail.length > 1024 ||
      /[\u0000-\u001f\u007f]/u.test(value.detail) || value.view !== 'runtime' ||
      !isConfigRevisionOrNull(value.revision) ||
      !isConfigRevisionOrNull(value.saved_revision) || typeof value.unsaved !== 'boolean' ||
      (value.unsaved === false && value.revision !== value.saved_revision)) {
    throw new Error('Invalid configuration snapshot.');
  }

  const addressValues = boundedArray(value.addresses, 'address collection', MAX_OBJECTS);
  const addresses = addressValues.map(parseAddress);
  const addressNames = new Map<string, MutableAddress>();
  const addressesById = new Map<string, MutableAddress>();
  const addressIds = new Set<string>();
  for (const address of addresses) {
    if (addressNames.has(address.name) || addressIds.has(address.id)) throw new Error('Duplicate address object.');
    addressNames.set(address.name, address);
    addressIds.add(address.id);
    addressesById.set(address.id, address);
  }

  const policies = boundedArray(value.policies, 'policy collection', MAX_POLICIES).map((item): PolicySummary => {
    if (!isObject(item)) throw new Error('Invalid policy.');
    return {
      id: safeString(item.id, 'policy ID', 128),
      name: safeString(item.name, 'policy name', 128),
      protocol: safeString(item.protocol, 'policy protocol', 128),
      sources: references(stringArray(item.sources, 'policy sources'), addressNames),
      sourcePorts: stringArray(item.source_ports, 'policy source ports'),
      destinations: references(stringArray(item.destinations, 'policy destinations'), addressNames),
      destinationPorts: stringArray(item.destination_ports, 'policy destination ports'),
      features: stringArray(item.features, 'policy features'),
      action: safeString(item.action, 'policy action', 32),
      nat: optionalString(item.nat, 'policy NAT'),
      routing: optionalString(item.routing, 'policy routing'),
      tlsProfile: optionalString(item.tls_profile, 'policy TLS profile'),
      sshProfile: optionalString(item.ssh_profile, 'policy SSH profile'),
      detectionProfile: optionalString(item.detection_profile, 'policy detection profile'),
      contentProfile: optionalString(item.content_profile, 'policy content profile'),
      authProfile: optionalString(item.auth_profile, 'policy authentication profile'),
      dnsProfile: optionalString(item.dns_profile, 'policy DNS profile'),
      scriptProfile: optionalString(item.script_profile, 'policy script profile'),
      ingressRole: optionalString(item.ingress_role ?? '', 'policy ingress interface role'),
      egressRole: optionalString(item.egress_role ?? '', 'policy egress interface role'),
      enabled: safeBoolean(item.enabled, 'policy enabled state'),
    };
  });

  const policyIds = new Set<string>();
  for (const policy of policies) {
    if (policyIds.has(policy.id)) throw new Error('Duplicate policy ID.');
    policyIds.add(policy.id);
    for (const reference of [...policy.sources, ...policy.destinations]) {
      if (reference.id === null) continue;
      const address = addressesById.get(reference.id);
      if (address && !address.usedBy.some(item => item.id === policy.id)) {
        address.usedBy.push({id: policy.id, kind: 'policy', name: policy.name});
      }
    }
  }

  const ports = boundedArray(value.ports, 'port collection', MAX_OBJECTS).map((item): MutablePort => {
    if (!isObject(item)) throw new Error('Invalid port object.');
    const start = safeInteger(item.start, 'port start', 65535);
    const end = safeInteger(item.end, 'port end', 65535);
    if (start > end) throw new Error('Invalid port range.');
    return {
      id: safeString(item.id, 'port ID', 128),
      name: safeString(item.name, 'port name', 128),
      start,
      end,
      usedBy: [],
    };
  });
  const protocols = boundedArray(value.protocols, 'protocol collection', MAX_OBJECTS).map((item): MutableProtocol => {
    if (!isObject(item)) throw new Error('Invalid protocol object.');
    return {
      id: safeString(item.id, 'protocol ID', 128),
      name: safeString(item.name, 'protocol name', 128),
      number: rangedInteger(item.number, 'protocol number', 1, 255),
      usedBy: [],
    };
  });
  const contentRuleIds = new Set<string>();
  const profiles = boundedArray(value.profiles, 'profile collection', MAX_OBJECTS).map((item): MutableProfile => {
    if (!isObject(item)) throw new Error('Invalid profile.');
    const type = safeString(item.type, 'profile type', 32);
    let routing: ProfileObject['routing'] = null;
    let tls: ProfileObject['tls'] = null;
    let detection: ProfileObject['detection'] = null;
    let content: ProfileObject['content'] = null;
    let ssh: ProfileObject['ssh'] = null;
    let dns: ProfileObject['dns'] = null;
    let script: ProfileObject['script'] = null;
    let authentication: ProfileObject['authentication'] = null;
    if (type === 'routing') {
      if (!isObject(item.routing)) throw new Error('Invalid routing profile.');
      const loadBalancingMethod = safeString(item.routing.load_balancing_method, 'routing load-balancing method', 32);
      if (!['round-robin', 'sticky-l3', 'sticky-l4'].includes(loadBalancingMethod)) {
        throw new Error('Invalid routing load-balancing method.');
      }
      const rewriteSni = optionalString(item.routing.rewrite_sni, 'routing source SNI', 1024);
      const rewriteSniTo = optionalString(item.routing.rewrite_sni_to, 'routing destination SNI', 1024);
      if ((rewriteSni.length === 0) !== (rewriteSniTo.length === 0)) throw new Error('Invalid routing SNI rewrite.');
      routing = {
        destinationAddresses: stringArray(item.routing.destination_addresses, 'routing destination addresses'),
        destinationPorts: stringArray(item.routing.destination_ports, 'routing destination ports'),
        loadBalancingMethod: loadBalancingMethod as 'round-robin' | 'sticky-l3' | 'sticky-l4',
        rewriteSni,
        rewriteSniTo,
      };
    } else if (item.routing !== null) {
      throw new Error('Invalid non-routing profile details.');
    }
    if (type === 'tls') {
      if (!isObject(item.tls)) throw new Error('Invalid TLS profile.');
      const alerts = safeString(item.tls.alerts, 'TLS alert mode', 16);
      if (!['all', 'unusual', 'mute'].includes(alerts)) throw new Error('Invalid TLS alert mode.');
      const clientCertificateAction = safeString(
        item.tls.client_certificate_action, 'TLS client certificate action', 32,
      );
      if (!['block_or_replacement', 'empty_client_cert', 'tls_bypass', 'use_configured'].includes(clientCertificateAction)) {
        throw new Error('Invalid TLS client certificate action.');
      }
      const redirectWarningPorts = boundedArray(
        item.tls.redirect_warning_ports, 'TLS redirect warning ports', MAX_REFERENCES,
      ).map(port => safeInteger(port, 'TLS redirect warning port', 65535));
      if (new Set(redirectWarningPorts).size !== redirectWarningPorts.length) {
        throw new Error('Duplicate TLS redirect warning port.');
      }
      tls = {
        inspect: safeBoolean(item.tls.inspect, 'TLS inspection state'),
        usePfs: safeBoolean(item.tls.use_pfs, 'TLS PFS state'),
        leftUsePfs: safeBoolean(item.tls.left_use_pfs, 'TLS downstream PFS state'),
        rightUsePfs: safeBoolean(item.tls.right_use_pfs, 'TLS upstream PFS state'),
        leftDisableReuse: safeBoolean(item.tls.left_disable_reuse, 'TLS downstream reuse state'),
        rightDisableReuse: safeBoolean(item.tls.right_disable_reuse, 'TLS upstream reuse state'),
        alignCryptoParams: safeBoolean(item.tls.align_crypto_params ?? false, 'TLS parameter alignment'),
        allowUntrustedIssuers: safeBoolean(item.tls.allow_untrusted_issuers, 'TLS untrusted issuer state'),
        allowInvalidCertificates: safeBoolean(item.tls.allow_invalid_certificates, 'TLS invalid certificate state'),
        allowSelfSigned: safeBoolean(item.tls.allow_self_signed, 'TLS self-signed state'),
        certificateTransparency: safeBoolean(item.tls.certificate_transparency, 'TLS transparency state'),
        ocspMode: safeInteger(item.tls.ocsp_mode, 'TLS OCSP mode', 2) as 0 | 1 | 2,
        ocspStapling: safeBoolean(item.tls.ocsp_stapling, 'TLS OCSP stapling state'),
        ocspStaplingMode: safeInteger(item.tls.ocsp_stapling_mode, 'TLS OCSP stapling mode', 2) as 0 | 1 | 2,
        blockAlpn: safeBoolean(item.tls.block_alpn, 'TLS ALPN state'),
        sniBasedCertificates: safeBoolean(item.tls.sni_based_certificates, 'TLS SNI certificate state'),
        ipBasedCertificates: safeBoolean(item.tls.ip_based_certificates, 'TLS IP certificate state'),
        onlyCustomCertificates: safeBoolean(item.tls.only_custom_certificates, 'TLS custom certificate state'),
        noFallbackBypass: safeBoolean(item.tls.no_fallback_bypass, 'TLS fallback state'),
        sniFilterUsesDnsCache: safeBoolean(item.tls.sni_filter_uses_dns_cache, 'TLS SNI DNS-cache state'),
        sniFilterUsesDnsDomainTree: safeBoolean(
          item.tls.sni_filter_uses_dns_domain_tree, 'TLS SNI DNS-tree state',
        ),
        redirectWarningPorts,
        failedCertificateReplacement: safeBoolean(
          item.tls.failed_certificate_replacement, 'TLS failed-certificate replacement state',
        ),
        failedCertificateOverride: safeBoolean(
          item.tls.failed_certificate_override, 'TLS failed-certificate override state',
        ),
        failedCertificateOverrideTimeout: safeInteger(
          item.tls.failed_certificate_override_timeout, 'TLS failed-certificate override timeout', 2147483647,
        ),
        failedCertificateOverrideTimeoutType: safeInteger(
          item.tls.failed_certificate_override_timeout_type, 'TLS failed-certificate timeout type', 1,
        ) as 0 | 1,
        sslKeyLog: safeBoolean(item.tls.ssl_key_log, 'TLS key log state'),
        clientHelloTimeoutMs: safeInteger(item.tls.client_hello_timeout_ms, 'TLS client hello timeout', 2147483647),
        handshakeTimeoutMs: safeInteger(item.tls.handshake_timeout_ms, 'TLS handshake timeout', 2147483647),
        sniBypass: stringArray(item.tls.sni_bypass, 'TLS SNI bypass values'),
        clientCertificateAction,
        alerts: alerts as 'all' | 'unusual' | 'mute',
      };
      if (tls.clientHelloTimeoutMs === 0 || tls.handshakeTimeoutMs === 0 ||
          tls.failedCertificateOverrideTimeout === 0) throw new Error('Invalid TLS timeout.');
    } else if (item.tls !== null) {
      throw new Error('Invalid non-TLS profile details.');
    }
    if (type === 'detection') {
      if (!isObject(item.detection)) throw new Error('Invalid detection profile.');
      const mode = safeInteger(item.detection.mode, 'detection mode', 2) as 0 | 1 | 2;
      detection = {
        mode,
        enginesEnabled: safeBoolean(item.detection.engines_enabled, 'detection engine state'),
        knowledgeBaseEnabled: safeBoolean(
          item.detection.knowledge_base_enabled, 'detection knowledge-base state',
        ),
      };
    } else if (item.detection !== null) {
      throw new Error('Invalid non-detection profile details.');
    }
    if (type === 'content') {
      if (!isObject(item.content)) throw new Error('Invalid content profile.');
      const writeFormat = safeString(item.content.write_format, 'content capture format', 16);
      if (!['smcap', 'pcap', 'pcap_single'].includes(writeFormat)) throw new Error('Invalid content capture format.');
      const rules = boundedArray(item.content.rules, 'content rules', MAX_REFERENCES).map(rule => {
        if (!isObject(rule)) throw new Error('Invalid content rule.');
        const id = safeString(rule.id, 'content rule ID', 128);
        const match = matcherExpression(rule.match);
        const replacement = matcherExpression(rule.replacement);
        const matchConfigured = safeBoolean(rule.match_configured, 'content rule match state');
        const replacementConfigured = safeBoolean(
          rule.replacement_configured, 'content rule replacement state',
        );
        const replacementHasValue = safeBoolean(
          rule.replacement_has_value, 'content rule replacement value state',
        );
        const fillLength = safeBoolean(rule.fill_length, 'content rule fill-length state');
        const replaceEachNth = rangedInteger(
          rule.replace_each_nth, 'content rule replacement interval', -2147483648, 2147483647,
        );
        if (contentRuleIds.has(id) || !matchConfigured || (replacementHasValue && !replacementConfigured)) {
          throw new Error('Invalid content rule posture.');
        }
        contentRuleIds.add(id);
        return {
          id, match, replacement, matchConfigured: true as const, replacementConfigured, replacementHasValue,
          fillLength, replaceEachNth,
        };
      });
      const ruleCount = safeInteger(item.content.rule_count, 'content rule count', MAX_REFERENCES);
      if (ruleCount !== rules.length) throw new Error('Invalid content rule count.');
      const rulesPresent = safeBoolean(item.content.rules_present, 'content rules collection state');
      if (!rulesPresent && rules.length !== 0) throw new Error('Invalid content rules collection state.');
      content = {
        writePayload: safeBoolean(item.content.write_payload, 'content payload state'),
        writeFormat: writeFormat as 'smcap' | 'pcap' | 'pcap_single',
        writeLimitClient: safeInteger(
          item.content.write_limit_client, 'content client capture limit', Number.MAX_SAFE_INTEGER,
        ),
        writeLimitServer: safeInteger(
          item.content.write_limit_server, 'content server capture limit', Number.MAX_SAFE_INTEGER,
        ),
        webhookEnabled: safeBoolean(item.content.webhook_enabled, 'content webhook state'),
        webhookLocksTraffic: safeBoolean(item.content.webhook_locks_traffic, 'content webhook lock state'),
        ja4TlsClientHello: safeBoolean(item.content.ja4_tls_client_hello, 'content JA4 client state'),
        ja4TlsClientHelloIgnoresSni: safeBoolean(
          item.content.ja4_tls_client_hello_ignores_sni, 'content JA4 SNI state',
        ),
        ja4TlsServerHello: safeBoolean(item.content.ja4_tls_server_hello, 'content JA4 server state'),
        ja4Http: safeBoolean(item.content.ja4_http, 'content JA4 HTTP state'),
        sessionFilter: matcherExpression(item.content.session_filter),
        sessionFilterConfigured: safeBoolean(
          item.content.session_filter_configured, 'content session-filter state',
        ),
        rulesPresent,
        ruleCount,
        rules,
      };
    } else if (item.content !== null) {
      throw new Error('Invalid non-content profile details.');
    }
    if (type === 'ssh') {
      if (!isObject(item.ssh)) throw new Error('Invalid SSH profile.');
      const hostKeyPolicy = safeString(item.ssh.host_key_policy, 'SSH host-key policy', 16);
      if (!['insecure', 'accept-new', 'strict'].includes(hostKeyPolicy)) throw new Error('Invalid SSH host-key policy.');
      ssh = {
        hostKeyConfigured: safeBoolean(item.ssh.host_key_configured, 'SSH host-key state'),
        hostKey: safeString(item.ssh.host_key, 'SSH host-key path', 4096),
        hostKeyPolicy: hostKeyPolicy as 'insecure' | 'accept-new' | 'strict',
        shell: safeBoolean(item.ssh.shell, 'SSH shell action'),
        exec: safeBoolean(item.ssh.exec, 'SSH exec action'),
        subsystem: safeBoolean(item.ssh.subsystem, 'SSH subsystem action'),
        pty: safeBoolean(item.ssh.pty, 'SSH PTY action'),
        environment: safeBoolean(item.ssh.environment, 'SSH environment action'),
        localForward: safeBoolean(item.ssh.local_forward, 'SSH local-forward action'),
        remoteForward: safeBoolean(item.ssh.remote_forward, 'SSH remote-forward action'),
        x11: safeBoolean(item.ssh.x11, 'SSH X11 action'),
        agent: safeBoolean(item.ssh.agent, 'SSH agent action'),
      };
    } else if (item.ssh !== null) {
      throw new Error('Invalid non-SSH profile details.');
    }
    if (type === 'dns') {
      if (!isObject(item.dns)) throw new Error('Invalid DNS ALG profile.');
      dns = {
        matchRequestId: safeBoolean(item.dns.match_request_id, 'DNS request-ID matching state'),
        randomizeId: safeBoolean(item.dns.randomize_id, 'DNS randomization state'),
        cachedResponses: safeBoolean(item.dns.cached_responses, 'DNS cache response state'),
      };
    } else if (item.dns !== null) {
      throw new Error('Invalid non-DNS profile details.');
    }
    if (type === 'script') {
      if (!isObject(item.script)) throw new Error('Invalid script profile.');
      const runtime = safeString(item.script.runtime, 'script runtime', 16);
      if (!['python', 'go', 'unknown'].includes(runtime)) throw new Error('Invalid script runtime.');
      script = {
        runtime: runtime as 'python' | 'go' | 'unknown',
        modulePathConfigured: safeBoolean(item.script.module_path_configured, 'script module-path state'),
        modulePath: optionalString(item.script.module_path, 'script module path', 4096),
      };
    } else if (item.script !== null) {
      throw new Error('Invalid non-script profile details.');
    }
    if (type === 'authentication') {
      if (!isObject(item.authentication) || item.authentication.deprecated !== true) {
        throw new Error('Invalid authentication profile.');
      }
      authentication = {
        authenticate: safeBoolean(item.authentication.authenticate, 'authentication state'),
        resolve: safeBoolean(item.authentication.resolve, 'authentication resolution state'),
        identityCount: safeInteger(item.authentication.identity_count, 'authentication identity count', MAX_REFERENCES),
        identities: safeAuthIdentities(item.authentication.identities),
        deprecated: true,
      };
    } else if (item.authentication !== null) {
      throw new Error('Invalid non-authentication profile details.');
    }
    return {
      id: safeString(item.id, 'profile ID', 128),
      name: safeString(item.name, 'profile name', 128),
      type,
      privateReferenceCount: safeInteger(
        item.private_reference_count, 'private profile reference count', MAX_OBJECTS,
      ),
      routing,
      tls,
      detection,
      content,
      ssh,
      dns,
      script,
      authentication,
      usedBy: [],
    };
  });
  for (const collection of [ports, protocols]) {
    const ids = new Set<string>();
    const names = new Set<string>();
    for (const item of collection) {
      if (ids.has(item.id) || names.has(item.name)) throw new Error('Duplicate configuration object.');
      ids.add(item.id);
      names.add(item.name);
    }
  }
  const profileIds = new Set<string>();
  const profileIdentities = new Set<string>();
  for (const profile of profiles) {
    const identity = `${profile.type}:${profile.name}`;
    if (profileIds.has(profile.id) || profileIdentities.has(identity)) {
      throw new Error('Duplicate configuration profile.');
    }
    profileIds.add(profile.id);
    profileIdentities.add(identity);
  }
  const portsByName = new Map(ports.map(item => [item.name, item]));
  const protocolsByName = new Map(protocols.map(item => [item.name, item]));
  const profilesByIdentity = new Map(profiles.map(item => [`${item.type}:${item.name}`, item]));
  for (const policy of policies) {
    const usage: Usage = {id: policy.id, kind: 'policy', name: policy.name};
    protocolsByName.get(policy.protocol)?.usedBy.push(usage);
    profilesByIdentity.get(`tls:${policy.tlsProfile}`)?.usedBy.push(usage);
    profilesByIdentity.get(`routing:${policy.routing}`)?.usedBy.push(usage);
    profilesByIdentity.get(`ssh:${policy.sshProfile}`)?.usedBy.push(usage);
    profilesByIdentity.get(`detection:${policy.detectionProfile}`)?.usedBy.push(usage);
    profilesByIdentity.get(`content:${policy.contentProfile}`)?.usedBy.push(usage);
    profilesByIdentity.get(`authentication:${policy.authProfile}`)?.usedBy.push(usage);
    profilesByIdentity.get(`dns:${policy.dnsProfile}`)?.usedBy.push(usage);
    profilesByIdentity.get(`script:${policy.scriptProfile}`)?.usedBy.push(usage);
    for (const name of new Set([...policy.sourcePorts, ...policy.destinationPorts])) {
      portsByName.get(name)?.usedBy.push(usage);
    }
  }
  for (const profile of profiles) {
    if (!profile.routing) continue;
    const usage: Usage = {id: profile.id, kind: 'routing-profile', name: profile.name};
    for (const name of new Set(profile.routing.destinationAddresses)) {
      const address = addressNames.get(name);
      if (address && !address.usedBy.some(item => item.id === profile.id)) address.usedBy.push(usage);
    }
    for (const name of new Set(profile.routing.destinationPorts)) {
      const port = portsByName.get(name);
      if (port && !port.usedBy.some(item => item.id === profile.id)) port.usedBy.push(usage);
    }
  }

  let settings: SystemSettings | null = null;
  if (value.settings !== null) {
    if (!isObject(value.settings) || !isObject(value.settings.workers) || !isObject(value.settings.ports) ||
        !isObject(value.settings.logging) || !isObject(value.settings.auxiliary) ||
        !isObject(value.settings.auxiliary.tuning) ||
        !isObject(value.settings.http_api) ||
        !isObject(value.settings.webhook)) {
      throw new Error('Invalid system settings.');
    }
    const nameservers = stringArray(value.settings.nameservers, 'nameserver');
    const udpQuickPorts = stringArray(value.settings.auxiliary.udp_quick_ports, 'UDP quick port');
    const allowedIps = stringArray(value.settings.http_api.allowed_ips, 'API allowed IP');
    const settingsGroups = new Set<string>([
      'cli', 'cli.ssh', 'web_rating', 'admin', 'tuning', 'socks', 'http_connect', 'http_api',
      'webhook',
    ]);
    const presentGroups = boundedArray(
      value.settings.present_groups, 'present settings groups', settingsGroups.size,
    ).map(group => safeString(group, 'settings group', 32));
    const interfaceRoleIds = new Set<string>();
    const interfaceRoles = boundedArray(
      value.settings.interface_roles ?? [], 'interface role rules', MAX_REFERENCES,
    ).map(item => {
      if (!isObject(item)) throw new Error('Invalid interface role rule.');
      const id = safeString(item.id, 'interface role ID', 128);
      const description = optionalString(item.description, 'interface role description');
      const matchType = optionalString(item.match_type, 'interface role match type');
      const match = optionalString(item.match, 'interface role selector');
      const role = optionalString(item.role, 'interface role', 128);
      if (interfaceRoleIds.has(id) ||
          (matchType !== '' && matchType !== 'if_name' && matchType !== 'if_address')) {
        throw new Error('Invalid interface role rule.');
      }
      interfaceRoleIds.add(id);
      return {
        id, description,
        matchType: matchType as InterfaceRoleRule['matchType'],
        match, role,
      };
    });
    if (udpQuickPorts.some(port => !/^\d{1,5}$/u.test(port) || Number(port) > 65535) ||
        value.settings.nameserver_count !== nameservers.length ||
        value.settings.auxiliary.udp_quick_port_count !== udpQuickPorts.length ||
        value.settings.http_api.allowed_ip_count !== allowedIps.length ||
        presentGroups.some(group => !settingsGroups.has(group)) ||
        new Set(presentGroups).size !== presentGroups.length) {
      throw new Error('Invalid system address or quick-port collection.');
    }
    settings = {
      presentGroups: presentGroups as SystemSettings['presentGroups'],
      interfaceRoles,
      acceptTproxy: safeBoolean(value.settings.accept_tproxy, 'TPROXY listener state'),
      acceptRedirect: safeBoolean(value.settings.accept_redirect, 'REDIRECT listener state'),
      acceptSocks: safeBoolean(value.settings.accept_socks, 'SOCKS listener state'),
      acceptHttpConnect: safeBoolean(value.settings.accept_http_connect, 'HTTP CONNECT listener state'),
      acceptApi: safeBoolean(value.settings.accept_api, 'Smithproxy API listener state'),
      extendedLocalDestinationProtection: safeBoolean(
        value.settings.extended_local_destination_protection, 'local-destination protection state',
      ),
      policyFailOpen: safeBoolean(value.settings.policy_fail_open, 'policy fail-open state'),
      accessRequestFailOpen: safeBoolean(
        value.settings.access_request_fail_open, 'access-request fail-open state',
      ),
      workers: {
        plaintext: rangedInteger(value.settings.workers.plaintext, 'plaintext workers', -1, 4096),
        tls: rangedInteger(value.settings.workers.tls, 'TLS workers', -1, 4096),
        udp: rangedInteger(value.settings.workers.udp, 'UDP workers', -1, 4096),
        dtls: rangedInteger(value.settings.workers.dtls, 'DTLS workers', -1, 4096),
        quic: rangedInteger(value.settings.workers.quic, 'QUIC workers', -1, 4096),
        socks: rangedInteger(value.settings.workers.socks, 'SOCKS workers', -1, 4096),
        httpConnect: rangedInteger(value.settings.workers.http_connect, 'HTTP CONNECT workers', -1, 4096),
      },
      ports: {
        plaintext: rangedInteger(value.settings.ports.plaintext, 'plaintext port', 1024, 65535),
        tls: rangedInteger(value.settings.ports.tls, 'TLS port', 1024, 65535),
        udp: rangedInteger(value.settings.ports.udp, 'UDP port', 1024, 65535),
        dtls: rangedInteger(value.settings.ports.dtls, 'DTLS port', 1024, 65535),
        quic: rangedInteger(value.settings.ports.quic, 'QUIC port', 1, 65535),
        socks: rangedInteger(value.settings.ports.socks, 'SOCKS port', 1024, 65535),
        httpConnect: rangedInteger(value.settings.ports.http_connect, 'HTTP CONNECT port', 1024, 65535),
      },
      ocspStatusTtl: safeInteger(
        value.settings.ocsp_status_ttl, 'OCSP status TTL', 2_147_483_647,
      ),
      crlStatusTtl: safeInteger(
        value.settings.crl_status_ttl, 'CRL status TTL', 2_147_483_647,
      ),
      logging: {
        defaultWritePayload: safeBoolean(
          value.settings.logging.default_write_payload, 'default payload capture state',
        ),
        payloadDirectory: optionalString(
          value.settings.logging.payload_directory, 'payload directory', 4096,
        ),
        payloadDirectoryConfigured: safeBoolean(
          value.settings.logging.payload_directory_configured, 'payload directory state',
        ),
        pcapSingleQuota: safeInteger(
          value.settings.logging.pcap_single_quota, 'single PCAP quota', MAXIMUM_CAPTURE_QUOTA_MIB,
        ),
        level: safeInteger(value.settings.logging.level, 'log level', 8),
        fileConfigured: safeBoolean(value.settings.logging.file_configured, 'log file state'),
        file: optionalString(value.settings.logging.file, 'log file', 4096),
        console: safeBoolean(value.settings.logging.console, 'console logging state'),
        sslKeyFileConfigured: safeBoolean(
          value.settings.logging.ssl_key_file_configured, 'TLS key log file state',
        ),
        sslKeyFile: optionalString(value.settings.logging.ssl_key_file, 'TLS key log file', 4096),
        syslogServerConfigured: safeBoolean(
          value.settings.logging.syslog_server_configured, 'syslog server state',
        ),
        syslogServer: optionalString(value.settings.logging.syslog_server, 'syslog server', 255),
        syslogPort: safeInteger(value.settings.logging.syslog_port, 'syslog port', 65535),
        syslogFacility: safeInteger(value.settings.logging.syslog_facility, 'syslog facility', 32),
        syslogLevel: safeInteger(value.settings.logging.syslog_level, 'syslog level', 8),
        syslogFamily: allowedInteger(value.settings.logging.syslog_family, 'syslog family', [4, 6]) as 4 | 6,
      },
      auxiliary: {
        udpQuickPortCount: safeInteger(
          value.settings.auxiliary.udp_quick_port_count, 'UDP quick-port count', MAX_REFERENCES,
        ),
        udpQuickPorts,
        certificatesPathConfigured: safeBoolean(
          value.settings.auxiliary.certificates_path_configured, 'certificate path state',
        ),
        certificatesPath: optionalString(
          value.settings.auxiliary.certificates_path, 'certificate path', 4096,
        ),
        certificatePasswordConfigured: safeBoolean(
          value.settings.auxiliary.certificate_password_configured, 'certificate password state',
        ),
        certificatePassword: optionalString(
          value.settings.auxiliary.certificate_password, 'certificate password', 65536,
        ),
        certificateTransparencyLogConfigured: safeBoolean(
          value.settings.auxiliary.certificate_transparency_log_configured,
          'certificate transparency log state',
        ),
        certificateTransparencyLogUrl: optionalString(
          value.settings.auxiliary.certificate_transparency_log_url ?? '', 'CT log list URL', 4096,
        ),
        certificateTransparencyLog: optionalString(
          value.settings.auxiliary.certificate_transparency_log, 'certificate transparency log', 4096,
        ),
        customCertificateFallbackDirectoryConfigured: safeBoolean(
          value.settings.auxiliary.custom_certificate_fallback_directory_configured,
          'custom certificate fallback directory state',
        ),
        customCertificateFallbackDirectory: optionalString(
          value.settings.auxiliary.custom_certificate_fallback_directory,
          'custom certificate fallback directory', 4096,
        ),
        caBundlePathConfigured: safeBoolean(
          value.settings.auxiliary.ca_bundle_path_configured, 'CA bundle path state',
        ),
        caBundlePath: optionalString(value.settings.auxiliary.ca_bundle_path, 'CA bundle path', 4096),
        caBundleFileConfigured: safeBoolean(
          value.settings.auxiliary.ca_bundle_file_configured, 'CA bundle file state',
        ),
        caBundleFile: optionalString(value.settings.auxiliary.ca_bundle_file, 'CA bundle file', 4096),
        messagesDirectoryConfigured: safeBoolean(
          value.settings.auxiliary.messages_directory_configured, 'message directory state',
        ),
        messagesDirectory: optionalString(
          value.settings.auxiliary.messages_directory, 'message directory', 4096,
        ),
        payloadFilePrefixConfigured: safeBoolean(
          value.settings.auxiliary.payload_file_prefix_configured, 'payload prefix state',
        ),
        payloadFilePrefix: optionalString(
          value.settings.auxiliary.payload_file_prefix, 'payload filename prefix', 255,
        ),
        payloadFileSuffixConfigured: safeBoolean(
          value.settings.auxiliary.payload_file_suffix_configured, 'payload suffix state',
        ),
        payloadFileSuffix: optionalString(
          value.settings.auxiliary.payload_file_suffix, 'payload filename suffix', 255,
        ),
        cliSshEnabled: safeBoolean(
          value.settings.auxiliary.cli_ssh_enabled, 'CLI SSH state',
        ),
        cliSshAddress: safeString(
          value.settings.auxiliary.cli_ssh_address, 'CLI SSH address', 255,
        ),
        cliSshPort: rangedInteger(
          value.settings.auxiliary.cli_ssh_port, 'CLI SSH port', 1, 65535,
        ),
        cliSshBindInterfaceConfigured: safeBoolean(
          value.settings.auxiliary.cli_ssh_bind_interface_configured,
          'CLI SSH bind-interface state',
        ),
        cliSshBindInterface: optionalString(
          value.settings.auxiliary.cli_ssh_bind_interface, 'CLI SSH bind interface', 255,
        ),
        webRatingKeyConfigured: safeBoolean(
          value.settings.auxiliary.web_rating_key_configured, 'web-rating key state',
        ),
        webRatingKey: optionalString(value.settings.auxiliary.web_rating_key, 'web-rating key', 65536),
        adminGroupConfigured: safeBoolean(
          value.settings.auxiliary.admin_group_configured, 'administration group state',
        ),
        adminGroup: optionalString(value.settings.auxiliary.admin_group, 'administration group', 255),
        tuning: {
          hostBufferMin: rangedInteger(
            value.settings.auxiliary.tuning.host_buffer_min, 'host buffer minimum', 1500, 10000000,
          ),
          hostBufferMaxMultiplier: rangedInteger(
            value.settings.auxiliary.tuning.host_buffer_max_multiplier,
            'host buffer maximum multiplier', 1, 1024000000,
          ),
          hostWriteFull: rangedInteger(
            value.settings.auxiliary.tuning.host_write_full, 'host write threshold', 1024, 1024000000,
          ),
          hostIoBatch: rangedInteger(
            value.settings.auxiliary.tuning.host_io_batch, 'host I/O batch', 16384, 16777216,
          ),
          tlsWriteChunk: rangedInteger(
            value.settings.auxiliary.tuning.tls_write_chunk, 'TLS write chunk', 1024, 1048576,
          ),
          quicListenerReceiveBuffer: rangedInteger(
            value.settings.auxiliary.tuning.quic_listener_receive_buffer,
            'QUIC listener receive buffer', 0, 1073741824,
          ),
          quicInboxPackets: rangedInteger(
            value.settings.auxiliary.tuning.quic_inbox_packets, 'QUIC inbox packets', 1, 1048576,
          ),
          quicInboxBytes: rangedInteger(
            value.settings.auxiliary.tuning.quic_inbox_bytes, 'QUIC inbox bytes', 1024, 1073741824,
          ),
          hostOpenTimeout: safeInteger(
            value.settings.auxiliary.tuning.host_open_timeout, 'host open timeout', 65535,
          ),
          hostIdleTimeout: safeInteger(
            value.settings.auxiliary.tuning.host_idle_timeout, 'host idle timeout', 65535,
          ),
          neighborCacheSize: rangedInteger(
            value.settings.auxiliary.tuning.neighbor_cache_size,
            'neighbor cache size', 1, 2147483647,
          ),
        },
        threadPoolLogging: safeBoolean(
          value.settings.auxiliary.thread_pool_logging, 'thread-pool logging state',
        ),
        socksAsyncDns: safeBoolean(value.settings.auxiliary.socks_async_dns, 'SOCKS async DNS state'),
        socksIpVersionMixing: safeBoolean(
          value.settings.auxiliary.socks_ip_version_mixing, 'SOCKS IP-version mixing state',
        ),
        socksPreferIpv6: safeBoolean(
          value.settings.auxiliary.socks_prefer_ipv6, 'SOCKS IPv6 preference state',
        ),
        socksProxyAuthorization: safeBoolean(
          value.settings.auxiliary.socks_proxy_authorization, 'SOCKS proxy authorization state',
        ),
        httpConnectProxyAuthorization: safeBoolean(
          value.settings.auxiliary.http_connect_proxy_authorization,
          'HTTP CONNECT proxy authorization state',
        ),
      },
      tlsAutodetect: safeBoolean(value.settings.tls_autodetect, 'TLS autodetection state'),
      tlsAutodetectHarder: safeBoolean(value.settings.tls_autodetect_harder, 'hard TLS autodetection state'),
      kernelTls: safeBoolean(value.settings.kernel_tls, 'kernel TLS state'),
      nameserverCount: safeInteger(value.settings.nameserver_count, 'nameserver count', MAX_REFERENCES),
      nameservers,
      httpApi: {
        keyCount: safeInteger(value.settings.http_api.key_count, 'API key count', MAX_REFERENCES),
        keys: boundedArray(value.settings.http_api.keys, 'API keys', MAX_REFERENCES)
          .map(item => safeString(item, 'API key', 65536)),
        allowedIpCount: safeInteger(value.settings.http_api.allowed_ip_count, 'API allowed-IP count', MAX_REFERENCES),
        allowedIps,
        keyTimeout: rangedInteger(value.settings.http_api.key_timeout, 'API key timeout', 1, 4294967295),
        port: rangedInteger(value.settings.http_api.port, 'API port', 1024, 65535),
        keyExtendOnAccess: safeBoolean(
          value.settings.http_api.key_extend_on_access, 'API key extension state',
        ),
        loopbackOnly: safeBoolean(value.settings.http_api.loopback_only, 'API loopback state'),
        pamLogin: safeBoolean(value.settings.http_api.pam_login, 'API PAM state'),
        allowApiHeader: safeBoolean(value.settings.http_api.allow_api_header, 'API header state'),
        bindAddressConfigured: safeBoolean(
          value.settings.http_api.bind_address_configured, 'API bind-address state',
        ),
        bindAddress: optionalString(value.settings.http_api.bind_address, 'API bind address', 4096),
        bindInterfaceConfigured: safeBoolean(
          value.settings.http_api.bind_interface_configured, 'API bind-interface state',
        ),
        bindInterface: optionalString(value.settings.http_api.bind_interface, 'API bind interface', 4096),
      },
      webhook: {
        enabled: safeBoolean(value.settings.webhook.enabled, 'webhook state'),
        tlsVerify: safeBoolean(value.settings.webhook.tls_verify, 'webhook TLS verification state'),
        synchronousMode: safeBoolean(
          value.settings.webhook.synchronous_mode, 'webhook synchronous state',
        ),
        urlConfigured: safeBoolean(value.settings.webhook.url_configured, 'webhook URL state'),
        url: optionalString(value.settings.webhook.url, 'webhook URL', 4096),
        siftEnabled: safeBoolean(value.settings.webhook.sift_enabled, 'Sift state'),
        siftUrlConfigured: safeBoolean(
          value.settings.webhook.sift_url_configured, 'Sift URL state',
        ),
        siftUrl: optionalString(value.settings.webhook.sift_url, 'Sift URL', 4096),
        siftTenantConfigured: safeBoolean(
          value.settings.webhook.sift_tenant_configured, 'Sift tenant state',
        ),
        siftTenant: optionalString(value.settings.webhook.sift_tenant, 'Sift tenant', 4096),
        siftInstanceConfigured: safeBoolean(
          value.settings.webhook.sift_instance_configured, 'Sift instance state',
        ),
        siftInstance: optionalString(value.settings.webhook.sift_instance, 'Sift instance', 4096),
        siftPayloadLimitPerDirection: rangedInteger(
          value.settings.webhook.sift_payload_limit_per_direction,
          'Sift payload limit', 1, 1073741824,
        ),
        siftLoredMode: allowedString(
          value.settings.webhook.sift_lored_mode, 'Sift LoreD mode',
          ['disabled', 'optional', 'required'],
        ) as 'disabled' | 'optional' | 'required',
        siftLoredIncludeUrl: safeBoolean(
          value.settings.webhook.sift_lored_include_url, 'Sift LoreD URL disclosure state',
        ),
        hostIdConfigured: safeBoolean(value.settings.webhook.hostid_configured, 'webhook host ID state'),
        hostId: optionalString(value.settings.webhook.hostid, 'webhook host ID', 4096),
        bindInterfaceConfigured: safeBoolean(
          value.settings.webhook.bind_interface_configured, 'webhook bind-interface state',
        ),
        bindInterface: optionalString(
          value.settings.webhook.bind_interface, 'webhook bind interface', 4096,
        ),
        apiOverride: safeBoolean(value.settings.webhook.api_override, 'webhook API override state'),
        pingInterval: safeInteger(value.settings.webhook.ping_interval, 'webhook ping interval', 2147483647),
        neighborUpdateInterval: safeInteger(
          value.settings.webhook.nbr_update_interval, 'neighbor update interval', 2147483647,
        ),
        neighborTagRefreshAge: safeInteger(
          value.settings.webhook.nbr_tag_refresh_age, 'neighbor tag refresh age', 2147483647,
        ),
        taskDebug: safeBoolean(value.settings.webhook.task_debug, 'webhook task debug state'),
        taskDebugDump: safeBoolean(
          value.settings.webhook.task_debug_dump, 'webhook task debug-dump state',
        ),
      },
    };
  }
  let networking: NetworkingSettings | null = null;
  if (value.networking != null) {
    if (!isObject(value.networking)) throw new Error('Invalid networking configuration.');
    const interfaces = stringArray(value.networking.interfaces, 'Networkd interface selector');
    const tenantRanges = stringArray(value.networking.tenant_ranges, 'Networkd tenant range');
    const tcpPorts = integerArray(value.networking.tcp_ports, 'Networkd TCP port', 65535);
    const tlsPorts = integerArray(value.networking.tls_ports, 'Networkd TLS port', 65535);
    const udpPorts = integerArray(value.networking.udp_ports, 'Networkd UDP port', 65535);
    const dtlsPorts = integerArray(value.networking.dtls_ports, 'Networkd DTLS port', 65535);
    const dropUdpPorts = integerArray(value.networking.drop_udp_ports, 'Networkd blocked UDP port', 65535);
    const exemptUids = integerArray(
      value.networking.redirect_exempt_uids, 'Networkd redirect-exempt UID', 2147483647,
    );
    const isTopologySelector = (item: string) => item === '*' || item === '-' || item === '+';
    const selectors = interfaces.filter(isTopologySelector);
    const validInterfaceNames = interfaces.every(item => isTopologySelector(item) ||
      /^[A-Za-z0-9_.:-]{1,15}$/u.test(item));
    const table = safeString(value.networking.table, 'Networkd table', 40);
    if (!/^[A-Za-z0-9_]+$/u.test(table) || !validInterfaceNames ||
        (selectors.length !== 0 &&
        (selectors.length !== 1 || interfaces.length !== 1)) ||
        [...tcpPorts, ...tlsPorts, ...udpPorts, ...dtlsPorts, ...dropUdpPorts].some(port => port === 0)) {
      throw new Error('Invalid Networkd selectors or port lists.');
    }
    const bypassIds = new Set<string>();
    const bypass = boundedArray(value.networking.bypass, 'Networkd bypass rules', MAX_REFERENCES)
      .map(item => {
        if (!isObject(item)) throw new Error('Invalid Networkd bypass rule.');
        const id = safeString(item.id, 'Networkd bypass ID', 128);
        if (bypassIds.has(id)) throw new Error('Duplicate Networkd bypass ID.');
        bypassIds.add(id);
        return {
          id,
          source: safeString(item.source, 'Networkd bypass source', 128),
          destination: safeString(item.destination, 'Networkd bypass destination', 128),
          port: rangedInteger(item.port, 'Networkd bypass port', 1, 65535),
        };
      });
    const mark = rangedInteger(value.networking.mark, 'Networkd mark', 1, 2147483647);
    const mask = rangedInteger(value.networking.mask, 'Networkd mark mask', 1, 2147483647);
    const routingTable = rangedInteger(value.networking.routing_table, 'Networkd routing table', 1, 2147483647);
    if ((mark & mask) !== mark || (routingTable >= 253 && routingTable <= 255)) {
      throw new Error('Invalid Networkd routing mark or table.');
    }
    networking = {
      table,
      controlSocket: optionalString(
        value.networking.control_socket, 'Networkd control socket', 4096,
      ),
      placement: allowedString(value.networking.placement, 'Networkd placement', ['before', 'after']) as 'before' | 'after',
      interfaces,
      tenantIndex: safeInteger(value.networking.tenant_index, 'Networkd tenant index', 65534),
      tenantRanges,
      tcpAll: safeBoolean(value.networking.tcp_all, 'Networkd TCP catch-all state'),
      udpAll: safeBoolean(value.networking.udp_all, 'Networkd UDP catch-all state'),
      ipv6Udp: safeBoolean(value.networking.ipv6_udp, 'Networkd IPv6 UDP state'),
      tcpPorts,
      tlsPorts,
      udpPorts,
      dtlsPorts,
      dropUdpPorts,
      redirectTcpPort: rangedInteger(value.networking.redirect_tcp_port, 'Networkd redirect TCP port', 1, 65535),
      redirectTlsPort: rangedInteger(value.networking.redirect_tls_port, 'Networkd redirect TLS port', 1, 65535),
      redirectDnsPort: rangedInteger(value.networking.redirect_dns_port, 'Networkd redirect DNS port', 1, 65535),
      redirectExemptUids: exemptUids,
      redirectExemptLan: safeBoolean(value.networking.redirect_exempt_lan, 'Networkd LAN exemption state'),
      bypass,
      manageRouting: safeBoolean(value.networking.manage_routing, 'Networkd routing ownership'),
      manageSysctls: safeBoolean(value.networking.manage_sysctls, 'Networkd sysctl ownership'),
      routingTable,
      routingPriority: rangedInteger(value.networking.routing_priority, 'Networkd routing priority', 1, 32765),
      forwarding: safeBoolean(value.networking.forwarding, 'Networkd forwarding state'),
      nonlocalBind: safeBoolean(value.networking.nonlocal_bind, 'Networkd nonlocal bind state'),
      tcpLowLatency: safeBoolean(value.networking.tcp_low_latency, 'Networkd TCP low-latency state'),
      tcpSynRetries: rangedInteger(value.networking.tcp_syn_retries, 'Networkd SYN retries', 1, 127),
      mark,
      mask,
      blackholeMaxTtlMs: rangedInteger(
        value.networking.blackhole_max_ttl_ms, 'Networkd blackhole TTL', 1, 86400000,
      ),
    };
  }
  let captures: CaptureSettings | null = null;
  let debug: DebugSettings | null = null;
  if (value.debug !== null) {
    if (!isObject(value.debug)) throw new Error('Invalid debug settings.');
    const moduleOverrideCount = safeInteger(
      value.debug.module_override_count, 'debug module override count', MAX_OBJECTS,
    );
    const moduleNames = new Set<string>();
    const moduleOverrides = boundedArray(
      value.debug.module_overrides, 'debug module overrides', MAX_REFERENCES,
    ).map((item): DebugSettings['moduleOverrides'][number] => {
      if (!isObject(item)) throw new Error('Invalid debug module override.');
      const name = safeString(item.name, 'debug module name', 128);
      if (!/^[A-Za-z0-9_-]+$/u.test(name) || moduleNames.has(name)) {
        throw new Error('Invalid debug module name.');
      }
      moduleNames.add(name);
      const kind = safeString(item.kind, 'debug module kind', 16);
      if (kind === 'boolean' && typeof item.value === 'boolean') {
        return {name, kind, value: item.value};
      }
      if (kind === 'integer' && typeof item.value === 'number' && Number.isSafeInteger(item.value)) {
        return {name, kind, value: item.value};
      }
      if (kind === 'string' && typeof item.value === 'string' && item.value.length <= 32 &&
          !/[\u0000-\u001f\u007f]/u.test(item.value)) {
        return {name, kind, value: item.value};
      }
      throw new Error('Invalid debug module override.');
    });
    if (moduleOverrideCount !== moduleOverrides.length) {
      throw new Error('Invalid debug module override count.');
    }
    debug = {
      logDataCrc: safeBoolean(value.debug.log_data_crc, 'payload CRC logging state'),
      logSockets: safeBoolean(value.debug.log_sockets, 'socket logging state'),
      logOnlineConnectionName: safeBoolean(
        value.debug.log_online_cx_name, 'online connection-name logging state',
      ),
      logSourceLines: safeBoolean(value.debug.log_srclines, 'source-line logging state'),
      logSourceLinesAlways: safeBoolean(
        value.debug.log_srclines_always, 'unconditional source-line logging state',
      ),
      moduleOverrideCount,
      moduleOverrides,
    };
  }
  if (value.captures !== null) {
    if (!isObject(value.captures) || !isObject(value.captures.local) || !isObject(value.captures.remote)) {
      throw new Error('Invalid capture settings.');
    }
    const localFormat = safeString(value.captures.local.format, 'local capture format', 16);
    const tunnelType = safeString(value.captures.remote.tunnel_type, 'remote capture tunnel', 16);
    const greFormat = safeString(value.captures.remote.gre_format, 'remote capture format', 16);
    if (!['pcap_single', 'pcap', 'smcap'].includes(localFormat) || tunnelType !== 'gre' ||
        !['traffic', 'pcapng', 'spq1'].includes(greFormat)) {
      throw new Error('Invalid capture format.');
    }
    captures = {
      editable: safeBoolean(value.captures.editable, 'capture editability'),
      local: {
        enabled: safeBoolean(value.captures.local.enabled, 'local capture state'),
        directoryConfigured: safeBoolean(
          value.captures.local.directory_configured, 'local capture directory state',
        ),
        directory: optionalString(value.captures.local.directory, 'local capture directory', 4096),
        filePrefixConfigured: safeBoolean(
          value.captures.local.file_prefix_configured, 'local capture filename prefix state',
        ),
        filePrefix: optionalString(value.captures.local.file_prefix, 'local capture filename prefix', 255),
        fileSuffixConfigured: safeBoolean(
          value.captures.local.file_suffix_configured, 'local capture filename suffix state',
        ),
        fileSuffix: optionalString(value.captures.local.file_suffix, 'local capture filename suffix', 255),
        format: localFormat as 'pcap_single' | 'pcap' | 'smcap',
        quotaMiB: safeInteger(
          value.captures.local.quota_mib, 'local capture quota', MAXIMUM_CAPTURE_QUOTA_MIB,
        ),
      },
      remote: {
        enabled: safeBoolean(value.captures.remote.enabled, 'remote capture state'),
        tunnelType: 'gre',
        greFormat: greFormat as 'traffic' | 'pcapng' | 'spq1',
        destinationConfigured: safeBoolean(
          value.captures.remote.destination_configured, 'remote capture destination state',
        ),
        destination: optionalString(value.captures.remote.destination, 'remote capture destination', 255),
        ttl: safeInteger(value.captures.remote.ttl, 'remote capture TTL', 255),
        bindInterfaceConfigured: safeBoolean(
          value.captures.remote.bind_interface_configured, 'remote capture interface state',
        ),
        bindInterface: optionalString(value.captures.remote.bind_interface, 'remote capture interface', 255),
      },
      calculateChecksums: safeBoolean(value.captures.calculate_checksums, 'capture checksum state'),
      metadata: safeBoolean(value.captures.metadata, 'capture metadata state'),
      statistics: safeBoolean(value.captures.statistics, 'capture statistics state'),
      transport: safeBoolean(value.captures.transport, 'capture transport state'),
      protocolEvents: safeBoolean(value.captures.protocol_events, 'capture protocol-event state'),
    };
  }
  let securityAssets: SecurityAssets | null = null;
  if (value.security_assets !== null) {
    if (!isObject(value.security_assets) || !Array.isArray(value.security_assets.certificate_authorities) ||
        value.security_assets.certificate_authorities.length > MAX_OBJECTS ||
        !Array.isArray(value.security_assets.signatures) ||
        value.security_assets.signatures.length > MAX_OBJECTS * 2) {
      throw new Error('Invalid security asset posture.');
    }
    const authorityIds = new Set<string>();
    const authorityNames = new Set<string>();
    const certificateAuthorities = value.security_assets.certificate_authorities.map((item, index) =>
      withParseContext(`Certificate authority ${index + 1}`, () => {
        if (!isObject(item)) throw new Error('Invalid certificate authority summary.');
        const id = safeString(item.id, 'certificate authority ID', 128);
        const name = safeString(item.name, 'certificate authority name', 128);
        if (!id || !name || authorityIds.has(id) || authorityNames.has(name)) {
          throw new Error('Invalid certificate authority identity.');
        }
        authorityIds.add(id);
        authorityNames.add(name);
        return {
          id,
          name,
          pathConfigured: safeBoolean(item.path_configured, 'certificate authority path state'),
          path: optionalString(item.path, 'certificate authority path', 4096),
        };
      }),
    );
    const signatureIds = new Set<string>();
    const flowIds = new Set<string>();
    const signatures = value.security_assets.signatures.map((item, signatureIndex) =>
      withParseContext(`Signature ${signatureIndex + 1}`, () => {
        if (!isObject(item)) throw new Error('Invalid signature definition.');
        const id = safeString(item.id, 'signature ID', 128);
        const kind = safeString(item.kind, 'signature kind', 16);
        const side = safeString(item.side, 'signature side', 16);
        const onMatchError = item.on_match_error === undefined ? 'continue' : item.on_match_error;
        if (onMatchError !== 'continue' && onMatchError !== 'terminate') {
          throw new Error('Invalid signature match error action.');
        }
        if (signatureIds.has(id) || !['starttls', 'detection'].includes(kind) ||
            !['client', 'server'].includes(side)) {
          throw new Error('Invalid signature identity.');
        }
        signatureIds.add(id);
        const flow = boundedArray(item.flow, 'signature flow', MAX_REFERENCES).map((step, flowIndex) =>
          withParseContext(`Flow step ${flowIndex + 1}`, () => {
            if (!isObject(step)) throw new Error('Invalid signature flow step.');
            const flowId = safeString(step.id, 'signature flow ID', 128);
            const flowSide = safeString(step.side, 'signature flow side', 8);
            const type = safeString(step.type, 'signature flow type', 16);
            if (flowIds.has(flowId) || !['r', 'w'].includes(flowSide) ||
                !['regex', 'simple'].includes(type)) {
              throw new Error('Invalid signature flow step.');
            }
            flowIds.add(flowId);
            return {
              id: flowId,
              side: flowSide as 'r' | 'w',
              type: type as 'regex' | 'simple',
              expressionConfigured: safeBoolean(step.expression_configured, 'signature expression state'),
              expression: matcherExpression(step.expression),
              bytesStart: safeInteger(step.bytes_start, 'signature byte offset', Number.MAX_SAFE_INTEGER),
              bytesMax: safeInteger(step.bytes_max, 'signature byte window', Number.MAX_SAFE_INTEGER),
            };
          }),
        );
        if (flow.length === 0) throw new Error('Invalid signature flow.');
        return {
          id,
          kind: kind as 'starttls' | 'detection',
          category: optionalString(item.category, 'signature category'),
          name: safeString(item.name, 'signature name', 128),
          side: side as 'client' | 'server',
          severity: rangedInteger(item.severity, 'signature severity', -2147483648, 2147483647),
          group: optionalString(item.group, 'signature group'),
          enables: optionalString(item.enables, 'signature enable target'),
          onMatchError: onMatchError as 'continue' | 'terminate',
          engine: optionalString(item.engine, 'signature engine'),
          flow,
        };
      }),
    );
    securityAssets = {
      certificateAuthorities,
      certificateAuthorityCount: safeInteger(
        value.security_assets.certificate_authority_count, 'certificate authority count', MAX_OBJECTS,
      ),
      certificateAuthorityPathCount: safeInteger(
        value.security_assets.certificate_authority_path_count, 'certificate authority path count', MAX_OBJECTS,
      ),
      starttlsSignatureCount: safeInteger(
        value.security_assets.starttls_signature_count, 'STARTTLS signature count', MAX_OBJECTS,
      ),
      starttlsFlowStepCount: safeInteger(
        value.security_assets.starttls_flow_step_count, 'STARTTLS flow-step count', MAX_OBJECTS * MAX_REFERENCES,
      ),
      detectionSignatureCount: safeInteger(
        value.security_assets.detection_signature_count, 'detection signature count', MAX_OBJECTS,
      ),
      detectionFlowStepCount: safeInteger(
        value.security_assets.detection_flow_step_count, 'detection flow-step count', MAX_OBJECTS * MAX_REFERENCES,
      ),
      signatures,
    };
    if (securityAssets.certificateAuthorityCount !== securityAssets.certificateAuthorities.length ||
        securityAssets.certificateAuthorityPathCount !==
          securityAssets.certificateAuthorities.filter(item => item.pathConfigured).length) {
      throw new Error('Invalid certificate authority posture.');
    }
    const starttlsSignatures = signatures.filter(item => item.kind === 'starttls');
    const detectionSignatures = signatures.filter(item => item.kind === 'detection');
    if (securityAssets.starttlsSignatureCount !== starttlsSignatures.length ||
        securityAssets.starttlsFlowStepCount !== starttlsSignatures.reduce((sum, item) => sum + item.flow.length, 0) ||
        securityAssets.detectionSignatureCount !== detectionSignatures.length ||
        securityAssets.detectionFlowStepCount !== detectionSignatures.reduce((sum, item) => sum + item.flow.length, 0)) {
      throw new Error('Invalid signature posture.');
    }
  }
  if (typeof value.augment_support !== 'boolean' || !Array.isArray(value.value_origins) ||
      value.value_origins.length > MAX_OBJECTS * 16) {
    throw new Error('Invalid augment provenance envelope.');
  }
  const originPaths = new Set<string>();
  const valueOrigins = value.value_origins.map((item): ValueOrigin => {
    if (!isObject(item) || typeof item.path !== 'string' || item.path.length === 0 ||
        item.path.length > 512 || originPaths.has(item.path) ||
        !/^[A-Za-z0-9_.\[\]-]+$/u.test(item.path) || !provenancePathAllowed(item.path) ||
        typeof item.editable !== 'boolean' ||
        !Array.isArray(item.layers) || item.layers.length === 0 || item.layers.length > 64) {
      throw new Error('Invalid value provenance entry.');
    }
    originPaths.add(item.path);
    const layerIds = new Set<string>();
    const rawLayers = item.layers;
    const prioritized = rawLayers.some(layer => isObject(layer) && layer.priority !== null);
    if (prioritized && rawLayers.some(layer => !isObject(layer) || layer.priority === null)) {
      throw new Error('Inconsistent augment layer priorities.');
    }
    let activeLayerCount = 0;
    let previousPriority = -1;
    const layers = rawLayers.map((layer, index) => {
      if (!isObject(layer) || typeof layer.id !== 'string' || layer.id.length === 0 ||
          layer.id.length > 128 || !/^[A-Za-z0-9][A-Za-z0-9._:-]*$/u.test(layer.id) ||
          layerIds.has(layer.id) ||
          typeof layer.active !== 'boolean' ||
          !(layer.priority === null || (typeof layer.priority === 'number' &&
            Number.isSafeInteger(layer.priority) && layer.priority >= 0))) {
        throw new Error('Invalid augment layer.');
      }
      if (typeof layer.priority === 'number') {
        if (layer.priority <= previousPriority) {
          throw new Error('Augment layer priorities must be strictly increasing.');
        }
        previousPriority = layer.priority;
      }
      layerIds.add(layer.id);
      const layerValue = configValue(layer.value, 'augment layer value');
      if (layer.active) activeLayerCount += 1;
      if (layer.active && index !== rawLayers.length - 1) {
        throw new Error('Active augment layer must terminate the chain.');
      }
      return {id: layer.id, priority: layer.priority, value: layerValue, active: layer.active};
    });
    const persistentValue = configValue(item.persistent_value, 'persistent value');
    const effectiveValue = configValue(item.effective_value, 'effective value');
    if (!configValueTypesAgree([persistentValue, effectiveValue, ...layers.map(layer => layer.value)])) {
      throw new Error('Inconsistent augment layer value types.');
    }
    const activeValue = layers.at(-1)?.value;
    if (activeLayerCount !== 1 || activeValue === undefined ||
        !configValuesEqual(activeValue, effectiveValue)) {
      throw new Error('Invalid active augment layer.');
    }
    return {path: item.path, persistentValue, effectiveValue, layers, editable: item.editable};
  });
  if (!value.augment_support && valueOrigins.length !== 0) {
    throw new Error('Unexpected provenance without augment support.');
  }
  const allowedCollections = new Set([
    'policy', 'address_objects', 'port_objects', 'proto_objects', 'detection_profiles',
    'content_profiles', 'tls_ca', 'tls_profiles', 'ssh_profiles', 'alg_dns_profiles',
    'routing', 'starttls_signatures', 'detection_signatures', 'script_profiles', 'auth_profiles',
  ]);
  const presentCollections = boundedArray(
    value.present_collections, 'present configuration collections', allowedCollections.size,
  ).map(item => safeString(item, 'configuration collection', 64));
  if (new Set(presentCollections).size !== presentCollections.length ||
      presentCollections.some(item => !allowedCollections.has(item))) {
    throw new Error('Invalid present configuration collections.');
  }
  const unmappedSections = boundedArray(
    value.unmapped_sections, 'unmapped configuration sections', 64,
  ).map(item => safeString(item, 'unmapped configuration section', 128))
    // Older Core/GUI backend combinations may still report this synthetic
    // metadata tree. It is implemented by Core, not unsupported configuration.
    .filter(section => section !== '*_internal_*');
  if (new Set(unmappedSections).size !== unmappedSections.length) {
    throw new Error('Invalid unmapped configuration sections.');
  }
  const unmappedPaths = boundedArray(
    value.unmapped_paths, 'unmapped configuration paths', 128,
  ).map(item => safeString(item, 'unmapped configuration path', 256));
  if (new Set(unmappedPaths).size !== unmappedPaths.length) {
    throw new Error('Invalid unmapped configuration paths.');
  }

  return {
    source: 'live',
    state: value.state as ConfigSnapshot['state'],
    detail: value.detail,
    checkedAtUnixMs: nullableInteger(value.checked_at_unix_ms, 'configuration check time'),
    lastSuccessAtUnixMs: nullableInteger(value.last_success_at_unix_ms, 'configuration success time'),
    revision: value.revision as string | null,
    savedRevision: value.saved_revision as string | null,
    unsaved: value.unsaved,
    capturesPresent: value.captures_present === true,
    presentCollections,
    unmappedSections,
    unmappedPaths,
    policies,
    addresses,
    ports,
    protocols,
    profiles,
    settings,
    networking,
    debug,
    captures,
    securityAssets,
    augmentSupport: value.augment_support,
    valueOrigins,
  };
}

export class ApiConfigClient implements ConfigClient {
  readonly #endpoint: string;
  readonly #saveEndpoint: string;
  readonly #fetch: typeof fetch;
  readonly #timeoutMs: number;
  readonly #pendingRequests = new Set<AbortController>();

  constructor(apiBase: string, fetchImplementation: typeof fetch = (input, init) => fetch(input, init), timeoutMs = 5000) {
    const base = normalizeSameOriginPath(apiBase, 'API base');
    this.#endpoint = base === '/' ? '/config/snapshot' : `${base}/config/snapshot`;
    this.#saveEndpoint = base === '/' ? '/config/save' : `${base}/config/save`;
    this.#fetch = fetchImplementation;
    this.#timeoutMs = timeoutMs;
  }

  async loadSnapshot(): Promise<ConfigSnapshot> {
    return this.#withTimeout('Loading the configuration timed out.', async signal => {
      const response = await this.#fetch(this.#endpoint, {
        cache: 'no-store',
        credentials: 'same-origin',
        headers: {Accept: 'application/json'},
        redirect: 'error',
        signal,
      });
      if (!response.ok) throw httpStatusError(response, 'Configuration API');
      return parseConfigSnapshot(await boundedJson(response, MAX_RESPONSE_BYTES, 'Configuration'));
    });
  }

  async saveConfiguration(expectedRevision: string): Promise<ConfigSaveResult> {
    if (!isConfigRevision(expectedRevision)) throw new Error('Invalid configuration revision.');
    return this.#withTimeout('Save confirmation timed out. Refresh the configuration before retrying.', async signal => {
      const response = await this.#fetch(this.#saveEndpoint, {
        method: 'POST',
        body: JSON.stringify({expected_revision: expectedRevision}),
        cache: 'no-store',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-Smithproxy-GUI-CSRF': '1',
        },
        redirect: 'error',
        signal,
      });
      if (!response.ok) throw httpStatusError(response, 'Configuration save API');
      return parseConfigSave(await boundedJson(response, MAX_RESPONSE_BYTES, 'Configuration save'));
    });
  }

  async #withTimeout<T>(message: string, request: (signal: AbortSignal) => Promise<T>): Promise<T> {
    const controller = new AbortController();
    this.#pendingRequests.add(controller);
    const deadline = new Error(message);
    const timeout = globalThis.setTimeout(() => controller.abort(deadline), this.#timeoutMs);
    try {
      return await request(controller.signal);
    } catch (error) {
      // Reading the response body can discard the original abort reason.
      if (controller.signal.reason === deadline) throw deadline;
      throw error;
    } finally {
      globalThis.clearTimeout(timeout);
      this.#pendingRequests.delete(controller);
    }
  }

  cancelPendingRequests(): void {
    for (const controller of this.#pendingRequests) controller.abort();
    this.#pendingRequests.clear();
  }
}
