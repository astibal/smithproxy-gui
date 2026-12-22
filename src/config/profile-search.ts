import type {ConfigScalar, ProfileObject} from '../api/models';
import type {DraftScalar} from '../api/draft-client';
import {profileModeLabel, profileModes, type ProfileMode} from './profile-modes';
import {profileToggles, type ProfileToggle} from './profile-toggles';
import {channelAction, sshChannels} from './ssh-channels';
import {presentedListValue, presentedValue} from './presented-values';

interface ProfileMatch {
  name: string;
  detail: string;
  label?: string;
}

interface Field {
  label: string;
  value: string | number;
  key?: string;
  raw?: number;
}

export function profileMatch(
  item: ProfileObject, query: string, pending: (field: string) => DraftScalar | undefined,
  supportsTlsAlignment = true,
): ProfileMatch | undefined {
  const value = <T extends ConfigScalar>(field: string, fallback: T) => presentedValue(pending(field), fallback);
  const name = value('name', item.name);
  const matches = (text: string | number) => String(text).toLocaleLowerCase().includes(query);
  if (matches(name) || matches(item.type)) return {name, detail: item.type};

  // Keep the field alongside the displayed value. Only search the existing
  // allowlist, including its aliases, never the serialized profile.
  const scalar = (field: string, fallback: string | number, label = field): Field =>
    ({label, value: value(field, fallback)});
  const mode = (field: ProfileMode, fallback: number): Field => {
    const current = value(field, fallback);
    return {label: profileModes[field].label, value: profileModeLabel(field, current), key: field, raw: current};
  };
  const toggle = (field: ProfileToggle, fallback: boolean): Field => {
    const {label, trueLabel, falseLabel} = profileToggles[field];
    return {key: field, label, value: value(field, fallback) ? trueLabel : falseLabel};
  };
  const strings = (field: string, fallback: ReadonlyArray<string>, label: string): Field[] => {
    const items = presentedListValue(pending(field), fallback, 'string');
    return items.map(value => ({label, value}));
  };
  const warningPorts = (fallback: ReadonlyArray<number>): Field[] => {
    const field = 'redirect_warning_ports';
    const items = presentedListValue(pending(field), fallback, 'number');
    return items.map((value, index) => ({label: `Certificate warning port ${index + 1}`, value, key: field}));
  };
  const values: Array<Field | string> = [];

  if (item.routing) values.push(
    ...strings('dnat_address', item.routing.destinationAddresses, 'Destination addresses'),
    ...strings('dnat_port', item.routing.destinationPorts, 'Destination ports'),
    scalar('dnat_lb_method', item.routing.loadBalancingMethod, 'Load balancing'),
    scalar('rewrite_sni', item.routing.rewriteSni, 'Rewrite SNI match'),
    scalar('rewrite_sni_to', item.routing.rewriteSniTo, 'Rewrite SNI target'),
    'destination address', 'destination port', 'load balancing', 'rewrite sni',
  );
  if (item.tls) values.push(
    toggle('inspect', item.tls.inspect), toggle('use_pfs', item.tls.usePfs),
    toggle('left_use_pfs', item.tls.leftUsePfs),
    toggle('right_use_pfs', item.tls.rightUsePfs),
    toggle('left_disable_reuse', item.tls.leftDisableReuse),
    toggle('right_disable_reuse', item.tls.rightDisableReuse),
    ...(supportsTlsAlignment ? [toggle('align_crypto_params', item.tls.alignCryptoParams)] : []),
    toggle('allow_untrusted_issuers', item.tls.allowUntrustedIssuers),
    toggle('allow_invalid_certs', item.tls.allowInvalidCertificates),
    toggle('allow_self_signed', item.tls.allowSelfSigned),
    toggle('ct_enable', item.tls.certificateTransparency),
    mode('ocsp_mode', item.tls.ocspMode),
    toggle('ocsp_stapling', item.tls.ocspStapling),
    mode('ocsp_stapling_mode', item.tls.ocspStaplingMode),
    toggle('alpn_block', item.tls.blockAlpn),
    toggle('sni_based_cert', item.tls.sniBasedCertificates),
    toggle('ip_based_cert', item.tls.ipBasedCertificates),
    toggle('only_custom_certs', item.tls.onlyCustomCertificates),
    toggle('no_fallback_bypass', item.tls.noFallbackBypass),
    toggle('sni_filter_use_dns_cache', item.tls.sniFilterUsesDnsCache),
    toggle('sni_filter_use_dns_domain_tree', item.tls.sniFilterUsesDnsDomainTree),
    ...warningPorts(item.tls.redirectWarningPorts),
    toggle('failed_certcheck_replacement', item.tls.failedCertificateReplacement),
    toggle('failed_certcheck_override', item.tls.failedCertificateOverride),
    scalar('failed_certcheck_override_timeout', item.tls.failedCertificateOverrideTimeout, 'Override timeout'),
    mode('failed_certcheck_override_timeout_type', item.tls.failedCertificateOverrideTimeoutType),
    toggle('sslkeylog', item.tls.sslKeyLog),
    scalar('client_hello_timeout', item.tls.clientHelloTimeoutMs, 'Client hello timeout'),
    scalar('handshake_timeout', item.tls.handshakeTimeoutMs, 'Handshake timeout'),
    {label: 'SNI bypass rules', value: item.tls.sniBypass.length},
    scalar('client_cert_action', item.tls.clientCertificateAction, 'Client certificate action'),
    scalar('alerts', item.tls.alerts, 'Alerts'),
    'inspection', 'pfs', 'certificate', 'ocsp', 'alpn', 'sni', 'alerts',
  );
  if (item.detection) values.push(
    mode('mode', item.detection.mode),
    toggle('engines_enabled', item.detection.enginesEnabled),
    toggle('kb_enabled', item.detection.knowledgeBaseEnabled),
    'detection phase', 'l7 engines', 'knowledge base',
  );
  if (item.content) values.push(
    toggle('write_payload', item.content.writePayload),
    scalar('write_format', item.content.writeFormat, 'Capture format'),
    scalar('write_limit_client', item.content.writeLimitClient, 'Client capture limit (bytes)'),
    scalar('write_limit_server', item.content.writeLimitServer, 'Server capture limit (bytes)'),
    toggle('webhook_enable', item.content.webhookEnabled),
    toggle('webhook_lock_traffic', item.content.webhookLocksTraffic),
    toggle('ja4_tls_ch', item.content.ja4TlsClientHello),
    toggle('ja4_tls_ch_ignore_sni', item.content.ja4TlsClientHelloIgnoresSni),
    toggle('ja4_tls_sh', item.content.ja4TlsServerHello),
    toggle('ja4_http', item.content.ja4Http),
    {label: 'Content rules', value: item.content.ruleCount},
    {label: 'Session filter configured', value: Number(item.content.sessionFilterConfigured)},
    'payload capture', 'capture format', 'webhook', 'ja4', 'content rules',
  );
  const ssh = item.ssh;
  if (ssh) values.push(
    scalar('hostkey_policy', ssh.hostKeyPolicy, 'Upstream host-key policy'),
    {label: 'Host key configured', value: Number(ssh.hostKeyConfigured)},
    ...sshChannels.map(channel => ({
      label: channel.label, value: channelAction(ssh, channel, pending(channel.field)) === 'pass' ? 'Pass' : 'Reject',
    })),
    'host key', 'forwarding',
  );
  if (item.dns) values.push(
    toggle('match_request_id', item.dns.matchRequestId),
    toggle('randomize_id', item.dns.randomizeId),
    toggle('cached_responses', item.dns.cachedResponses),
    'request id', 'randomize', 'cached responses',
  );
  if (item.script) {
    const type = value('type', item.script.runtime === 'python' ? 0 : item.script.runtime === 'go' ? 1 : -1);
    values.push(
      {label: 'Runtime', value: type === 0 ? 'python' : type === 1 ? 'go' : 'unknown'},
      {label: 'Module path configured', value: Number(item.script.modulePathConfigured)},
      'runtime', 'module path',
    );
  }
  if (item.authentication) values.push(
    toggle('authenticate', item.authentication.authenticate),
    toggle('resolve', item.authentication.resolve),
    {label: 'Identity mappings', value: item.authentication.identityCount},
    'authenticate', 'resolve identities', 'identity mappings',
  );

  // An exact field or value should win over an earlier substring.
  // For example, prefer port 443 even if 44443 appears first.
  const fields = values.filter((candidate): candidate is Field => typeof candidate !== 'string');
  const matchesLabel = (field: Field) => {
    const label = field.label.toLocaleLowerCase();
    // Keep short terms such as "go" from matching inside "negotiation".
    if (query.length < 3) return label.split(/[^a-z0-9]+/u).some(word => word.startsWith(query));
    return label.includes(query) || field.key?.includes(query);
  };
  const match = fields.find(field => field.label.toLocaleLowerCase() === query || field.key === query) ??
    fields.find(field => String(field.value).toLocaleLowerCase() === query) ??
    fields.find(field => matches(field.value) || (field.raw !== undefined && matches(field.raw))) ??
    fields.find(matchesLabel);
  if (match) return {name, detail: `${item.type} · ${match.label}: ${match.value}`, label: match.label};

  const alias = values.find(candidate => typeof candidate === 'string' && candidate.includes(query));
  return alias ? {name, detail: `${item.type} · ${alias}`} : undefined;
}
