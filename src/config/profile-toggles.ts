// The configuration flag is sometimes negative (disable reuse, block ALPN).
// Keep editor choices and search descriptions in the same order as true/false.
function toggle(id: string, label: string, trueLabel = 'Enabled', falseLabel = 'Disabled') {
  return {id, label, trueLabel, falseLabel};
}

export const profileToggles = {
  inspect: toggle('tls-inspect', 'Inspection'),
  use_pfs: toggle('tls-use-pfs', 'Perfect forward secrecy'),
  left_use_pfs: toggle('tls-left-use-pfs', 'Downstream PFS'),
  right_use_pfs: toggle('tls-right-use-pfs', 'Upstream PFS'),
  left_disable_reuse: toggle('tls-left-disable-reuse', 'Downstream session reuse', 'Disabled', 'Allowed'),
  right_disable_reuse: toggle('tls-right-disable-reuse', 'Upstream session reuse', 'Disabled', 'Allowed'),
  align_crypto_params: toggle('tls-align-crypto-params', 'Mirror upstream TLS parameters'),
  allow_untrusted_issuers: toggle('tls-allow-untrusted', 'Allow untrusted issuers', 'Allowed', 'Rejected'),
  allow_invalid_certs: toggle('tls-allow-invalid', 'Allow invalid certificates', 'Allowed', 'Rejected'),
  allow_self_signed: toggle('tls-allow-self-signed', 'Allow self-signed certificates', 'Allowed', 'Rejected'),
  ct_enable: toggle('tls-certificate-transparency', 'Certificate transparency'),
  ocsp_stapling: toggle('tls-ocsp-stapling', 'OCSP stapling'),
  alpn_block: toggle('tls-block-alpn', 'ALPN negotiation', 'Blocked', 'Allowed'),
  sni_based_cert: toggle('tls-sni-cert', 'SNI certificate lookup'),
  ip_based_cert: toggle('tls-ip-cert', 'IP certificate lookup'),
  only_custom_certs: toggle('tls-custom-only', 'Custom certificates only', 'Required', 'Not required'),
  no_fallback_bypass: toggle('tls-no-fallback', 'Fallback bypass', 'Blocked', 'Allowed'),
  sni_filter_use_dns_cache: toggle('tls-sni-dns-cache', 'SNI filter DNS cache'),
  sni_filter_use_dns_domain_tree: toggle('tls-sni-dns-tree', 'SNI filter DNS tree'),
  failed_certcheck_replacement: toggle('tls-failed-replacement', 'Certificate failure replacement'),
  failed_certcheck_override: toggle('tls-failed-override', 'Certificate failure override'),
  sslkeylog: toggle('tls-key-log', 'SSL key logging'),
  write_payload: toggle('content-write-payload', 'Payload capture'),
  webhook_enable: toggle('content-webhook', 'Webhook'),
  webhook_lock_traffic: toggle('content-webhook-lock', 'Webhook traffic lock'),
  ja4_tls_ch: toggle('content-ja4-client', 'JA4 TLS ClientHello'),
  ja4_tls_ch_ignore_sni: toggle('content-ja4-ignore-sni', 'JA4 ignores SNI', 'Yes', 'No'),
  ja4_tls_sh: toggle('content-ja4-server', 'JA4 TLS ServerHello'),
  ja4_http: toggle('content-ja4-http', 'JA4 HTTP'),
  authenticate: toggle('auth-authenticate', 'Authenticate'),
  resolve: toggle('auth-resolve', 'Resolve identities'),
  engines_enabled: toggle('detection-engines', 'L7 engines'),
  kb_enabled: toggle('detection-kb', 'Knowledge base'),
  match_request_id: toggle('dns-match', 'Match request ID'),
  randomize_id: toggle('dns-randomize', 'Randomize upstream ID'),
  cached_responses: toggle('dns-cached', 'Cached responses'),
};

export type ProfileToggle = keyof typeof profileToggles;
