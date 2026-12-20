import type {SystemSettings} from '../api/models';

// Keep editor order and bounds together. QUIC also accepts privileged ports.
export const listenerFields = [
  {path: 'plaintext_port', id: 'port-plaintext', label: 'Plaintext port', key: 'plaintext', minimum: 1024},
  {path: 'ssl_port', id: 'port-tls', label: 'TLS port', key: 'tls', minimum: 1024},
  {path: 'udp_port', id: 'port-udp', label: 'UDP port', key: 'udp', minimum: 1024},
  {path: 'dtls_port', id: 'port-dtls', label: 'DTLS port', key: 'dtls', minimum: 1024},
  {path: 'quic_port', id: 'port-quic', label: 'QUIC port', key: 'quic', minimum: 1},
  {path: 'socks_port', id: 'port-socks', label: 'SOCKS port', key: 'socks', minimum: 1024},
  {path: 'http_connect_port', id: 'port-http-connect', label: 'HTTP CONNECT port', key: 'httpConnect', minimum: 1024},
] as const satisfies readonly {
  path: string; id: string; label: string; key: keyof SystemSettings['ports']; minimum: number;
}[];

export const maximumListenerPort = 65535;

// One definition for search, form controls and draft paths, in editor order.
export const trafficFields = [
  {path: 'accept_tproxy', id: 'accept-tproxy',
    label: 'TPROXY listener', read: settings => settings.acceptTproxy},
  {path: 'accept_redirect', id: 'accept-redirect',
    label: 'REDIRECT listener', read: settings => settings.acceptRedirect},
  {path: 'accept_socks', id: 'accept-socks',
    label: 'SOCKS listener', read: settings => settings.acceptSocks},
  {path: 'accept_http_connect', id: 'accept-http-connect',
    label: 'HTTP CONNECT listener', read: settings => settings.acceptHttpConnect},
  {path: 'accept_api', id: 'accept-api',
    label: 'Management API listener', read: settings => settings.acceptApi},
  {path: 'extended_local_destination_protection', id: 'local-destination-protection',
    label: 'Protect local destinations', read: settings => settings.extendedLocalDestinationProtection},
  {path: 'socks.proxy_authorization', id: 'socks-proxy-authorization',
    label: 'Require SOCKS authentication', read: settings => settings.auxiliary.socksProxyAuthorization},
  {path: 'http_connect.proxy_authorization', id: 'http-connect-proxy-authorization',
    label: 'Require HTTP CONNECT authentication', read: settings => settings.auxiliary.httpConnectProxyAuthorization},
  {path: 'policy_fail_open', id: 'policy-fail-open',
    label: 'Policy failure', read: settings => settings.policyFailOpen},
  {path: 'policy_access_request_fail_open', id: 'access-fail-open',
    label: 'Access request failure', read: settings => settings.accessRequestFailOpen},
] satisfies ReadonlyArray<{
  path: string;
  id: string;
  label: string;
  read: (settings: SystemSettings) => boolean;
}>;
