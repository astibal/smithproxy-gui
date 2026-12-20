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
