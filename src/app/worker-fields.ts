// Preserve the configuration names even where the editor uses a newer
// protocol name (ssl_workers is the TLS pool).
export const systemWorkerFields = [
  {path: 'settings.plaintext_workers', id: 'plaintext', key: 'plaintext', label: 'Plaintext workers', minimum: 0, maximum: 4096},
  {path: 'settings.ssl_workers', id: 'tls', key: 'tls', label: 'TLS workers', minimum: 0, maximum: 4096},
  {path: 'settings.udp_workers', id: 'udp', key: 'udp', label: 'UDP workers', minimum: 0, maximum: 4096},
  {path: 'settings.dtls_workers', id: 'dtls', key: 'dtls', label: 'DTLS workers', minimum: 0, maximum: 4096},
  {path: 'settings.quic_workers', id: 'quic', key: 'quic', label: 'QUIC workers', minimum: -1, maximum: 1},
  {path: 'settings.socks_workers', id: 'socks', key: 'socks', label: 'SOCKS workers', minimum: 0, maximum: 4096},
  {path: 'settings.http_connect_workers', id: 'http-connect', key: 'httpConnect', label: 'HTTP CONNECT workers', minimum: 0, maximum: 4096},
] as const;
