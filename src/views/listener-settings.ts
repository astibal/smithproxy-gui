import type {SystemSettings} from '../api/models';

type Listener = keyof SystemSettings['ports'];

function workerLabel(key: Listener, count: number): string {
  if (count === 0) return 'Default';
  if (count === -1 && key === 'quic') return 'Disabled';
  if (count < 0) return `Legacy (${count})`;
  return String(count);
}

// Both the network table and system summaries use these configuration paths.
export function listenerSettings(
  settings: SystemSettings,
  setting: (path: string, fallback: number) => number,
) {
  const read = (key: Listener, name: string, prefix: string = key) => {
    const port = setting(`${prefix}_port`, settings.ports[key]);
    const workers = setting(`${prefix}_workers`, settings.workers[key]);
    const pending = port !== settings.ports[key] || workers !== settings.workers[key];
    return {
      name, port, workers: workerLabel(key, workers), pending,
      livePort: settings.ports[key], liveWorkers: workerLabel(key, settings.workers[key]),
    };
  };
  return {
    plaintext: read('plaintext', 'Plaintext'),
    tls: read('tls', 'TLS', 'ssl'),
    udp: read('udp', 'UDP'),
    dtls: read('dtls', 'DTLS'),
    quic: read('quic', 'QUIC'),
    socks: read('socks', 'SOCKS'),
    httpConnect: read('httpConnect', 'HTTP CONNECT', 'http_connect'),
  };
}
