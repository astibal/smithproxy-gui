import {describe, expect, it} from 'vitest';
import {pendingSettingsGroups} from './navigation';

describe('pending settings summaries', () => {
  it.each([
    ['settings.syslog_port', 'logging'],
    ['settings.ssl_port', 'listeners'],
    ['settings.http_api.port', 'management-api'],
    ['settings.cli.ssh.port', 'administration'],
    ['settings.socks.proxy_authorization', 'traffic'],
    ['settings.socks.async_dns', 'resolution'],
    ['settings.ssl_workers', 'workers'],
    ['settings.ssl_use_ktls', 'tuning'],
    ['settings.certs_path', 'certificates'],
    ['settings.web_rating.wot_key', 'assets'],
    ['settings.webhook.url', 'webhook'],
    ['settings.tpool_log', 'debug'],
    ['debug.log.proxy', 'debug'],
  ])('marks only the relevant section for %s', (path, group) => {
    expect([...pendingSettingsGroups([{path}])]).toEqual([group]);
  });

  it('marks both views of the API listener without treating unrelated paths as settings', () => {
    expect(pendingSettingsGroups([
      {path: 'settings.accept_api'}, {path: 'settings.interfaces.[0].role'},
      {path: 'captures.local.dir'}, {path: 'settings.future_port'},
    ])).toEqual(new Set(['traffic', 'management-api']));
  });
});
