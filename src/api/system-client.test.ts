import {describe, expect, it, vi} from 'vitest';
import {
  SystemClient, guiBootstrapConfigurationIssue, serializeGuiConfiguration,
  validateGuiBootstrapConfiguration,
} from './system-client';

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {status, headers: {'Content-Type': 'application/json'}});
}

describe('SystemClient', () => {
  it('loads health below the configured base path with safe fetch options', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      status: 'ok',
      smithproxy: {state: 'ready', detail: 'Connected', checked_at_unix_ms: 42},
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1/', '/ws001/smithproxy-gui/', fetcher);

    await expect(client.health()).resolves.toEqual({
      status: 'ok',
      smithproxy: {state: 'ready', detail: 'Connected', checkedAtUnixMs: 42},
    });
    expect(fetcher).toHaveBeenCalledWith('/ws001/smithproxy-gui/healthz', expect.objectContaining({
      cache: 'no-store', credentials: 'same-origin', redirect: 'error',
    }));
  });

  it('resolves a DNS name through the mounted GUI API', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      source: 'gui-core', name: 'example.test', state: 'resolved', addresses: ['192.0.2.10'],
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.resolveDnsName('example.test')).resolves.toEqual({
      source: 'gui-core', name: 'example.test', state: 'resolved', addresses: ['192.0.2.10'],
    });
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/tools/dns/resolve?name=example.test',
      expect.objectContaining({credentials: 'same-origin'}),
    );
  });

  it('rejects inconsistent DNS lookup responses', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      source: 'gui-core', name: 'example.test', state: 'not-found', addresses: ['192.0.2.10'],
    }));
    await expect(client.resolveDnsName('example.test')).rejects.toThrow('Inconsistent DNS lookup');

    const mismatched = new SystemClient('/api/v1', '/', async () => jsonResponse({
      source: 'gui-core', name: 'other.test', state: 'resolved', addresses: ['192.0.2.10'],
    }));
    await expect(mismatched.resolveDnsName('example.test')).rejects.toThrow('does not match');
  });

  it('loads and maps capabilities', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      service: 'smithproxy-gui', api_version: 'v1', base_path: '/', smithproxy_state: 'unconfigured',
      config_transaction_state: 'not-advertised',
      features: {
        config_read: false, config_write: false, config_save: false, structural_drafts: false,
        primitive_structural_drafts: false,
        named_structural_drafts: false,
        named_renames: false,
        policy_structural_drafts: false,
        content_rule_structural_drafts: false,
        signature_structural_drafts: false,
        drafts: false, draft_preflight: false,
        jobs: false, events: true, alerts: true, audit: true,
        smithproxy_events: false,
        metrics: true, session_activity: true, tls_monitoring: true, neighbor_monitoring: true,
        interface_monitoring: true, console: true,
      },
    }));
    const client = new SystemClient('/api/v1', '/', fetcher);

    await expect(client.capabilities()).resolves.toMatchObject({
      apiVersion: 'v1', smithproxyState: 'unconfigured', transactionState: 'not-advertised',
      features: {configWrite: false, configSave: false, structuralDrafts: false, primitiveStructuralDrafts: false,
        optionalGroupMaterialization: false,
        namedStructuralDrafts: false,
        namedRenames: false,
        policyStructuralDrafts: false,
        contentRuleStructuralDrafts: false,
        signatureStructuralDrafts: false,
        drafts: false, draftPreflight: false, events: true,
        alerts: true, audit: true, smithproxyEvents: false, metrics: true, console: true},
    });
  });

  it('rejects inconsistent privileged capability combinations', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      service: 'smithproxy-gui', api_version: 'v1', base_path: '/', smithproxy_state: 'ready',
      features: {
        config_read: false, config_write: false, structural_drafts: false,
        drafts: true, draft_preflight: true,
        jobs: false, events: true, alerts: true, audit: true, smithproxy_events: false,
        metrics: true, session_activity: true, tls_monitoring: true, neighbor_monitoring: true,
        interface_monitoring: true,
      },
    }));
    await expect(client.capabilities()).rejects.toThrow('Inconsistent privileged capabilities');
  });

  it('rejects incoherent transaction, event, version, and mount capabilities', async () => {
    const capabilities = (overrides: Record<string, unknown> = {}) => ({
      service: 'smithproxy-gui', api_version: 'v1', base_path: '/', smithproxy_state: 'ready',
      config_transaction_state: 'ready',
      features: {
        config_read: true, config_write: true, structural_drafts: true,
        optional_group_materialization: true,
        primitive_structural_drafts: true,
        named_structural_drafts: true,
        named_renames: true,
        policy_structural_drafts: true,
        content_rule_structural_drafts: true,
        signature_structural_drafts: true,
        drafts: true, draft_preflight: true,
        jobs: true, events: true, alerts: true, audit: true, smithproxy_events: false,
        metrics: true, session_activity: true, tls_monitoring: true, neighbor_monitoring: true,
        interface_monitoring: true,
      },
      ...overrides,
    });
    const client = (payload: unknown, basePath = '/') =>
      new SystemClient('/api/v1', basePath, async () => jsonResponse(payload));

    await expect(client(capabilities()).capabilities()).resolves.toMatchObject({
      transactionState: 'ready', features: {
        configWrite: true, optionalGroupMaterialization: true,
        structuralDrafts: true, primitiveStructuralDrafts: true,
        namedStructuralDrafts: true,
        namedRenames: true,
        policyStructuralDrafts: true,
        contentRuleStructuralDrafts: true,
        signatureStructuralDrafts: true,
      },
    });
    await expect(client(capabilities({features: {
      ...capabilities().features,
      structural_collections: ['auth_profiles', 'tls_ca'],
    }})).capabilities()).resolves.toMatchObject({features: {
      structuralCollections: ['auth_profiles', 'tls_ca'],
    }});
    await expect(client(capabilities({features: {
      ...capabilities().features,
      structural_collections: ['auth_profiles', 'auth_profiles'],
    }})).capabilities()).rejects.toThrow('Invalid structural collection capabilities');
    await expect(client(capabilities({features: {
      ...capabilities().features, draft_preflight: false,
    }})).capabilities()).rejects.toThrow('Inconsistent privileged capabilities');
    await expect(client(capabilities({features: {
      ...capabilities().features, config_write: false, structural_drafts: true,
    }})).capabilities()).rejects.toThrow('Inconsistent privileged capabilities');
    await expect(client(capabilities({config_transaction_state: 'review-required'}))
      .capabilities()).rejects.toThrow('Inconsistent privileged capabilities');
    await expect(client(capabilities({features: {
      ...capabilities().features, events: false, smithproxy_events: true,
    }})).capabilities()).rejects.toThrow('Inconsistent event capabilities');
    await expect(client(capabilities({api_version: 'v2'})).capabilities())
      .rejects.toThrow('Invalid capabilities response');
    await expect(client(capabilities({base_path: '/workspace/'})).capabilities())
      .rejects.toThrow('canonical');
    await expect(client(capabilities({base_path: '/other'}), '/expected').capabilities())
      .rejects.toThrow('does not match');
  });

  it('rejects an unknown transaction capability state', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      service: 'smithproxy-gui', api_version: 'v1', base_path: '/', smithproxy_state: 'ready',
      config_transaction_state: 'optimistic',
      features: {
        config_read: false, config_write: false, structural_drafts: false,
        drafts: false, draft_preflight: false,
        jobs: false, events: true, alerts: true, audit: true, smithproxy_events: false,
        metrics: true, session_activity: true, tls_monitoring: true, neighbor_monitoring: true,
        interface_monitoring: true,
      },
    }));
    await expect(client.capabilities()).rejects.toThrow('Invalid transaction capability state');
  });

  it('loads and validates the trusted gateway session', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      mode: 'gateway', authenticated: true, administrator: null,
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.authSession()).resolves.toEqual({
      mode: 'gateway', authenticated: true, administrator: null,
    });
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/auth/session', expect.objectContaining({redirect: 'error'}),
    );
  });

  it('rejects contradictory or malformed gateway sessions', async () => {
    const client = new SystemClient('/api/v1', '/', async () =>
      jsonResponse({mode: 'standalone', authenticated: true, administrator: null}));
    await expect(client.authSession()).rejects.toThrow('Invalid gateway session response');

    const malformed = new SystemClient('/api/v1', '/', async () =>
      jsonResponse({mode: 'proxy', authenticated: false}));
    await expect(malformed.authSession()).rejects.toThrow('Invalid gateway session response');
  });

  it('creates and revokes a persistent standalone administrator session', async () => {
    const fetcher = vi.fn(async (input: URL | RequestInfo) => String(input).endsWith('/auth/login')
      ? jsonResponse({administrator: 'security-admin'})
      : jsonResponse({state: 'logged-out'}));
    const client = new SystemClient('/api/v1', '/', fetcher);
    await expect(client.loginAdministrator('security-admin', 'short-pam'))
      .resolves.toEqual({status: 'authenticated', administrator: 'security-admin'});
    await expect(client.loginAdministrator('security-admin', 'x'.repeat(257)))
      .rejects.toThrow('Invalid administrator credentials.');
    await expect(client.logoutAdministrator()).resolves.toBeUndefined();
    expect(fetcher).toHaveBeenNthCalledWith(1, '/api/v1/auth/login', expect.objectContaining({
      method: 'POST', body: JSON.stringify({
        administrator: 'security-admin', password: 'short-pam',
      }), credentials: 'same-origin',
    }));
    expect(fetcher).toHaveBeenNthCalledWith(2, '/api/v1/auth/logout', expect.objectContaining({
      method: 'POST', credentials: 'same-origin',
    }));
  });

  it('completes the required initial-password login flow', async () => {
    const fetcher = vi.fn()
      .mockResolvedValueOnce(jsonResponse({
        error: {code: 'auth.password_change_required'},
      }, 409))
      .mockResolvedValueOnce(jsonResponse({administrator: 'admin'}));
    const client = new SystemClient('/api/v1', '/', fetcher);

    await expect(client.loginAdministrator('admin', ''))
      .resolves.toEqual({status: 'password-change-required'});
    await expect(client.loginAdministrator('admin', '', {
      password: 'first-password', confirmation: 'first-password',
    })).resolves.toEqual({status: 'authenticated', administrator: 'admin'});
    expect(fetcher).toHaveBeenNthCalledWith(2, '/api/v1/auth/login', expect.objectContaining({
      method: 'POST', body: JSON.stringify({
        administrator: 'admin', password: '',
        newPassword: 'first-password', confirmPassword: 'first-password',
      }),
    }));
  });

  it('manages Core-owned administrators with optimistic preconditions', async () => {
    const revision = 'r'.repeat(32);
    const contentHash = `sha256:${'a'.repeat(64)}`;
    const responses = [
      {
        state: 'ready', revision, content_hash: contentHash, restart_required: false,
        administrators: [
          {name: 'security-admin', enabled: true, password_authentication: true,
            authorized_keys: ['ssh-ed25519 AAAA test@host']},
          {name: 'disabled-admin', enabled: false, password_authentication: false,
            authorized_keys: ['ssh-ed25519 BBBB backup@host']},
        ],
      },
      {state: 'created', administrator: 'operations-admin', revision,
        content_hash: contentHash, changed: true, restart_required: false},
      {state: 'password_changed', administrator: 'operations-admin', revision,
        content_hash: contentHash, changed: true, restart_required: false},
      {state: 'enabled_changed', administrator: 'operations-admin', revision,
        content_hash: contentHash, changed: true, restart_required: false},
      {state: 'authorized_keys_changed', administrator: 'operations-admin', revision,
        content_hash: contentHash, changed: true, restart_required: false},
      {state: 'password_authentication_changed', administrator: 'operations-admin', revision,
        content_hash: contentHash, changed: true, restart_required: false},
      {state: 'removed', administrator: 'operations-admin', revision,
        content_hash: contentHash, changed: true, restart_required: false},
    ];
    const fetcher = vi.fn(async () => jsonResponse(responses.shift()));
    const client = new SystemClient('/api/v1', '/', fetcher);

    await expect(client.administratorInventory()).resolves.toMatchObject({
      revision, contentHash,
      administrators: [
        {name: 'security-admin', enabled: true, passwordAuthentication: true,
          authorizedKeys: ['ssh-ed25519 AAAA test@host']},
        {name: 'disabled-admin', enabled: false, passwordAuthentication: false,
          authorizedKeys: ['ssh-ed25519 BBBB backup@host']},
      ],
    });
    await expect(client.createAdministrator(
      'operations-admin', 'new secure password', revision, contentHash,
    )).resolves.toMatchObject({state: 'created', administrator: 'operations-admin'});
    await expect(client.changeAdministratorPassword(
      'operations-admin', 'rotated secure password', revision, contentHash,
    )).resolves.toMatchObject({state: 'password_changed'});
    await expect(client.setAdministratorEnabled(
      'operations-admin', false, revision, contentHash,
    )).resolves.toMatchObject({state: 'enabled_changed'});
    await expect(client.setAdministratorAuthorizedKeys(
      'operations-admin', ['ssh-ed25519 CCCC operations@host'], revision, contentHash,
    )).resolves.toMatchObject({state: 'authorized_keys_changed'});
    await expect(client.setAdministratorPasswordAuthentication(
      'operations-admin', false, revision, contentHash,
    )).resolves.toMatchObject({state: 'password_authentication_changed'});
    await expect(client.removeAdministrator(
      'operations-admin', revision, contentHash,
    )).resolves.toMatchObject({state: 'removed'});
    expect(fetcher).toHaveBeenNthCalledWith(
      1, '/api/v1/admin/administrators', expect.objectContaining({credentials: 'same-origin'}));
    for (let index = 2; index <= 7; index += 1) {
      expect(fetcher).toHaveBeenNthCalledWith(
        index, expect.stringContaining('/api/v1/admin/administrators/'),
        expect.objectContaining({
          method: 'POST', credentials: 'same-origin',
          headers: expect.objectContaining({
            'X-Smithproxy-Expected-Revision': revision,
            'X-Smithproxy-Archive-SHA256': contentHash,
          }),
        }));
    }
  });

  it('loads and validates the monitoring snapshot', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      service: 'smithproxy-gui', uptime_ms: 1234,
      smithproxy: {
        configured: true, state: 'ready', detail: 'Connected', checked_at_unix_ms: 100,
        last_success_at_unix_ms: 100, latency_ms: 7, total_probes: 2, consecutive_failures: 0,
        availability_window: {samples: 2, successful: 1},
        history: [
          {state: 'unreachable', checked_at_unix_ms: 90, latency_ms: 2500},
          {state: 'ready', checked_at_unix_ms: 100, latency_ms: 7},
        ],
      },
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.status()).resolves.toMatchObject({
      uptimeMs: 1234,
      smithproxy: {latencyMs: 7, totalProbes: 2, availabilityWindow: {samples: 2, successful: 1}},
    });
    expect(fetcher).toHaveBeenCalledWith('/ws001/smithproxy-gui/api/v1/status', expect.anything());
  });

  it('rejects future-dated monitoring and operational snapshots', async () => {
    const future = Date.now() + 6 * 60 * 1000;
    const client = (payload: unknown) => new SystemClient(
      '/api/v1', '/', async () => jsonResponse(payload),
    );
    const checks: Array<() => Promise<unknown>> = [
      () => client({status: 'ok', smithproxy: {
        state: 'ready', detail: 'Connected', checked_at_unix_ms: future,
      }}).health(),
      () => client({service: 'smithproxy-gui', uptime_ms: 1, smithproxy: {
        configured: true, state: 'ready', detail: 'Connected', checked_at_unix_ms: future,
        last_success_at_unix_ms: future, latency_ms: 1, total_probes: 1,
        consecutive_failures: 0, availability_window: {samples: 1, successful: 1},
        history: [{state: 'ready', checked_at_unix_ms: future, latency_ms: 1}],
      }}).status(),
      () => client({state: 'ready', detail: 'Current', checked_at_unix_ms: future,
        last_success_at_unix_ms: future,
        totals: {workers: 0, sessions_total: 0, sessions_active: 0, bytes_up: 0, bytes_down: 0},
        listeners: [], history: [{state: 'ready', checked_at_unix_ms: future,
          sessions_active: 0, bytes_up: 0, bytes_down: 0}],
      }).metricsSummary(),
      () => client({state: 'ready', detail: 'Current', checked_at_unix_ms: future,
        last_success_at_unix_ms: future, total: 0, speed_up: 0, speed_down: 0, protocols: [],
      }).sessionActivity(),
      () => client({state: 'ready', detail: 'Current', checked_at_unix_ms: future,
        last_success_at_unix_ms: future, size: 0, capacity: 0,
      }).tlsCacheSummary(),
      () => client({state: 'ready', detail: 'Current', checked_at_unix_ms: future,
        last_success_at_unix_ms: future, hosts_total: 0, active_today: 0, active_week: 0,
        tagged_hosts: 0, observations: 0, bytes_up: 0, bytes_down: 0,
      }).neighborSummary(),
      () => client({state: 'ready', detail: 'Current', checked_at_unix_ms: future,
        last_success_at_unix_ms: future, generation: 1, synchronization_running: true,
        synchronization_attempts: 1, synchronization_successes: 1, synchronization_errors: 0,
        event_datagrams: 1, changed_event_datagrams: 1, interfaces: 1, addresses: 1,
        ipv4_addresses: 1, ipv6_addresses: 0, last_error_code: null,
      }).interfaceSummary(),
      () => client({source: 'gui-core', smithproxy_events_available: false, events: [{
        id: 'event-1', source_revision: 1, occurred_at_unix_ms: future,
        category: 'control-plane', code: 'control-plane.ready', severity: 'info',
        source: 'gui-core', message: 'Smithproxy management connection is available',
      }]}).recentEvents(),
      () => client({source: 'gui-core', generated_at_unix_ms: future, alerts: []}).activeAlerts(),
      () => client({source: 'gui-core', actor_available: false, entries: [{
        id: 'audit-1', occurred_at_unix_ms: future, request_id: 'abc-1',
        operation: 'api.mutation', outcome: 'rejected', authentication: 'none', actor: null,
        target_count: 0, targets: [], targets_truncated: false,
      }]}).recentAudit(),
      () => client({source: 'gui-core', generated_at_unix_ms: future, owner_available: false,
        jobs: []}).jobs(),
    ];

    for (const check of checks) await expect(check()).rejects.toThrow();
  });

  it('rejects incoherent collector and event timelines', async () => {
    const tlsClient = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'unavailable', detail: 'Stale', checked_at_unix_ms: 100,
      last_success_at_unix_ms: 101, size: 1, capacity: 2,
    }));
    await expect(tlsClient.tlsCacheSummary()).rejects.toThrow('Invalid TLS cache response');

    const statusClient = new SystemClient('/api/v1', '/', async () => jsonResponse({
      service: 'smithproxy-gui', uptime_ms: 1, smithproxy: {
        configured: true, state: 'ready', detail: 'Connected', checked_at_unix_ms: 101,
        last_success_at_unix_ms: 101, latency_ms: 1, total_probes: 1,
        consecutive_failures: 0, availability_window: {samples: 1, successful: 1},
        history: [{state: 'ready', checked_at_unix_ms: 100, latency_ms: 1}],
      },
    }));
    await expect(statusClient.status()).rejects.toThrow('Inconsistent Smithproxy status timeline');

    const metricsClient = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 101,
      last_success_at_unix_ms: 101,
      totals: {workers: 0, sessions_total: 0, sessions_active: 0, bytes_up: 0, bytes_down: 0},
      listeners: [], history: [{state: 'ready', checked_at_unix_ms: 100,
        sessions_active: 0, bytes_up: 0, bytes_down: 0}],
    }));
    await expect(metricsClient.metricsSummary()).rejects.toThrow(
      'Inconsistent runtime metrics timeline',
    );

    const eventClient = new SystemClient('/api/v1', '/', async () => jsonResponse({
      source: 'gui-core', smithproxy_events_available: false, events: [{
        id: 'event-2', source_revision: 2, occurred_at_unix_ms: 100,
        category: 'control-plane', code: 'control-plane.ready', severity: 'info',
        source: 'gui-core', message: 'Smithproxy management connection is available',
      }, {
        id: 'event-1', source_revision: 1, occurred_at_unix_ms: 101,
        category: 'control-plane', code: 'control-plane.unreachable', severity: 'error',
        source: 'gui-core', message: 'Smithproxy management connection became unreachable',
      }],
    }));
    await expect(eventClient.recentEvents()).rejects.toThrow('Invalid operational event entry');
  });

  it('loads bounded structured operational alerts', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      source: 'gui-core', generated_at_unix_ms: 100,
      alerts: [{
        id: 'session-activity-stale', severity: 'warning', title: 'Session activity is degraded',
        detail: 'The last successful sample is older than the expected collection window.',
      }],
    }));
    const client = new SystemClient('/api/v1', '/', fetcher);
    await expect(client.activeAlerts()).resolves.toMatchObject({
      generatedAtUnixMs: 100, alerts: [{id: 'session-activity-stale', severity: 'warning'}],
    });
  });

  it('rejects alert text with control characters', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      source: 'gui-core', generated_at_unix_ms: 100,
      alerts: [{id: 'bad', severity: 'critical', title: 'Bad\nalert', detail: 'Rejected'}],
    }));
    await expect(client.activeAlerts()).rejects.toThrow('Invalid operational alert entry');
  });

  it('rejects duplicate operational alert identifiers', async () => {
    const alert = {id: 'duplicate', severity: 'warning', title: 'Repeated', detail: 'Repeated alert'};
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      source: 'gui-core', generated_at_unix_ms: 100, alerts: [alert, alert],
    }));
    await expect(client.activeAlerts()).rejects.toThrow('Duplicate operational alert identifier');
  });

  it('rejects inconsistent monitoring counters', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      service: 'smithproxy-gui', uptime_ms: 1,
      smithproxy: {
        configured: true, state: 'ready', detail: 'Connected', checked_at_unix_ms: 1,
        last_success_at_unix_ms: 1, latency_ms: 1, total_probes: 1, consecutive_failures: 0,
        availability_window: {samples: 2, successful: 2}, history: [],
      },
    }));
    await expect(client.status()).rejects.toThrow('Inconsistent Smithproxy status counters');
  });

  it('rejects unordered probe history and inconsistent availability', async () => {
    const snapshot = {
      service: 'smithproxy-gui', uptime_ms: 1,
      smithproxy: {
        configured: true, state: 'ready', detail: 'Connected', checked_at_unix_ms: 100,
        last_success_at_unix_ms: 100, latency_ms: 1, total_probes: 2, consecutive_failures: 0,
        availability_window: {samples: 2, successful: 1},
        history: [
          {state: 'ready', checked_at_unix_ms: 100, latency_ms: 1},
          {state: 'unreachable', checked_at_unix_ms: 90, latency_ms: null},
        ],
      },
    };
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse(snapshot));
    await expect(client.status()).rejects.toThrow('Invalid Smithproxy management-check history');

    snapshot.smithproxy.history[0]!.checked_at_unix_ms = 90;
    snapshot.smithproxy.history[1]!.checked_at_unix_ms = 100;
    snapshot.smithproxy.availability_window.successful = 2;
    await expect(client.status()).rejects.toThrow('Inconsistent Smithproxy status counters');
  });

  it('ignores malformed optional day history without losing live metrics', async () => {
    const row = [300000, 2, 42, 84, true];
    const load = (day: unknown) => new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 300000, last_success_at_unix_ms: 300000,
      totals: {workers: 1, sessions_total: 2, sessions_active: 2, bytes_up: 42, bytes_down: 84},
      listeners: [], history: [], day,
    })).metricsSummary();
    for (const invalid of [[row, row], [row, [900000000, 1, 1, 1, false]], [null], [[1, -1, 1, 2, false]]]) {
      expect(await load(invalid)).toMatchObject({totals: {sessionsActive: 2}, day: []});
    }
    expect((await load([row, [900000, 3, 43, 85, false]])).day).toMatchObject([
      {sessionsActive: 2}, {state: 'unavailable'}, {sessionsActive: 3, breakBefore: true},
    ]);
  });

  it('loads and validates aggregated runtime metrics', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 100, last_success_at_unix_ms: 100,
      totals: {workers: 3, sessions_total: 19, sessions_active: 4, bytes_up: 1536, bytes_down: 2304},
      history: [
        {state: 'ready', checked_at_unix_ms: 90, sessions_active: 2, bytes_up: 1000, bytes_down: 1500},
        {state: 'ready', checked_at_unix_ms: 100, sessions_active: 4, bytes_up: 1536, bytes_down: 2304},
      ],
      listeners: [
        {name: 'tcp', workers: 2, sessions_total: 12, sessions_active: 3, bytes_up: 1024, bytes_down: 2048},
        {name: 'tls', workers: 1, sessions_total: 7, sessions_active: 1, bytes_up: 512, bytes_down: 256},
      ],
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.metricsSummary()).resolves.toMatchObject({
      state: 'ready', totals: {sessionsActive: 4, bytesDown: 2304},
      listeners: [{name: 'tcp', sessionsTotal: 12}, {name: 'tls', sessionsTotal: 7}],
      history: [{sessionsActive: 2}, {sessionsActive: 4}],
    });
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/metrics/summary', expect.anything(),
    );
  });

  it('rejects duplicate listeners and unsafe runtime counters', async () => {
    const response = {
      state: 'ready', detail: 'Current', checked_at_unix_ms: 100, last_success_at_unix_ms: 100,
      totals: {workers: 2, sessions_total: 2, sessions_active: 1, bytes_up: 0, bytes_down: 0},
      history: [],
      listeners: [
        {name: 'tcp', workers: 1, sessions_total: 1, sessions_active: 1, bytes_up: 0, bytes_down: 0},
        {name: 'tcp', workers: 1, sessions_total: 1, sessions_active: 0, bytes_up: 0, bytes_down: 0},
      ],
    };
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse(response));
    await expect(client.metricsSummary()).rejects.toThrow('Invalid Smithproxy listener metrics');
    response.listeners[1]!.name = 'tls';
    response.listeners[1]!.bytes_up = Number.MAX_SAFE_INTEGER + 1;
    await expect(client.metricsSummary()).rejects.toThrow('Invalid Smithproxy runtime counters');
  });

  it('rejects unordered runtime history', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 100, last_success_at_unix_ms: 100,
      totals: {workers: 1, sessions_total: 1, sessions_active: 1, bytes_up: 1, bytes_down: 1},
      listeners: [],
      history: [
        {state: 'ready', checked_at_unix_ms: 100, sessions_active: 1, bytes_up: 1, bytes_down: 1},
        {state: 'ready', checked_at_unix_ms: 99, sessions_active: 1, bytes_up: 1, bytes_down: 1},
      ],
    }));
    await expect(client.metricsSummary()).rejects.toThrow('Invalid runtime metrics history');
  });

  it('loads and validates privacy-preserving session activity', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 100, last_success_at_unix_ms: 100,
      total: 3, speed_up: 12, speed_down: 34,
      protocols: [
        {protocol: 'tcp', sessions: 2, speed_up: 10, speed_down: 30, bytes_up: 100, bytes_down: 300},
        {protocol: 'tls', sessions: 1, speed_up: 2, speed_down: 4, bytes_up: 20, bytes_down: 40},
      ],
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.sessionActivity()).resolves.toMatchObject({
      total: 3,
      speedDown: 34,
      protocols: [
        {protocol: 'tcp', sessions: 2, speedUp: 10, speedDown: 30, bytesUp: 100, bytesDown: 300},
        {protocol: 'tls', sessions: 1, speedUp: 2, speedDown: 4, bytesUp: 20, bytesDown: 40},
      ],
    });
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/sessions/activity', expect.anything(),
    );
  });

  it('loads bounded active and recently closed session rows', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 100, last_success_at_unix_ms: 100,
      closed_retention_seconds: 300,
      entries: [
        {id: 'session-1', source_address: '192.0.2.10', source_port: '51342',
         destination_address: '198.51.100.20', destination_port: '443', protocol: 'tls', policy: 'Policy 1',
         sift_classifications: ['HTTPS'], lored_classifications: ['Web browsing'], lored_status: 'classified',
         speed_up: 12, speed_down: 34, bytes_up: 120, bytes_down: 340, active: true,
         first_seen_at_unix_ms: 80, last_seen_at_unix_ms: 100, closed_at_unix_ms: null},
        {id: 'session-2', source_address: '192.0.2.11', source_port: '49000',
         destination_address: '203.0.113.53', destination_port: '53', protocol: 'udp', policy: 'DNS',
         speed_up: 0, speed_down: 0, bytes_up: 20, bytes_down: 40, active: false,
         first_seen_at_unix_ms: 40, last_seen_at_unix_ms: 80, closed_at_unix_ms: 90},
      ],
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.sessions()).resolves.toMatchObject({
      closedRetentionSeconds: 300,
      entries: [
        {id: 'session-1', sourceAddress: '192.0.2.10', destinationPort: '443', active: true,
         siftClassifications: ['HTTPS'], loredClassifications: ['Web browsing'], loredStatus: 'classified'},
        {id: 'session-2', protocol: 'udp', policy: 'DNS', active: false, closedAtUnixMs: 90},
      ],
    });
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/sessions', expect.anything(),
    );
  });

  it('rejects incoherent live session lifecycle metadata', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 100, last_success_at_unix_ms: 100,
      closed_retention_seconds: 300,
      entries: [{id: 'session-1', source_address: '192.0.2.10', source_port: '51342',
        destination_address: '198.51.100.20', destination_port: '443', protocol: 'tls', policy: 'Policy 1',
        speed_up: 0, speed_down: 0, bytes_up: 0, bytes_down: 0, active: true,
        first_seen_at_unix_ms: 80, last_seen_at_unix_ms: 100, closed_at_unix_ms: 90}],
    }));
    await expect(client.sessions()).rejects.toThrow('Invalid live session entry');
  });

  it('rejects unbounded live session classifications', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 100, last_success_at_unix_ms: 100,
      closed_retention_seconds: 300,
      entries: [{id: 'session-1', source_address: '192.0.2.10', source_port: '51342',
        destination_address: '198.51.100.20', destination_port: '443', protocol: 'tls', policy: 'Policy 1',
        sift_classifications: Array.from({length: 17}, (_, index) => `class-${index}`),
        lored_classifications: [], lored_status: 'classified',
        speed_up: 0, speed_down: 0, bytes_up: 0, bytes_down: 0, active: true,
        first_seen_at_unix_ms: 80, last_seen_at_unix_ms: 100, closed_at_unix_ms: null}],
    }));
    await expect(client.sessions()).rejects.toThrow('Invalid live session entry');
  });

  it('loads and validates aggregate TLS cache metrics', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 100,
      last_success_at_unix_ms: 100, size: 42, capacity: 1000,
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.tlsCacheSummary()).resolves.toMatchObject({size: 42, capacity: 1000});
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/tls/cache/summary', expect.anything(),
    );
  });

  it('rejects inconsistent TLS cache counters', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', detail: 'Invalid', checked_at_unix_ms: 1,
      last_success_at_unix_ms: 1, size: 2, capacity: 1,
    }));
    await expect(client.tlsCacheSummary()).rejects.toThrow('Invalid TLS cache response');
  });

  it('loads and validates neighborhood inventory and aggregates', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 100,
      last_success_at_unix_ms: 100, hosts_total: 8, active_today: 3,
      active_week: 6, tagged_hosts: 4, observations: 20, bytes_up: 1000, bytes_down: 2000,
      entries: [{hostname: 'workstation.example', tags: 'office', last_seen_unix_seconds: 10,
        samples: [{relative_days: 0, observations: 3, bytes_up: 100, bytes_down: 200,
          labels: ['tls', 'browser']}]}],
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.neighborSummary()).resolves.toMatchObject({
      hostsTotal: 8, activeToday: 3, activeWeek: 6, observations: 20,
      entries: [{hostname: 'workstation.example', tags: 'office'}],
    });
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/network/neighbors/summary', expect.anything(),
    );
  });

  it('loads and validates interface synchronization and inventory data', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 100,
      last_success_at_unix_ms: 100, generation: 42, snapshot_valid: true, roles_valid: true,
      route_generation: 8, role_generation: 3,
      route_changed_at: '2026-11-12T10:00:00Z', role_changed_at: '2026-11-12T10:00:01Z',
      synchronization_running: true,
      synchronization_attempts: 3, synchronization_successes: 3, synchronization_errors: 0,
      event_datagrams: 15, changed_event_datagrams: 4, interfaces: 3, addresses: 5,
      ipv4_addresses: 3, ipv6_addresses: 2,
      inventory: [
        {index: 1, name: 'lo', role: 'Local', flags: 73, uplink: false, addresses: [
          {family: 'IPv4', address: '127.0.0.1', prefix_length: 8, scope: 254, flags: 128},
          {family: 'IPv6', address: '::1', prefix_length: 128, scope: 254, flags: 128},
        ]},
        {index: 2, name: 'lan0', role: 'Inside', flags: 69699, uplink: false, addresses: [
          {family: 'IPv4', address: '192.0.2.10', prefix_length: 24, scope: 0, flags: 128},
        ]},
        {index: 3, name: 'wan0', role: 'Outside', flags: 69699, uplink: true, addresses: [
          {family: 'IPv4', address: '198.51.100.2', prefix_length: 24, scope: 0, flags: 128},
          {family: 'IPv6', address: '2001:db8::2', prefix_length: 64, scope: 0, flags: 0},
        ]},
      ],
      last_error_code: null, last_error_detail: null,
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.interfaceSummary()).resolves.toMatchObject({
      state: 'ready', generation: 42, interfaces: 3, addresses: 5,
    });
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/network/interfaces/summary', expect.anything(),
    );
  });

  it('accepts an explicitly unavailable interface capability without fabricating a sample', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'not-advertised', detail: 'Capability not advertised',
      checked_at_unix_ms: 100, last_success_at_unix_ms: null,
      generation: 0, snapshot_valid: false, roles_valid: false,
      route_generation: 0, role_generation: 0, route_changed_at: null, role_changed_at: null,
      synchronization_running: false,
      synchronization_attempts: 0, synchronization_successes: 0, synchronization_errors: 0,
      event_datagrams: 0, changed_event_datagrams: 0, interfaces: 0, addresses: 0,
      ipv4_addresses: 0, ipv6_addresses: 0, inventory: [],
      last_error_code: null, last_error_detail: null,
    }));

    await expect(client.interfaceSummary()).resolves.toMatchObject({
      state: 'not-advertised', lastSuccessAtUnixMs: null, interfaces: 0, inventory: [],
    });
  });

  it('loads bounded operational events', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      source: 'gui-core', smithproxy_events_available: false,
      events: [{
        id: '4-100', source_revision: 4, occurred_at_unix_ms: 100,
        category: 'control-plane', code: 'control-plane.unreachable',
        severity: 'error', source: 'gui-core',
        message: 'Smithproxy management connection became unreachable',
      }, {
        id: 'event-5', source_revision: 5, occurred_at_unix_ms: 101,
        category: 'backend-job', code: 'config-refresh.failed',
        severity: 'warning', source: 'gui-core',
        message: 'Configuration refresh did not converge',
      }],
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.recentEvents()).resolves.toMatchObject({
      smithproxyEventsAvailable: false,
      events: [
        {id: '4-100', category: 'control-plane', code: 'control-plane.unreachable',
          severity: 'error', occurredAtUnixMs: 100},
        {id: 'event-5', category: 'backend-job', code: 'config-refresh.failed',
          severity: 'warning', occurredAtUnixMs: 101},
      ],
    });
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/events/recent', expect.anything(),
    );
  });

  it('rejects unsafe operational event text', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      source: 'gui-core', smithproxy_events_available: false,
      events: [{
        id: 'event', source_revision: 1, occurred_at_unix_ms: 1,
        category: 'control-plane', code: 'control-plane.ready', severity: 'info', source: 'gui-core',
        message: 'unsafe\nmessage',
      }],
    }));
    await expect(client.recentEvents()).rejects.toThrow('Invalid operational event entry');
  });

  it('loads bounded and redacted management audit records', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      source: 'gui-core', actor_available: false,
      entries: [{
        id: 'audit-3', occurred_at_unix_ms: 100, request_id: 'abc123-9',
        operation: 'config.draft.upsert', outcome: 'succeeded', authentication: 'gateway', actor: null,
        target_count: 2, targets: ['policy.[0].action', 'settings.enabled'], targets_truncated: false,
      }, {
        id: 'audit-4', occurred_at_unix_ms: 101, request_id: 'abc123-10',
        operation: 'config.draft.commit', outcome: 'succeeded', authentication: 'gateway', actor: null,
        target_count: 3, targets: [], targets_truncated: true,
      }],
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.recentAudit()).resolves.toMatchObject({
      actorAvailable: false,
      entries: [
        {id: 'audit-3', requestId: 'abc123-9', targetCount: 2},
        {id: 'audit-4', operation: 'config.draft.commit', targetCount: 3, targetsTruncated: true},
      ],
    });
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/audit/recent', expect.anything(),
    );
  });

  it('rejects management audit records that claim incomplete targets without a marker', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      source: 'gui-core', actor_available: false,
      entries: [{
        id: 'audit-1', occurred_at_unix_ms: 1, request_id: 'abc-1',
        operation: 'config.draft.clear', outcome: 'rejected', authentication: 'none', actor: null,
        target_count: 1, targets: [], targets_truncated: false,
      }],
    }));
    await expect(client.recentAudit()).rejects.toThrow('Invalid management audit entry');
  });

  it('loads bounded backend jobs below the workspace API prefix', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      source: 'gui-core', generated_at_unix_ms: 200, owner_available: false,
      jobs: [{
        id: 'job-01234567-89ab-4def-8123-456789abcdef', type: 'config-refresh',
        state: 'running', phase: 'waiting-for-revision', progress_percent: 75,
        cancelable: false, created_at_unix_ms: 100, updated_at_unix_ms: 150,
        deadline_at_unix_ms: 300, owner: null, result: null,
      }],
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.jobs()).resolves.toMatchObject({
      ownerAvailable: false,
      jobs: [{state: 'running', phase: 'waiting-for-revision', progressPercent: 75}],
    });
    expect(fetcher).toHaveBeenCalledWith(
      '/ws001/smithproxy-gui/api/v1/jobs', expect.anything(),
    );
  });

  it('loads one terminal backend job and rejects unsafe identifiers', async () => {
    const id = 'job-01234567-89ab-4def-8123-456789abcdef';
    const fetcher = vi.fn(async () => jsonResponse({
      source: 'gui-core', owner_available: false,
      job: {
        id, type: 'config-refresh', state: 'succeeded', phase: 'synchronized',
        progress_percent: 100, cancelable: false, created_at_unix_ms: 100,
        updated_at_unix_ms: 150, deadline_at_unix_ms: 300, owner: null,
        result: 'Configuration snapshot synchronized',
      },
    }));
    const client = new SystemClient('/api/v1', '/', fetcher);

    await expect(client.job(id)).resolves.toMatchObject({state: 'succeeded', progressPercent: 100});
    await expect(client.job('../audit/recent')).rejects.toThrow('Invalid backend job identifier');
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it('rejects contradictory backend job records', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      source: 'gui-core', generated_at_unix_ms: 200, owner_available: false,
      jobs: [{
        id: 'job-01234567-89ab-4def-8123-456789abcdef', type: 'config-refresh',
        state: 'succeeded', phase: 'synchronized', progress_percent: 75,
        cancelable: false, created_at_unix_ms: 100, updated_at_unix_ms: 150,
        deadline_at_unix_ms: 300, owner: null, result: null,
      }],
    }));
    await expect(client.jobs()).rejects.toThrow('Inconsistent backend job state');
  });

  it('rejects unreviewed backend job phases and result text', async () => {
    const job = {
      id: 'job-01234567-89ab-4def-8123-456789abcdef', type: 'config-refresh',
      state: 'failed', phase: 'timed-out', progress_percent: 100,
      cancelable: false, created_at_unix_ms: 100, updated_at_unix_ms: 150,
      deadline_at_unix_ms: 140, owner: null,
      result: 'Configuration refresh deadline exceeded',
    };
    const response = (override: Record<string, unknown>) => jsonResponse({
      source: 'gui-core', generated_at_unix_ms: 200, owner_available: false,
      jobs: [{...job, ...override}],
    });
    const phaseClient = new SystemClient('/api/v1', '/', async () => response({phase: 'retrying'}));
    const resultClient = new SystemClient('/api/v1', '/', async () => response({result: 'private failure'}));
    const futureClient = new SystemClient('/api/v1', '/', async () => response({
      state: 'cancelled', phase: 'cancelled', result: 'Cancelled',
    }));

    await expect(phaseClient.jobs()).rejects.toThrow('Inconsistent backend job state');
    await expect(resultClient.jobs()).rejects.toThrow('Inconsistent backend job state');
    await expect(futureClient.jobs()).rejects.toThrow('Invalid backend job entry');
  });

  it('rejects backend job updates from the future of their snapshot', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      source: 'gui-core', generated_at_unix_ms: 149, owner_available: false,
      jobs: [{
        id: 'job-01234567-89ab-4def-8123-456789abcdef', type: 'config-refresh',
        state: 'running', phase: 'waiting-for-revision', progress_percent: 75,
        cancelable: false, created_at_unix_ms: 100, updated_at_unix_ms: 150,
        deadline_at_unix_ms: 300, owner: null, result: null,
      }],
    }));
    await expect(client.jobs()).rejects.toThrow('Inconsistent backend job history');
  });

  it('subscribes to workspace-scoped operational event streams', () => {
    const listeners = new Map<string, (event: MessageEvent<string>) => void>();
    const close = vi.fn();
    const eventSourceFactory = vi.fn(() => ({
      addEventListener: (type: string, listener: (event: MessageEvent<string>) => void) => {
        listeners.set(type, listener);
      },
      close,
    }));
    const snapshot = vi.fn();
    const event = vi.fn();
    const invalid = vi.fn();
    const connection = vi.fn();
    const client = new SystemClient(
      '/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui',
      async () => jsonResponse({}), 3000, eventSourceFactory,
    );

    const unsubscribe = client.subscribeEvents({snapshot, event, invalid, connection});
    listeners.get('open')?.({} as MessageEvent<string>);
    listeners.get('snapshot')?.({data: JSON.stringify({
      source: 'gui-core', smithproxy_events_available: false,
      events: [{
        id: '100-ready', source_revision: 1, occurred_at_unix_ms: 100,
        category: 'control-plane', code: 'control-plane.ready', severity: 'info',
        source: 'gui-core', message: 'Smithproxy management connection is available',
      }],
    })} as MessageEvent<string>);
    listeners.get('operational')?.({data: JSON.stringify({
      id: '200-error', source_revision: 2, occurred_at_unix_ms: 200,
      category: 'control-plane', code: 'control-plane.unreachable', severity: 'error',
      source: 'gui-core', message: 'Smithproxy management connection became unreachable',
    })} as MessageEvent<string>);

    expect(eventSourceFactory).toHaveBeenCalledWith('/ws001/smithproxy-gui/api/v1/events');
    expect(snapshot).toHaveBeenCalledWith(expect.objectContaining({
      events: [expect.objectContaining({id: '100-ready'})],
    }));
    expect(event).toHaveBeenCalledWith(expect.objectContaining({id: '200-error'}));
    expect(connection).toHaveBeenCalledWith('open');
    listeners.get('error')?.({} as MessageEvent<string>);
    expect(connection).toHaveBeenLastCalledWith('reconnecting');
    expect(invalid).not.toHaveBeenCalled();
    unsubscribe();
    expect(close).toHaveBeenCalledOnce();
  });

  it('closes an operational event stream after an invalid payload', () => {
    const listeners = new Map<string, (event: MessageEvent<string>) => void>();
    const close = vi.fn();
    const invalid = vi.fn();
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({}), 3000, () => ({
      addEventListener: (type, listener) => listeners.set(type, listener),
      close,
    }));
    client.subscribeEvents({snapshot: vi.fn(), event: vi.fn(), invalid});

    listeners.get('operational')?.({data: '{not-json'} as MessageEvent<string>);

    expect(close).toHaveBeenCalledOnce();
    expect(invalid).toHaveBeenCalledWith(expect.any(Error));
  });

  it('uses a credentialed native EventSource by default', () => {
    const instances: Array<{url: string; options: EventSourceInit; closed: boolean}> = [];
    class FakeEventSource {
      readonly record: {url: string; options: EventSourceInit; closed: boolean};

      constructor(url: string | URL, options: EventSourceInit = {}) {
        this.record = {url: String(url), options, closed: false};
        instances.push(this.record);
      }

      addEventListener(): void {}
      close(): void { this.record.closed = true; }
    }
    vi.stubGlobal('EventSource', FakeEventSource);
    try {
      const client = new SystemClient('/api/v1', '/');
      const unsubscribe = client.subscribeEvents({snapshot: vi.fn(), event: vi.fn(), invalid: vi.fn()});
      expect(instances).toEqual([{
        url: '/api/v1/events', options: {withCredentials: true}, closed: false,
      }]);
      unsubscribe();
      expect(instances[0]?.closed).toBe(true);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('rejects inconsistent neighborhood aggregates', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', detail: 'Invalid', checked_at_unix_ms: 1,
      last_success_at_unix_ms: 1, hosts_total: 1, active_today: 2,
      active_week: 1, tagged_hosts: 0, observations: 0, bytes_up: 0, bytes_down: 0, entries: [],
    }));
    await expect(client.neighborSummary()).rejects.toThrow('Invalid neighborhood response');
  });

  it('rejects inconsistent interface synchronization aggregates', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', detail: 'Invalid', checked_at_unix_ms: 1,
      last_success_at_unix_ms: 1, generation: 1, synchronization_running: true,
      synchronization_attempts: 1, synchronization_successes: 2, synchronization_errors: 0,
      event_datagrams: 1, changed_event_datagrams: 0, interfaces: 1, addresses: 1,
      ipv4_addresses: 1, ipv6_addresses: 0, last_error_code: null,
    }));
    await expect(client.interfaceSummary()).rejects.toThrow('Invalid interface monitoring response');
  });

  it('rejects inconsistent session activity totals', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', detail: 'Current', checked_at_unix_ms: 1, last_success_at_unix_ms: 1,
      total: 2, speed_up: 1, speed_down: 1,
      protocols: [
        {protocol: 'tcp', sessions: 1, speed_up: 1, speed_down: 1, bytes_up: 0, bytes_down: 0},
      ],
    }));
    await expect(client.sessionActivity()).rejects.toThrow('Inconsistent session activity totals');
  });

  it('loads the CFtar inventory without resource contents', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      state: 'ready', content_hash: `sha256:${'a'.repeat(64)}`,
      resources: [{path: 'pki/ca/default/cert.pem', size: 123, executable: false}],
    }));
    const client = new SystemClient('/ws001/smithproxy-gui/api/v1', '/ws001/smithproxy-gui', fetcher);

    await expect(client.archiveInventory()).resolves.toEqual({
      state: 'ready', contentHash: `sha256:${'a'.repeat(64)}`,
      resources: [{path: 'pki/ca/default/cert.pem', size: 123, executable: false}],
    });
    expect(client.archiveDownloadUrl('previous')).toBe(
      '/ws001/smithproxy-gui/api/v1/config/archive/download?version=previous',
    );
  });

  it('validates and restores exact CFtar bytes with explicit preconditions', async () => {
    const hash = `sha256:${'b'.repeat(64)}`;
    const payload = new Uint8Array([0, 1, 2, 255]).buffer;
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const headers = init?.headers as Record<string, string>;
      if (headers['X-Smithproxy-Expected-Revision']) {
        return jsonResponse({
          state: 'restored', revision: 'rev-2', content_hash: hash, restart_required: true,
        });
      }
      return jsonResponse({
        state: 'valid', content_hash: hash, archive_size: 4, payload_size: 2,
        format_version: 1, entries: [{path: 'smithproxy.cfg', size: 2, executable: false}],
      });
    });
    const client = new SystemClient('/api/v1', '/', fetcher);

    await expect(client.validateArchive(payload)).resolves.toMatchObject({
      state: 'valid', contentHash: hash, archiveSize: 4, formatVersion: 1,
    });
    await expect(client.restoreArchive(payload, 'rev-1', hash)).resolves.toEqual({
      state: 'restored', revision: 'rev-2', contentHash: hash, restartRequired: true,
    });
    expect(fetcher).toHaveBeenNthCalledWith(1, '/api/v1/config/archive/validate',
      expect.objectContaining({method: 'POST', body: payload, credentials: 'same-origin'}));
    expect(fetcher).toHaveBeenNthCalledWith(2, '/api/v1/config/archive/restore',
      expect.objectContaining({headers: expect.objectContaining({
        'Content-Type': 'application/octet-stream',
        'X-Smithproxy-GUI-CSRF': '1',
        'X-Smithproxy-Expected-Revision': 'rev-1',
        'X-Smithproxy-Archive-SHA256': hash,
      })}));
  });

  it('rejects malformed CFtar metadata and restore preconditions', async () => {
    const malformed = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', content_hash: `sha256:${'c'.repeat(64)}`,
      resources: [{path: '../secret', size: 1, executable: false}],
    }));
    await expect(malformed.archiveInventory()).rejects.toThrow('resource entry');

    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({}));
    await expect(client.restoreArchive(new ArrayBuffer(1), 'rev\ninjected', `sha256:${'d'.repeat(64)}`))
      .rejects.toThrow('Invalid expected configuration revision');
    await expect(client.restoreArchive(new ArrayBuffer(1), 'rev-1', 'sha256:bad'))
      .rejects.toThrow('content hash');
    expect(() => client.archiveResourceUrl('smithproxy.cfg')).toThrow('resource path');
    expect(client.archiveResourceUrl('gui.cfg')).toBe(
      '/api/v1/config/archive/resource?path=gui.cfg');
    for (const legacyPath of ['messages/notice.txt', 'scripts/task.sh', 'ssh/hostkeys/key']) {
      expect(() => client.archiveResourceUrl(legacyPath)).toThrow('resource path');
    }
    expect(() => client.archiveResourceUrl('pki/ca/default/line\nbreak.pem')).toThrow('resource path');
    expect(() => client.archiveResourceUrl(`pki/${'a'.repeat(1020)}`)).not.toThrow();
    expect(() => client.archiveResourceUrl(`pki/${'a'.repeat(1021)}`)).toThrow('resource path');
  });

  it('enforces the native CFtar path contract on archive responses', async () => {
    const hash = `sha256:${'f'.repeat(64)}`;
    const longResource = `templates/${'a'.repeat(1014)}`;
    const valid = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', content_hash: hash,
      resources: [
        {path: 'gui.cfg', size: 512, executable: false},
        {path: longResource, size: 1, executable: false},
      ],
    }));
    await expect(valid.archiveInventory()).resolves.toMatchObject({
      resources: [{path: 'gui.cfg'}, {path: longResource}],
    });

    for (const path of ['smithproxy.cfg', 'pki/', 'commands/task\nname']) {
      const malformed = new SystemClient('/api/v1', '/', async () => jsonResponse({
        state: 'ready', content_hash: hash,
        resources: [{path, size: 1, executable: false}],
      }));
      await expect(malformed.archiveInventory()).rejects.toThrow('resource entry');
    }
  });

  it('writes and removes managed CFtar resources with archive preconditions', async () => {
    const hash = `sha256:${'e'.repeat(64)}`;
    const fetcher = vi.fn(async () => jsonResponse({
      state: 'written', content_hash: hash, restart_required: true,
    }));
    const client = new SystemClient('/api/v1', '/', fetcher);
    const payload = new TextEncoder().encode('notice').buffer;

    await expect(client.writeArchiveResource(
      'templates/replacement/notice.html', payload, 'rev-1', hash, false,
    )).resolves.toEqual({state: 'written', contentHash: hash, restartRequired: true});
    await expect(client.deleteArchiveResource(
      'templates/replacement/notice.html', 'rev-1', hash,
    )).resolves.toEqual({state: 'written', contentHash: hash, restartRequired: true});
    expect(client.archiveResourceUrl('commands/scripts/collect-debug.sh')).toBe(
      '/api/v1/config/archive/resource?path=commands%2Fscripts%2Fcollect-debug.sh',
    );
    expect(fetcher).toHaveBeenNthCalledWith(1,
      '/api/v1/config/archive/resource/write?path=templates%2Freplacement%2Fnotice.html',
      expect.objectContaining({body: payload, headers: expect.objectContaining({
        'X-Smithproxy-Expected-Revision': 'rev-1',
        'X-Smithproxy-Archive-SHA256': hash,
      })}));
    expect(fetcher).toHaveBeenNthCalledWith(2,
      '/api/v1/config/archive/resource/delete?path=templates%2Freplacement%2Fnotice.html',
      expect.objectContaining({body: expect.any(ArrayBuffer)}));
  });

  it('loads and serializes typed GUI bootstrap configuration without credential values', async () => {
    const fetcher = vi.fn(async () => jsonResponse({
      state: 'ready', schema_version: 6, restart_required: false,
      active_backend: {bind_address: '127.0.0.1', port: 18082, base_path: '/smithproxy-gui'},
      active_runtime: {
        smithproxy_api_credential_configured: true,
        smithproxy_api_credential_loaded: true,
        previous_smithproxy_api_credential_loaded: true,
        browser_gateway_credential_configured: true,
        browser_gateway_credential_loaded: true,
        previous_browser_gateway_credential_loaded: false,
        cli_broker_configured: true,
      },
      backend: {bind_address: '127.0.0.1', port: 18082, base_path: '/smithproxy-gui'},
      frontend: {asset_root: '/usr/share/smithproxy-gui'},
      smithproxy: {
        api_url: 'https://127.0.0.1:55555', ca_cert: '/run/gui/api-ca.pem',
        api_token_file: '/run/credentials/gui.api-token', cli_socket: '/run/smithproxy-cli.sock',
        previous_api_token_file: '/run/credentials/gui.api-token.previous',
        credential_enabled: true, credential_bootstrap_freshness_seconds: 300,
        credential_rotation_seconds: 86400, credential_overlap_seconds: 3600,
      },
      gateway: {
        secret_file: '/run/credentials/gui.gateway',
        previous_secret_file: '/run/credentials/gui.gateway.previous',
        credential_enabled: true, credential_bootstrap_freshness_seconds: 300,
        credential_rotation_seconds: 86400, credential_overlap_seconds: 3600,
      },
    }));
    const client = new SystemClient('/api/v1', '/', fetcher);
    const value = await client.guiConfiguration();
    expect(value).toMatchObject({
      state: 'ready', schemaVersion: 6, restartRequired: false, backend: {port: 18082},
      activeBackend: {port: 18082},
      activeRuntime: {
        smithproxyApiCredentialConfigured: true,
        smithproxyApiCredentialLoaded: true,
        previousSmithproxyApiCredentialLoaded: true,
        browserGatewayCredentialConfigured: true,
        browserGatewayCredentialLoaded: true,
        previousBrowserGatewayCredentialLoaded: false,
        cliBrokerConfigured: true,
      },
      frontend: {assetRoot: '/usr/share/smithproxy-gui'},
      smithproxy: {apiTokenFile: '/run/credentials/gui.api-token'},
    });
    const serialized = new TextDecoder().decode(serializeGuiConfiguration({
      backend: value.backend!, frontend: value.frontend,
      smithproxy: value.smithproxy, gateway: value.gateway,
    }));
    expect(serialized).toContain('schema_version = 6;');
    expect(serialized).toContain('asset_root = "/usr/share/smithproxy-gui";');
    expect(serialized).toContain('api_token_file = "/run/credentials/gui.api-token";');
    expect(serialized).not.toContain('api-token-value');
    expect(fetcher).toHaveBeenCalledWith('/api/v1/config/gui', expect.any(Object));
  });

  it('derives legacy previous credential files beside custom current files', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', schema_version: 1, restart_required: false,
      backend: {bind_address: '127.0.0.1', port: 18082, base_path: '/'},
      smithproxy: {
        api_url: 'https://127.0.0.1:55555', ca_cert: '/run/gui/api-ca.pem',
        api_token_file: '/run/credentials/custom-api-token', cli_socket: '',
      },
      gateway: {secret_file: '/run/credentials/custom-gateway-token'},
    }));

    await expect(client.guiConfiguration()).resolves.toMatchObject({
      smithproxy: {
        apiTokenFile: '/run/credentials/custom-api-token',
        previousApiTokenFile: '/run/credentials/custom-api-token.previous',
      },
      gateway: {
        secretFile: '/run/credentials/custom-gateway-token',
        previousSecretFile: '/run/credentials/custom-gateway-token.previous',
      },
    });
  });

  it('publishes GUI boot settings through the administrator-preserving typed endpoint', async () => {
    const archiveHash = `sha256:${'a'.repeat(64)}`;
    const fetcher = vi.fn(async () => jsonResponse({
      state: 'written', content_hash: archiveHash, restart_required: true,
    }));
    const client = new SystemClient('/api/v1', '/', fetcher);
    await expect(client.publishGuiConfiguration({
      backend: {bindAddress: '127.0.0.1', port: 18082, basePath: '/'},
      frontend: undefined,
      smithproxy: undefined, gateway: undefined,
    }, 'b'.repeat(32), archiveHash)).resolves.toEqual({
      state: 'written', contentHash: archiveHash, restartRequired: true,
    });
    expect(fetcher).toHaveBeenCalledWith('/api/v1/config/gui/publish', expect.objectContaining({
      method: 'POST', credentials: 'same-origin',
      headers: expect.objectContaining({
        'X-Smithproxy-Expected-Revision': 'b'.repeat(32),
        'X-Smithproxy-Archive-SHA256': archiveHash,
      }),
    }));
  });

  it('accepts an absent GUI resource and rejects malformed bootstrap metadata', async () => {
    const absent = new SystemClient('/api/v1', '/', async () =>
      jsonResponse({state: 'absent', restart_required: false,
        active_backend: {bind_address: '127.0.0.1', port: 18082, base_path: '/'}}));
    await expect(absent.guiConfiguration()).resolves.toEqual({
      state: 'absent', restartRequired: false,
      activeBackend: {bindAddress: '127.0.0.1', port: 18082, basePath: '/'},
    });
    const malformed = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', schema_version: 1, restart_required: true,
      backend: {bind_address: '127.0.0.1', port: 0, base_path: '/'},
      smithproxy: null, gateway: null,
    }));
    await expect(malformed.guiConfiguration()).rejects.toThrow('backend configuration');
    const future = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', schema_version: 7, restart_required: true,
    }));
    await expect(future.guiConfiguration()).rejects.toThrow('Unsupported GUI configuration schema');
    const malformedRuntime = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'absent', restart_required: true,
      active_runtime: {
        smithproxy_api_credential_configured: true,
        smithproxy_api_credential_loaded: 'yes',
      },
    }));
    await expect(malformedRuntime.guiConfiguration()).rejects.toThrow('active runtime');
  });

  it('rejects GUI startup settings that would fail only after a service restart', () => {
    const valid = {
      backend: {bindAddress: '127.0.0.1', port: 18082, basePath: '/smithproxy-gui'},
      frontend: undefined,
      smithproxy: {
        apiUrl: 'https://127.0.0.1:55555', caCert: '/run/gui/api-ca.pem',
        apiTokenFile: '/run/credentials/gui.api-token',
        previousApiTokenFile: '/run/credentials/gui.api-token.previous',
        credentialEnabled: true, bootstrapFreshnessSeconds: 300,
        rotationSeconds: 86400, overlapSeconds: 3600,
        cliSocket: '/run/smithproxy-cli.sock',
      },
      gateway: {
        secretFile: '/run/credentials/gui.gateway',
        previousSecretFile: '/run/credentials/gui.gateway.previous',
        credentialEnabled: true, bootstrapFreshnessSeconds: 300,
        rotationSeconds: 86400, overlapSeconds: 3600,
      },
    };
    expect(validateGuiBootstrapConfiguration(valid)).toBeUndefined();
    expect(validateGuiBootstrapConfiguration({
      ...valid, backend: {...valid.backend, bindAddress: '999.1.1.1'},
    })).toContain('IPv4');
    expect(validateGuiBootstrapConfiguration({
      ...valid, backend: {...valid.backend, bindAddress: '127.00.0.1'},
    })).toContain('IPv4');
    expect(validateGuiBootstrapConfiguration({
      ...valid, smithproxy: {...valid.smithproxy, apiTokenFile: 'relative-token'},
    })).toContain('absolute safe path');
    expect(guiBootstrapConfigurationIssue({
      ...valid, smithproxy: {...valid.smithproxy, apiTokenFile: 'relative-token'},
    })).toEqual({
      field: 'smithproxy.apiTokenFile',
      message: 'Smithproxy API token file must use an absolute safe path.',
    });
    expect(guiBootstrapConfigurationIssue({
      ...valid, gateway: {...valid.gateway, rotationSeconds: 0},
    })).toEqual({
      field: 'gateway.rotationSeconds',
      message: 'Credential timing must use 1 through 31536000 seconds.',
    });
    expect(validateGuiBootstrapConfiguration({
      ...valid, smithproxy: {
        ...valid.smithproxy,
        previousApiTokenFile: '/var/lib/smithproxy/gui.api-token.previous',
      },
    })).toContain('share one directory');
    expect(validateGuiBootstrapConfiguration({
      ...valid, backend: {...valid.backend, bindAddress: '0.0.0.0'}, gateway: undefined,
    })).toContain('gateway credential');
  expect(() => serializeGuiConfiguration({
    ...valid, gateway: {...valid.gateway, previousSecretFile: valid.gateway.secretFile},
  })).toThrow('must differ');
  expect(() => serializeGuiConfiguration({
    ...valid, gateway: {
      ...valid.gateway, previousSecretFile: '/var/lib/smithproxy/gui.gateway.previous',
    },
  })).toThrow('share one directory');
  expect(() => serializeGuiConfiguration({
    ...valid, gateway: {...valid.gateway, secretFile: valid.smithproxy.apiTokenFile},
  })).toThrow('separate files');
  expect(() => serializeGuiConfiguration({
    ...valid, gateway: {...valid.gateway, previousSecretFile: valid.smithproxy.apiTokenFile},
  })).toThrow('separate files');
  });

  it('rejects malformed responses and unsafe endpoint configuration', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({status: 'ok'}));
    await expect(client.health()).rejects.toThrow('Invalid health response');
    expect(() => new SystemClient('https://other.example/api', '/')).toThrow('same-origin');
    expect(() => new SystemClient('/api/../secret', '/')).toThrow('relative path');
  });

  it('does not coerce non-string Smithproxy states', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({
      status: 'ok', smithproxy: {state: {toString: 'ready'}, detail: 'Invalid', checked_at_unix_ms: null},
    }));
    await expect(client.health()).rejects.toThrow('Invalid Smithproxy health response');
  });

  it('rejects non-success HTTP responses', async () => {
    const client = new SystemClient('/api/v1', '/', async () => jsonResponse({}, 503));
    await expect(client.health()).rejects.toThrow('HTTP 503');
  });

  it('rejects oversized system responses before JSON parsing', async () => {
    const client = new SystemClient('/api/v1', '/', async () => new Response('{}', {
      headers: {'Content-Length': String(8 * 1024 * 1024 + 1)},
    }));
    await expect(client.status()).rejects.toThrow('size limit');
  });

  it('rejects unbounded or control-bearing diagnostic text', async () => {
    const health = new SystemClient('/api/v1', '/', async () => jsonResponse({
      status: 'ok', smithproxy: {state: 'ready', detail: 'Connected\nInjected', checked_at_unix_ms: 1},
    }));
    await expect(health.health()).rejects.toThrow('Invalid Smithproxy health response');

    const metrics = new SystemClient('/api/v1', '/', async () => jsonResponse({
      state: 'ready', detail: 'x'.repeat(257), checked_at_unix_ms: 1,
      last_success_at_unix_ms: 1,
      totals: {workers: 0, sessions_total: 0, sessions_active: 0, bytes_up: 0, bytes_down: 0},
      listeners: [], history: [{
        state: 'ready', checked_at_unix_ms: 1, sessions_active: 0, bytes_up: 0, bytes_down: 0,
      }],
    }));
    await expect(metrics.metricsSummary()).rejects.toThrow('Invalid runtime metrics response');
  });

  it('cancels all in-flight management requests', async () => {
    const signals: AbortSignal[] = [];
    const fetcher = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
      const signal = init?.signal;
      if (signal) signals.push(signal);
      return new Promise<Response>((_resolve, reject) => {
        signal?.addEventListener('abort', () => reject(new Error('request cancelled')), {once: true});
      });
    });
    const client = new SystemClient('/api/v1', '/', fetcher);
    const status = client.status();
    const metrics = client.metricsSummary();

    client.cancelPendingRequests();

    expect(signals).toHaveLength(2);
    expect(signals.every(signal => signal.aborted)).toBe(true);
    await expect(status).rejects.toThrow('request cancelled');
    await expect(metrics).rejects.toThrow('request cancelled');
  });
});
