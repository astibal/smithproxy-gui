import {readFile} from 'node:fs/promises';
import {expect, test, type Locator, type Page} from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const saslikVisualThemes = {
  'grill-dark': {
    canvas: '#0b0d0f', surface: '#121519', 'surface-raised': '#20242a', text: '#f2efe7',
    muted: '#a6a9ae', border: '#292e35', 'border-strong': '#6b818c', brand: '#ff6b35',
    'on-brand': '#140b07', input: '#0b0d0f', focus: '#a2c3ca', success: '#58d68d',
    'success-bg': '#142c20', warning: '#f5b942', 'warning-bg': '#342b1d', danger: '#ff7892',
    shadow: '#00000066',
  },
  'grill-light': {
    canvas: '#f2ece4', surface: '#fffaf3', 'surface-raised': '#e9dfd2', text: '#292018',
    muted: '#514338', border: '#c6b7a5', 'border-strong': '#688491', brand: '#ff6b35',
    'on-brand': '#140b07', input: '#fffaf3', focus: '#963b19', success: '#176448',
    'success-bg': '#e0f3e9', warning: '#795208', 'warning-bg': '#fff0c8', danger: '#ab253e',
    shadow: '#132f4926',
  },
  'petroleum-dark': {
    canvas: '#0c1923', surface: '#122b36', 'surface-raised': '#173440', text: '#e8eff1',
    muted: '#a6bac3', border: '#2c4855', 'border-strong': '#6b818c', brand: '#d99152',
    'on-brand': '#20160e', input: '#0c1923', focus: '#a2c3ca', success: '#58d68d',
    'success-bg': '#142c20', warning: '#f5b942', 'warning-bg': '#342b1d', danger: '#ff7892',
    shadow: '#00000066',
  },
  'petroleum-light': {
    canvas: '#dce9f2', surface: '#e8f1f6', 'surface-raised': '#cddfea', text: '#122530',
    muted: '#122530', border: '#b2c8d6', 'border-strong': '#688491', brand: '#d99152',
    'on-brand': '#20160e', input: '#e8f1f6', focus: '#27566d', success: '#176448',
    'success-bg': '#e0f3e9', warning: '#795208', 'warning-bg': '#fff0c8', danger: '#ab253e',
    shadow: '#132f4926',
  },
} as const;

type SaslikVisualTheme = keyof typeof saslikVisualThemes;
type MockConfigValue = boolean | number | string | string[] | number[];

async function applySaslikVisualTheme(page: Page, theme: SaslikVisualTheme): Promise<void> {
  const [palette, mode] = theme.split('-') as ['grill' | 'petroleum', 'dark' | 'light'];
  await page.locator('html').evaluate((root, fixture) => {
    root.dataset.saslikApp = 'smithproxy-gui';
    root.dataset.saslikTheme = fixture.palette;
    root.dataset.saslikMode = fixture.mode;
    root.style.colorScheme = fixture.mode;
    for (const [name, value] of Object.entries(fixture.tokens)) {
      root.style.setProperty(`--st-${name}`, value);
    }
  }, {palette, mode, tokens: saslikVisualThemes[theme]});
}

async function selectObjectCategory(
  page: Page,
  category: 'Address objects' | 'Port objects' | 'Protocol objects' | 'Profiles and routing' |
    'Trust' | 'Signatures',
): Promise<void> {
  const objectCategories = page.getByRole('group', {name: 'Object categories', exact: true});
  if (!await objectCategories.isVisible()) {
    await page.getByRole('button', {name: 'Objects', exact: true}).click();
  }
  await objectCategories
    .getByRole('button', {name: category, exact: true}).click();
}

async function selectSecurityCategory(
  page: Page,
  category: 'Trust' | 'STARTTLS signatures' | 'Detection signatures',
): Promise<Locator> {
  if (category === 'Trust') await selectObjectCategory(page, 'Trust');
  else {
    await selectObjectCategory(page, 'Signatures');
    await page.getByRole('group', {name: 'Security categories'})
      .getByRole('button', {name: category, exact: true}).click();
  }
  return page.getByRole('group', {name: category, exact: true});
}

async function setReferenceList(
  editor: Locator,
  label: 'Sources' | 'Destinations' | 'Source ports' | 'Destination ports',
  values: ReadonlyArray<string>,
): Promise<void> {
  const group = editor.getByRole('group', {name: label, exact: true});
  const removeButtons = group.locator('.reference-list-remove');
  while (await removeButtons.count() > 0) await removeButtons.first().click();
  for (const value of values) {
    await group.getByLabel(`Select value to add to ${label}`).selectOption(value);
    await group.getByRole('button', {name: `Add to ${label}`}).click();
  }
}

async function setTlsWarningPorts(editor: Locator, values: ReadonlyArray<string>): Promise<void> {
  const group = editor.getByRole('group', {name: 'Certificate warning ports', exact: true});
  const removeButtons = group.locator('.reference-list-remove');
  while (await removeButtons.count() > 0) await removeButtons.first().click();
  for (const [index, value] of values.entries()) {
    await group.getByRole('button', {name: 'Add warning port'}).click();
    await group.getByLabel(`Certificate warning port ${index + 1}`, {exact: true}).fill(value);
  }
}

type MockState = {
  smithproxy: 'ready' | 'unreachable';
  gatewayMode?: 'gateway' | 'standalone';
  gatewayAuthenticated?: boolean;
  gatewayAdministrator?: string | null;
  forceManagementCapabilities?: boolean;
  consoleReady?: boolean;
  inconsistentPrivilegedCapabilities?: boolean;
  invalidEventStream?: boolean;
  eventStreamRequests?: number;
  disabledMonitoringFeatures?: Array<
    'jobs' | 'events' | 'alerts' | 'audit' | 'metrics' | 'session_activity' |
    'tls_monitoring' | 'neighbor_monitoring' | 'interface_monitoring'
  >;
  disabledConfigurationFeatures?: Array<'config_write' | 'drafts' | 'draft_preflight'>;
  authSessionRequests?: number;
  metricsRequests?: number;
  metricsDelayMs?: number;
  interfaceSnapshotValid?: boolean;
  interfaceRolesValid?: boolean;
  secondInterfaceRole?: boolean;
  loopbackFlags?: number;
  uplinkFlags?: number;
  secondBypassRule?: boolean;
  interfaceSynchronizationErrors?: number;
  now?: number;
  collectorLastSuccessAgeMs?: number;
  emptySessions?: boolean;
  sessionMix?: boolean;
  dailyTraffic?: boolean;
  emptySecurityAssets?: boolean;
  staleActivity?: boolean;
  dnsBytes?: number;
  dnsPolicy?: string;
  sessionClassifications?: string[];
  configFetches?: number;
  configFailuresRemaining?: number;
  configSnapshotDelayMs?: number;
  configSnapshotState?: 'ready' | 'unavailable';
  schemaWarning?: string;
  coreEpoch?: number;
  unmappedConfigSections?: string[];
  unmappedConfigPaths?: string[];
  tlsCaPresent?: boolean;
  starttlsSignaturesPresent?: boolean;
  detectionSignaturesPresent?: boolean;
  scriptProfilesPresent?: boolean;
  absentCollections?: ReadonlyArray<string>;
  absentSettingsGroups?: ReadonlyArray<string>;
  emptyNetworkingPortLists?: boolean;
  contentRulesPresent?: boolean;
  captureEditable?: boolean;
  unsavedConfig?: boolean;
  configRevision?: string | null;
  savedConfigRevision?: string | null;
  draftRequests?: number;
  draftLoadDelayMs?: number;
  conflictNextDraftWrite?: boolean;
  draftMutationVersions?: number[];
  draftMutationBatches?: Array<Array<{path: string; value: unknown}>>;
  draftReconcileRequests?: Array<{
    expectedVersion: number;
    changes: Array<{path: string; value: unknown}>;
    removePaths: string[];
  }>;
  draftRemovalRequests?: Array<{
    expectedVersion: number;
    paths: string[];
    keys: string[];
    csrf: string | null;
  }>;
  structuralRemovalRequests?: Array<{
    expectedVersion: number;
    localId: string;
    csrf: string | null;
  }>;
  structuralMutationRequests?: Array<{
    expectedVersion: number;
    operation: Record<string, unknown>;
    csrf: string | null;
  }>;
  structuralBatchMutationRequests?: Array<{
    expectedVersion: number;
    operations: Array<Record<string, unknown>>;
    csrf: string | null;
  }>;
  validationReady?: boolean;
  commitReady?: boolean;
  commitResponseDelayMs?: number;
  configSaveReady?: boolean;
  configSaveRequests?: Array<{expectedRevision: string; csrf: string | null}>;
  structuralDraftsReady?: boolean;
  primitiveStructuralDraftsReady?: boolean;
  namedStructuralDraftsReady?: boolean;
  namedRenamesReady?: boolean;
  policyStructuralDraftsReady?: boolean;
  contentRuleStructuralDraftsReady?: boolean;
  signatureStructuralDraftsReady?: boolean;
  structuralCollections?: string[];
  secondPolicy?: boolean;
  secondPolicyName?: string;
  policyNat?: string;
  emptyPolicies?: boolean;
  unusedPrimitives?: boolean;
  unusedAddressName?: string;
  unusedProfile?: boolean;
  privateProfileReferences?: number;
  privateDraftProfileReferencesComplete?: boolean;
  privateDraftProfileReferences?: Array<{profile_id: string; count: number}>;
  validationRequests?: Array<{expectedVersion: number; keys: string[]; csrf: string | null}>;
  commitRequests?: Array<{expectedVersion: number; keys: string[]; csrf: string | null}>;
  validationOperationDelta?: number;
  backendJobs?: unknown[];
  jobFailure?: boolean;
  initialDraftChanges?: Array<{path: string; value: unknown}>;
  initialStructuralOperations?: Array<{
    op: string;
    local_id: string;
    collection: string;
    [key: string]: unknown;
  }>;
  valueOrigins?: Array<{
    path: string;
    persistent_value: MockConfigValue;
    effective_value: MockConfigValue;
    layers: Array<{
      id: string;
      priority: number | null;
      value: MockConfigValue;
      active: boolean;
    }>;
    editable: boolean;
  }>;
  workerOverrides?: Partial<{
    plaintext: number; tls: number; udp: number; dtls: number;
    quic: number; socks: number; http_connect: number;
  }>;
  dnsLookupRequests?: string[];
  dnsLookupDelayMs?: number;
};

async function mockSystemApi(
  page: Page,
  state: MockState,
  configRead = false,
  autoEnableEditors = true,
): Promise<void> {
  if (autoEnableEditors) {
    await page.addLocatorHandler(
      page.locator('.drawer[aria-modal="true"] [data-enable-edit]'),
      async edit => edit.click(),
    );
  }
  const now = (): number => state.now ?? Date.now();
  const collectorLastSuccess = (sampledAt: number): number =>
    sampledAt - (state.collectorLastSuccessAgeMs ?? 5_000);
  const baseRevision = state.validationReady || state.commitReady ? `sha256:${'1'.repeat(64)}` : null;
  let draft = {
    id: 'workspace-draft',
    base_revision: baseRevision,
    version: state.initialDraftChanges?.length || state.initialStructuralOperations?.length ? 1 : 0,
    changes: state.initialDraftChanges ?? [] as Array<{path: string; value: unknown}>,
    structural_operations: state.initialStructuralOperations ?? [],
    private_profile_references_complete: state.privateDraftProfileReferencesComplete ?? false,
    private_profile_references: state.privateDraftProfileReferences ?? [],
  };
  await page.route('**/api/v1/capabilities', async route => {
    const capabilityPath = new URL(route.request().url()).pathname;
    const capabilitySuffix = '/api/v1/capabilities';
    const advertisedBasePath = capabilityPath.slice(0, -capabilitySuffix.length) || '/';
    const gatewayMode = state.gatewayMode ?? 'gateway';
    const gatewayAuthenticated = state.gatewayAuthenticated ?? true;
    const management = state.forceManagementCapabilities ??
      gatewayAuthenticated;
    const monitoringFeature = (name: NonNullable<MockState['disabledMonitoringFeatures']>[number]): boolean =>
      management && !state.disabledMonitoringFeatures?.includes(name);
    const configuration = configRead && gatewayAuthenticated;
    const configurationFeature = (
      name: NonNullable<MockState['disabledConfigurationFeatures']>[number],
    ): boolean => configuration && !state.disabledConfigurationFeatures?.includes(name);
    const featureFlags = {
      config_read: configuration,
      config_write: Boolean(state.commitReady) && configurationFeature('config_write'),
      optional_group_materialization: Boolean(state.commitReady) &&
        configurationFeature('config_write'),
      config_save: Boolean(state.configSaveReady) && configuration,
      structural_drafts: Boolean(state.structuralDraftsReady && state.commitReady) &&
        configurationFeature('config_write'),
      primitive_structural_drafts: Boolean(
        (state.primitiveStructuralDraftsReady || state.namedStructuralDraftsReady ||
         state.policyStructuralDraftsReady || state.contentRuleStructuralDraftsReady ||
         state.signatureStructuralDraftsReady ||
         state.structuralDraftsReady) && state.commitReady,
      ) && configurationFeature('config_write'),
      named_structural_drafts: Boolean(
        (state.namedStructuralDraftsReady || state.policyStructuralDraftsReady ||
         state.contentRuleStructuralDraftsReady || state.signatureStructuralDraftsReady ||
         state.structuralDraftsReady) && state.commitReady,
      ) && configurationFeature('config_write'),
      named_renames: Boolean(state.namedRenamesReady ?? state.structuralDraftsReady) &&
        Boolean(state.commitReady) && configurationFeature('config_write'),
      policy_structural_drafts: Boolean(
        (state.policyStructuralDraftsReady || state.contentRuleStructuralDraftsReady ||
         state.signatureStructuralDraftsReady ||
         state.structuralDraftsReady) && state.commitReady,
      ) && configurationFeature('config_write'),
      content_rule_structural_drafts: Boolean(
        (state.contentRuleStructuralDraftsReady || state.signatureStructuralDraftsReady ||
         state.structuralDraftsReady) && state.commitReady,
      ) && configurationFeature('config_write'),
      signature_structural_drafts: Boolean(
        (state.signatureStructuralDraftsReady || state.structuralDraftsReady) && state.commitReady,
      ) && configurationFeature('config_write'),
      drafts: configurationFeature('drafts'),
      draft_preflight: configurationFeature('draft_preflight'),
      jobs: monitoringFeature('jobs'),
      events: monitoringFeature('events'),
      alerts: monitoringFeature('alerts'),
      audit: monitoringFeature('audit'),
      smithproxy_events: false,
      metrics: monitoringFeature('metrics'),
      session_activity: monitoringFeature('session_activity'),
      tls_monitoring: monitoringFeature('tls_monitoring'),
      neighbor_monitoring: monitoringFeature('neighbor_monitoring'),
      interface_monitoring: monitoringFeature('interface_monitoring'),
      console: management && Boolean(state.consoleReady),
      ...(state.structuralCollections ? {structural_collections: state.structuralCollections} : {}),
    };
    if (state.inconsistentPrivilegedCapabilities) {
      featureFlags.config_write = true;
      featureFlags.draft_preflight = false;
    }
    await route.fulfill({json: {
      service: 'smithproxy-gui',
      api_version: 'v1',
      base_path: advertisedBasePath,
      smithproxy_state: state.smithproxy,
      config_transaction_state: (state.validationReady || state.commitReady) && configuration
        ? 'ready' : configuration ? 'review-required' : 'unavailable',
      schema_warning: state.schemaWarning ?? '',
      core_epoch: state.coreEpoch,
      gui_epoch: 1,
      features: featureFlags,
    }});
  });
  await page.route('**/api/v1/auth/session', async route => {
    state.authSessionRequests = (state.authSessionRequests ?? 0) + 1;
    await route.fulfill({json: {
      mode: state.gatewayMode ?? 'gateway',
      authenticated: state.gatewayAuthenticated ?? true,
      administrator: state.gatewayAdministrator ?? null,
    }});
  });
  await page.route('**/api/v1/tools/dns/resolve?*', async route => {
    const name = new URL(route.request().url()).searchParams.get('name') ?? '';
    (state.dnsLookupRequests ??= []).push(name);
    if (state.dnsLookupDelayMs) {
      await new Promise(resolve => setTimeout(resolve, state.dnsLookupDelayMs));
    }
    await route.fulfill({json: {
      source: 'gui-core',
      name,
      state: name === 'missing.example' ? 'not-found' : 'resolved',
      addresses: name === 'missing.example' ? [] : ['192.0.2.10', '2001:db8::10'],
    }});
  });
  await page.route('**/api/v1/status', async route => {
    if (state.gatewayMode === 'gateway' && state.gatewayAuthenticated === false) {
      await route.fulfill({status: 401, json: {error: {code: 'auth.required'}}});
      return;
    }
    const sampledAt = now();
    await route.fulfill({json: {
      service: 'smithproxy-gui',
      uptime_ms: 65000,
      smithproxy: {
        configured: true,
        state: state.smithproxy,
        detail: state.smithproxy === 'ready'
          ? 'Smithproxy management check succeeded; protected configuration access is reported separately'
          : 'Connection timed out',
        checked_at_unix_ms: sampledAt,
        last_success_at_unix_ms: sampledAt - 5000,
        latency_ms: state.smithproxy === 'ready' ? 12 : 2500,
        total_probes: 3,
        consecutive_failures: state.smithproxy === 'ready' ? 0 : 1,
        availability_window: {samples: 2, successful: state.smithproxy === 'ready' ? 2 : 1},
        history: state.smithproxy === 'ready'
          ? [
              {state: 'ready', checked_at_unix_ms: sampledAt - 5000, latency_ms: 11},
              {state: 'ready', checked_at_unix_ms: sampledAt, latency_ms: 12},
            ]
          : [
              {state: 'ready', checked_at_unix_ms: sampledAt - 5000, latency_ms: 11},
              {state: 'unreachable', checked_at_unix_ms: sampledAt, latency_ms: 2500},
            ],
      },
    }});
  });
  await page.route('**/api/v1/metrics/summary', async route => {
    state.metricsRequests = (state.metricsRequests ?? 0) + 1;
    const sampledAt = now();
    if (state.metricsDelayMs) {
      await new Promise(resolve => setTimeout(resolve, state.metricsDelayMs));
    }
    await route.fulfill({json: {
      state: state.smithproxy === 'ready' ? 'ready' : 'unavailable',
      detail: state.smithproxy === 'ready' ? 'Current listener metrics' : 'Metrics are stale',
      checked_at_unix_ms: sampledAt,
      last_success_at_unix_ms: collectorLastSuccess(sampledAt),
      totals: {workers: 3, sessions_total: 19, sessions_active: 4, bytes_up: 1536, bytes_down: 2304},
      day: state.dailyTraffic ? [
        [sampledAt - 1200000, 7, 100, 100, false],
        [sampledAt - 900000, 10, 400, 400, true],
        [sampledAt - 300000, 12, 700, 700, false],
        [sampledAt, 15, 1000, 1000, false],
      ] : undefined,
      history: [
        {state: 'ready', checked_at_unix_ms: sampledAt - 10000, sessions_active: 2,
         bytes_up: 1000, bytes_down: 1400},
        {state: 'ready', checked_at_unix_ms: sampledAt - 5000, sessions_active: 3,
         bytes_up: 1200, bytes_down: 1800},
        {state: state.smithproxy === 'ready' ? 'ready' : 'unavailable', checked_at_unix_ms: sampledAt,
         sessions_active: 4, bytes_up: 1536, bytes_down: 2304},
      ],
      listeners: [
        {name: 'tcp', workers: 2, sessions_total: 12, sessions_active: 3, bytes_up: 1024, bytes_down: 2048},
        {name: 'tls', workers: 1, sessions_total: 7, sessions_active: 1, bytes_up: 512, bytes_down: 256},
      ],
    }});
  });
  await page.route('**/api/v1/sessions/activity', async route => {
    const sampledAt = now();
    const current = state.smithproxy === 'ready' && !state.staleActivity;
    await route.fulfill({json: {
      state: current ? 'ready' : 'unavailable',
      detail: current ? 'Current session activity' : 'Session activity is stale',
      checked_at_unix_ms: sampledAt,
      last_success_at_unix_ms: state.staleActivity ? sampledAt - 60_000 : collectorLastSuccess(sampledAt),
      total: 4,
      speed_up: 1536,
      speed_down: 2304,
      protocols: [
        {protocol: 'tcp', sessions: 3, speed_up: 1024, speed_down: 2048, bytes_up: 4096, bytes_down: 8192},
        {protocol: 'tls', sessions: 1, speed_up: 512, speed_down: 256, bytes_up: 2048, bytes_down: 1024},
      ],
    }});
  });
  await page.route('**/api/v1/sessions', async route => {
    const sampledAt = now();
    await route.fulfill({json: {
      state: state.smithproxy === 'ready' ? 'ready' : 'unavailable',
      detail: state.smithproxy === 'ready' ? 'Current live sessions' : 'Live sessions are stale',
      checked_at_unix_ms: sampledAt,
      last_success_at_unix_ms: collectorLastSuccess(sampledAt),
      closed_retention_seconds: 300,
      entries: state.emptySessions ? [] : [
        {id: 'session-1', source_address: '192.0.2.10', source_port: '51342',
         destination_address: '198.51.100.20', destination_port: '443', protocol: 'tls', policy: 'Policy 1',
         sift_classifications: ['HTTPS'], lored_classifications: state.sessionClassifications ?? ['Web browsing'], lored_status: 'classified',
         speed_up: 512, speed_down: 256, bytes_up: 2048, bytes_down: 1024, active: true,
         first_seen_at_unix_ms: sampledAt - 30_000, last_seen_at_unix_ms: sampledAt,
         closed_at_unix_ms: null},
        ...(state.sessionMix ? [
          ['192.0.2.10', 'tls', 'HTTPS'],
          ['192.0.2.100', 'tcp', 'SSH'],
          ['2001:db8::2', 'udp', 'DNS'],
        ].map(([address, protocol, label], index) => ({
          id: `mix-${index}`, source_address: address, source_port: String(42000 + index),
          destination_address: '192.0.2.10', destination_port: ['443', '22', '53'][index],
          protocol, policy: 'Policy 1', sift_classifications: [label], lored_classifications: [label],
          lored_status: 'classified', speed_up: 60, speed_down: 120, bytes_up: 120, bytes_down: 240,
          active: true, first_seen_at_unix_ms: sampledAt - 5000, last_seen_at_unix_ms: sampledAt,
          closed_at_unix_ms: null,
        })) : []),
        {id: 'session-2', source_address: '2001:db8::11', source_port: '49820',
         destination_address: '2001:db8::53', destination_port: '53', protocol: 'udp', policy: state.dnsPolicy ?? 'DNS',
         sift_classifications: ['DNS'], lored_classifications: [], lored_status: 'classified',
         speed_up: 0, speed_down: 0, bytes_up: state.dnsBytes ?? 128, bytes_down: 256, active: false,
         first_seen_at_unix_ms: sampledAt - 80_000, last_seen_at_unix_ms: sampledAt - 20_000,
         closed_at_unix_ms: sampledAt - 10_000},
      ],
    }});
  });
  await page.route('**/api/v1/tls/cache/summary', async route => {
    const sampledAt = now();
    await route.fulfill({json: {
      state: state.smithproxy === 'ready' ? 'ready' : 'unavailable',
      detail: state.smithproxy === 'ready' ? 'Current TLS cache metrics' : 'TLS cache metrics are stale',
      checked_at_unix_ms: sampledAt,
      last_success_at_unix_ms: collectorLastSuccess(sampledAt),
      size: 42,
      capacity: 1000,
    }});
  });
  await page.route('**/api/v1/network/neighbors/summary', async route => {
    const sampledAt = now();
    await route.fulfill({json: {
      state: state.smithproxy === 'ready' ? 'ready' : 'unavailable',
      detail: state.smithproxy === 'ready' ? 'Current neighborhood aggregates' : 'Neighborhood is stale',
      checked_at_unix_ms: sampledAt,
      last_success_at_unix_ms: collectorLastSuccess(sampledAt),
      hosts_total: 8, active_today: 3, active_week: 6, tagged_hosts: 4,
      observations: 20, bytes_up: 1000, bytes_down: 2000,
      entries: [{
        hostname: 'workstation.example', tags: 'office', last_seen_unix_seconds: Math.floor(collectorLastSuccess(sampledAt) / 1000),
        samples: [{relative_days: 0, observations: 3, bytes_up: 1000, bytes_down: 2000,
          labels: ['tls', 'browser']}],
      }],
    }});
  });
  await page.route('**/api/v1/network/interfaces/summary', async route => {
    const sampledAt = now();
    await route.fulfill({json: {
      state: state.smithproxy === 'ready' ? 'ready' : 'unavailable',
      detail: state.smithproxy === 'ready'
        ? 'Current interface synchronization summary' : 'Interface synchronization is stale',
      checked_at_unix_ms: sampledAt,
      last_success_at_unix_ms: collectorLastSuccess(sampledAt),
      generation: 42,
      snapshot_valid: state.interfaceSnapshotValid ?? true,
      roles_valid: state.interfaceRolesValid ?? true,
      route_generation: 8,
      role_generation: 3,
      route_changed_at: '2026-11-12T10:00:00Z',
      role_changed_at: '2026-11-12T10:00:01Z',
      synchronization_running: true,
      synchronization_attempts: 3,
      synchronization_successes: 3,
      synchronization_errors: state.interfaceSynchronizationErrors ?? 0,
      event_datagrams: 15,
      changed_event_datagrams: 4,
      interfaces: 3,
      addresses: 5,
      ipv4_addresses: 3,
      ipv6_addresses: 2,
      inventory: [
        {index: 1, name: 'lo', role: 'Local', flags: state.loopbackFlags ?? 73, uplink: false, addresses: [
          {family: 'IPv4', address: '127.0.0.1', prefix_length: 8, scope: 254, flags: 128},
          {family: 'IPv6', address: '::1', prefix_length: 128, scope: 254, flags: 128},
        ]},
        {index: 2, name: 'lan0', role: 'Inside', flags: 69699, uplink: false, addresses: [
          {family: 'IPv4', address: '192.0.2.10', prefix_length: 24, scope: 0, flags: 128},
        ]},
        {index: 3, name: 'wan0', role: 'Outside', flags: state.uplinkFlags ?? 69699, uplink: true, addresses: [
          {family: 'IPv4', address: '198.51.100.2', prefix_length: 24, scope: 0, flags: 128},
          {family: 'IPv6', address: '2001:db8::2', prefix_length: 64, scope: 0, flags: 0},
        ]},
      ],
      last_error_code: null,
      last_error_detail: null,
    }});
  });
  // The backend serves both transports from the same operational event history.
  const readyAt = now() - 5000;
  const operationalEvents = () => [
    {
      id: '0-100', source_revision: 1, occurred_at_unix_ms: readyAt,
      category: 'control-plane', code: 'control-plane.ready', severity: 'info',
      source: 'gui-core', message: 'Smithproxy management connection is available',
    },
    ...(state.smithproxy === 'ready' ? [] : [{
      id: '1-200', source_revision: 2, occurred_at_unix_ms: now(),
      category: 'control-plane', code: 'control-plane.unreachable', severity: 'error',
      source: 'gui-core', message: 'Smithproxy management connection became unreachable',
    }]),
    ...(state.jobFailure ? [{
      id: 'event-job-failed', source_revision: 3, occurred_at_unix_ms: now(),
      category: 'backend-job', code: 'config-refresh.failed', severity: 'warning',
      source: 'gui-core', message: 'Configuration refresh did not converge',
    }] : []),
  ];
  await page.route('**/api/v1/events/recent', async route => route.fulfill({json: {
    source: 'gui-core', smithproxy_events_available: false,
    events: operationalEvents(),
  }}));
  await page.route('**/api/v1/events', async route => {
    state.eventStreamRequests = (state.eventStreamRequests ?? 0) + 1;
    const events = state.invalidEventStream ? [{
      id: 'stream-private', source_revision: 1, occurred_at_unix_ms: now(),
      category: 'control-plane', code: 'private.unknown', severity: 'error',
      source: 'gui-core', message: 'private upstream event text',
    }] : operationalEvents();
    await route.fulfill({
      contentType: 'text/event-stream; charset=utf-8',
      body: `retry: 60000\nevent: snapshot\ndata: ${JSON.stringify({
        source: 'gui-core', smithproxy_events_available: false, events,
      })}\n\n`,
    });
  });
  await page.route('**/api/v1/alerts', async route => route.fulfill({json: {
    source: 'gui-core', generated_at_unix_ms: now(),
    alerts: state.smithproxy === 'ready' ? (state.jobFailure ? [{
      id: 'configuration-refresh-failed', severity: 'warning',
      title: 'Configuration refresh did not converge',
      detail: 'The authoritative configuration snapshot did not reach the committed revision before the deadline.',
    }] : []) : [{
      id: 'control-plane-unavailable', severity: 'critical', title: 'Management connection is unavailable',
      detail: 'The management service cannot currently reach authenticated Smithproxy management.',
    }],
  }}));
  await page.route('**/api/v1/audit/recent', async route => route.fulfill({json: {
    source: 'gui-core', actor_available: false,
    entries: [{
      id: 'audit-1', occurred_at_unix_ms: now() - 1000, request_id: 'abc123-7',
      operation: 'config.draft.upsert', outcome: 'succeeded', authentication: 'gateway', actor: null,
      target_count: 1, targets: ['policy.[0].action'], targets_truncated: false,
    }],
  }}));
  await page.route('**/api/v1/jobs', async route => route.fulfill({json: {
    source: 'gui-core', generated_at_unix_ms: now(), owner_available: false,
    jobs: state.backendJobs ?? [],
  }}));
  await page.route('**/api/v1/config/draft/preflight', async route => {
    const sectionCounts = new Map<string, number>();
    for (const change of draft.changes) {
      const section = change.path.split('.', 1)[0];
      sectionCounts.set(section, (sectionCounts.get(section) ?? 0) + 1);
    }
    for (const operation of draft.structural_operations) {
      const section = operation.collection.split('.', 1)[0];
      sectionCounts.set(section, (sectionCounts.get(section) ?? 0) + 1);
    }
    const operationCount = draft.changes.length + draft.structural_operations.length;
    await route.fulfill({json: {
      source: 'gui-core', draft_id: 'workspace-draft', draft_version: draft.version,
      base_revision: draft.base_revision, change_count: operationCount, sensitive_change_count: 0,
      schema_validation: 'valid', upstream_validation: 'unavailable',
      validation_available: Boolean(state.validationReady || state.commitReady),
      commit_available: Boolean(state.commitReady) && operationCount > 0,
      sections: [...sectionCounts].sort(([left], [right]) => left.localeCompare(right))
        .map(([name, count]) => ({name, change_count: count, sensitive_change_count: 0})),
      blockers: [
        ...(operationCount === 0 ? [{code: 'draft.empty', message: 'The workspace draft has no pending changes.'}] : []),
        ...(state.commitReady
          ? []
          : state.validationReady
          ? [{code: 'gui.commit_transport_unavailable', message: 'The GUI core atomic commit transport is not enabled yet.'}]
          : configRead
          ? [{code: 'upstream.schema_review_required', message: 'Smithproxy transaction schemas are not reviewed by this GUI core.'}]
          : [{code: 'upstream.transaction_unavailable', message: 'Smithproxy does not advertise the reviewed atomic transaction API.'}]),
      ],
    }});
  });
  await page.route('**/api/v1/config/draft/validate', async route => {
    const request = route.request();
    const body = request.postDataJSON() as {expected_version: number};
    state.validationRequests?.push({
      expectedVersion: body.expected_version,
      keys: Object.keys(body).sort(),
      csrf: await request.headerValue('X-Smithproxy-GUI-CSRF'),
    });
    if (body.expected_version !== draft.version ||
        (!state.validationReady && !state.commitReady) || !draft.base_revision) {
      await route.fulfill({status: 409, json: {error: 'validation unavailable'}});
      return;
    }
    await route.fulfill({json: {
      source: 'gui-core', draft_id: 'workspace-draft', draft_version: draft.version,
      base_revision: draft.base_revision, upstream_validation: 'valid',
      validated_operations: draft.changes.length + draft.structural_operations.length +
        (state.validationOperationDelta ?? 0),
      warning_count: 1, restart: 'required',
    }});
  });
  await page.route('**/api/v1/config/draft/commit', async route => {
    const request = route.request();
    const body = request.postDataJSON() as {expected_version: number};
    state.commitRequests?.push({
      expectedVersion: body.expected_version,
      keys: Object.keys(body).sort(),
      csrf: await request.headerValue('X-Smithproxy-GUI-CSRF'),
    });
    if (body.expected_version !== draft.version || !state.commitReady || !draft.base_revision ||
        draft.changes.length + draft.structural_operations.length === 0) {
      await route.fulfill({status: 409, json: {error: 'commit unavailable'}});
      return;
    }
    const previousRevision = draft.base_revision;
    const revision = `sha256:${'2'.repeat(64)}`;
    state.configRevision = revision;
    state.unsavedConfig = true;
    const committedVersion = draft.version;
    const committedOperations = draft.changes.length + draft.structural_operations.length;
    draft = {
      ...draft, base_revision: revision, version: committedVersion + 1,
      changes: [], structural_operations: [], private_profile_references_complete: false,
      private_profile_references: [],
    };
    if (state.commitResponseDelayMs) {
      await new Promise(resolve => setTimeout(resolve, state.commitResponseDelayMs));
    }
    await route.fulfill({json: {
      source: 'gui-core', draft_id: 'workspace-draft',
      committed_draft_version: committedVersion, draft_version: draft.version,
      previous_revision: previousRevision, revision,
      committed_operations: committedOperations, warning_count: 1, restart: 'required',
      refresh_job_id: null,
    }});
  });
  await page.route('**/api/v1/config/draft', async route => {
    state.draftRequests = (state.draftRequests ?? 0) + 1;
    if (state.draftLoadDelayMs) {
      await new Promise(resolve => setTimeout(resolve, state.draftLoadDelayMs));
    }
    await route.fulfill({json: draft});
  });
  await page.route('**/api/v1/config/draft/clear', async route => {
    const body = route.request().postDataJSON() as {expected_version: number};
    if (body.expected_version !== draft.version) {
      await route.fulfill({status: 409, json: {error: 'draft version conflict'}});
      return;
    }
    draft = {
      ...draft, version: draft.version + 1, changes: [], structural_operations: [],
      private_profile_references_complete: false, private_profile_references: [],
    };
    await route.fulfill({json: draft});
  });
  await page.route('**/api/v1/config/draft/operations/batch', async route => {
    const request = route.request();
    const body = request.postDataJSON() as {
      expected_version: number;
      operations: Array<{local_id: string; collection: string; op: string; fields?: Record<string, unknown>}>
    };
    state.structuralBatchMutationRequests?.push({
      expectedVersion: body.expected_version,
      operations: body.operations,
      csrf: await request.headerValue('X-Smithproxy-GUI-CSRF'),
    });
    if (body.expected_version !== draft.version || body.operations.length === 0) {
      await route.fulfill({status: 409, json: {error: 'draft version conflict'}});
      return;
    }
    const operations = [...draft.structural_operations];
    for (const operation of body.operations) {
      const existing = operations.findIndex(item => item.local_id === operation.local_id);
      if (existing < 0) operations.push(operation);
      else operations[existing] = operation;
    }
    draft = {...draft, version: draft.version + 1, structural_operations: operations};
    await route.fulfill({json: draft});
  });
  await page.route('**/api/v1/config/draft/operations', async route => {
    const request = route.request();
    const body = request.postDataJSON() as {
      expected_version: number;
      operation: {local_id: string; [key: string]: unknown};
    };
    state.structuralMutationRequests?.push({
      expectedVersion: body.expected_version,
      operation: body.operation,
      csrf: await request.headerValue('X-Smithproxy-GUI-CSRF'),
    });
    if (body.expected_version !== draft.version) {
      await route.fulfill({status: 409, json: {error: 'draft version conflict'}});
      return;
    }
    const existing = draft.structural_operations.findIndex(
      operation => operation.local_id === body.operation.local_id,
    );
    const operations = [...draft.structural_operations];
    if (existing < 0) operations.push(body.operation as typeof operations[number]);
    else operations[existing] = body.operation as typeof operations[number];
    draft = {...draft, version: draft.version + 1, structural_operations: operations};
    await route.fulfill({json: draft});
  });
  await page.route('**/api/v1/config/draft/operations/remove', async route => {
    const request = route.request();
    const body = request.postDataJSON() as {expected_version: number; local_id: string};
    state.structuralRemovalRequests?.push({
      expectedVersion: body.expected_version,
      localId: body.local_id,
      csrf: await request.headerValue('X-Smithproxy-GUI-CSRF'),
    });
    if (body.expected_version !== draft.version) {
      await route.fulfill({status: 409, json: {error: 'draft version conflict'}});
      return;
    }
    if (!draft.structural_operations.some(operation => operation.local_id === body.local_id)) {
      await route.fulfill({status: 404, json: {error: 'draft change not found'}});
      return;
    }
    const removed = draft.structural_operations.find(operation => operation.local_id === body.local_id);
    const linkedParentId = removed?.op === 'create' &&
      (removed.collection === 'starttls_signatures' || removed.collection === 'detection_signatures')
      ? removed.client_id
      : removed?.op === 'create' && (removed.collection === 'starttls_signatures.flow' ||
          removed.collection === 'detection_signatures.flow')
        ? removed.parent_id : undefined;
    draft = {
      ...draft,
      version: draft.version + 1,
      structural_operations: draft.structural_operations.filter(
        operation => operation.local_id !== body.local_id &&
          (linkedParentId === undefined || (operation.client_id !== linkedParentId &&
            operation.parent_id !== linkedParentId)),
      ),
    };
    await route.fulfill({json: draft});
  });
  await page.route('**/api/v1/config/draft/changes/remove', async route => {
    const request = route.request();
    const body = request.postDataJSON() as {
      expected_version: number;
      path?: string;
      paths?: string[];
    };
    const paths = body.paths ?? (body.path ? [body.path] : []);
    state.draftRemovalRequests?.push({
      expectedVersion: body.expected_version,
      paths,
      keys: Object.keys(body).sort(),
      csrf: await request.headerValue('X-Smithproxy-GUI-CSRF'),
    });
    if (body.expected_version !== draft.version) {
      await route.fulfill({status: 409, json: {error: 'draft version conflict'}});
      return;
    }
    if (paths.length === 0 || paths.some(path => !draft.changes.some(change => change.path === path))) {
      await route.fulfill({status: 404, json: {error: 'draft change not found'}});
      return;
    }
    draft = {
      ...draft,
      version: draft.version + 1,
      changes: draft.changes.filter(change => !paths.includes(change.path)),
    };
    await route.fulfill({json: draft});
  });
  await page.route('**/api/v1/config/draft/changes', async route => {
    const request = route.request();
    const body = request.postDataJSON() as {
      expected_version: number;
      changes: Array<{path: string; value: unknown}>;
      remove_paths?: string[];
    };
    state.draftMutationVersions?.push(body.expected_version);
    state.draftMutationBatches?.push(body.changes);
    if (body.remove_paths) {
      state.draftReconcileRequests?.push({
        expectedVersion: body.expected_version,
        changes: body.changes,
        removePaths: body.remove_paths,
      });
    }
    if (state.conflictNextDraftWrite) {
      state.conflictNextDraftWrite = false;
      draft = {
        ...draft,
        version: draft.version + 1,
        changes: [{path: 'settings.policy_fail_open', value: true}],
      };
      await route.fulfill({status: 409, json: {error: 'draft version conflict'}});
      return;
    }
    if (body.expected_version !== draft.version) {
      await route.fulfill({status: 409, json: {error: 'draft version conflict'}});
      return;
    }
    draft = {
      ...draft,
      version: draft.version + 1,
      changes: [
        ...draft.changes.filter(item =>
          !body.changes.some(change => change.path === item.path) &&
          !body.remove_paths?.includes(item.path)),
        ...body.changes,
      ],
    };
    await route.fulfill({json: draft});
  });
  if (configRead) {
    await page.route('**/api/v1/config/save', async route => {
      const request = route.request();
      const body = request.postDataJSON() as {expected_revision?: unknown};
      state.configSaveRequests ??= [];
      state.configSaveRequests.push({
        expectedRevision: String(body.expected_revision ?? ''),
        csrf: request.headers()['x-smithproxy-gui-csrf'] ?? null,
      });
      if (!state.configSaveReady || body.expected_revision !== state.configRevision) {
        await route.fulfill({status: state.configSaveReady ? 409 : 503, json: {error: 'save unavailable'}});
        return;
      }
      state.savedConfigRevision = state.configRevision;
      state.unsavedConfig = false;
      await route.fulfill({json: {
        source: 'gui-core', state: 'saved', revision: state.configRevision,
        saved_revision: state.configRevision, unsaved: false, changed: true,
      }});
    });
    await page.route('**/api/v1/config/snapshot', async route => {
      state.configFetches = (state.configFetches ?? 0) + 1;
      if ((state.configFailuresRemaining ?? 0) > 0) {
        state.configFailuresRemaining = (state.configFailuresRemaining ?? 0) - 1;
        await route.fulfill({status: 503, json: {error: {code: 'config.unavailable'}}});
        return;
      }
      if (state.configSnapshotDelayMs) {
        await new Promise(resolve => setTimeout(resolve, state.configSnapshotDelayMs));
      }
      const revision = state.configRevision ?? (state.unsavedConfig ? `sha256:${'2'.repeat(64)}` : null);
      const savedRevision = state.savedConfigRevision ??
        (state.unsavedConfig ? `sha256:${'1'.repeat(64)}` : revision);
      await route.fulfill({json: {
      state: state.configSnapshotState ?? 'ready',
      detail: state.configSnapshotState === 'unavailable'
        ? 'Smithproxy configuration parser rejected an optional section'
        : 'Current runtime configuration',
      checked_at_unix_ms: now(),
      last_success_at_unix_ms: now(), view: 'runtime',
      revision,
      saved_revision: savedRevision,
      unsaved: state.unsavedConfig ?? false,
      captures_present: true,
      present_collections: [
        'policy', 'address_objects', 'port_objects', 'proto_objects', 'detection_profiles',
        'content_profiles', 'tls_ca', 'tls_profiles', 'ssh_profiles', 'alg_dns_profiles',
        'routing', 'starttls_signatures', 'detection_signatures', 'script_profiles', 'auth_profiles',
      ].filter(collection => !(state.absentCollections ?? []).includes(collection) &&
        !(collection === 'script_profiles' && state.scriptProfilesPresent === false) &&
        !(collection === 'tls_ca' && state.tlsCaPresent === false) &&
        !(collection === 'starttls_signatures' && state.starttlsSignaturesPresent === false) &&
        !(collection === 'detection_signatures' && state.detectionSignaturesPresent === false)),
      policies: state.emptyPolicies ? [] : [{
        id: 'policy-0', name: 'Policy 1', enabled: true, protocol: 'tcp', sources: ['office'],
        source_ports: ['any'], destinations: ['internet'], destination_ports: ['https'],
        features: ['sinkhole'],
        action: 'accept', nat: state.policyNat ?? '', routing: 'main', tls_profile: 'inspect',
        ssh_profile: 'default-ssh', detection_profile: 'detect', content_profile: 'capture', auth_profile: 'legacy-auth',
        dns_profile: 'resolver', script_profile: 'audit', ingress_role: 'Office', egress_role: 'Outside',
      }, ...(state.secondPolicy ? [{
        id: 'policy-1', name: state.secondPolicyName ?? 'Policy 2', enabled: true, protocol: 'tcp', sources: ['office'],
        source_ports: [], destinations: ['internet'], destination_ports: [], features: [],
        action: 'reject', nat: '', routing: '', tls_profile: '', ssh_profile: '',
        detection_profile: '', content_profile: '', auth_profile: '', dns_profile: '', script_profile: '',
        ingress_role: '', egress_role: '',
      }] : [])],
      addresses: [
        {id: 'address-0', name: 'office', type: 'cidr', type_editable: true, value: '10.0.0.0/24'},
        {id: 'address-1', name: 'internet', type: 'fqdn', value: 'example.test'},
        ...(state.unusedPrimitives
          ? [{id: 'address-2', name: state.unusedAddressName ?? 'unused-branch', type: 'cidr', type_editable: true, value: '198.51.100.0/24'}]
          : []),
      ],
      unmapped_sections: state.unmappedConfigSections ?? [],
      unmapped_paths: state.unmappedConfigPaths ?? [],
      ports: [
        {id: 'port-0', name: 'https', start: 443, end: 443},
        ...(state.unusedPrimitives ? [{id: 'port-1', name: 'unused-admin', start: 9443, end: 9443}] : []),
      ],
      protocols: [
        {id: 'protocol-0', name: 'tcp', number: 6},
        ...(state.unusedPrimitives ? [{id: 'protocol-1', name: 'unused-udp', number: 17}] : []),
      ],
      profiles: [
        {
          id: 'tls-0', name: 'inspect', type: 'tls', private_reference_count: 0, routing: null,
          tls: {
            inspect: true, use_pfs: true, left_use_pfs: true, right_use_pfs: true,
            left_disable_reuse: false, right_disable_reuse: false,
            allow_untrusted_issuers: false, allow_invalid_certificates: false,
            allow_self_signed: false, certificate_transparency: true, ocsp_stapling: true,
            ocsp_mode: 1, ocsp_stapling_mode: 1, block_alpn: false,
            sni_based_certificates: true, ip_based_certificates: true,
            only_custom_certificates: false, no_fallback_bypass: true,
            sni_filter_uses_dns_cache: true, sni_filter_uses_dns_domain_tree: true,
            redirect_warning_ports: [443, 44443], failed_certificate_replacement: true,
            failed_certificate_override: false, failed_certificate_override_timeout: 600,
            failed_certificate_override_timeout_type: 0,
            ssl_key_log: false, client_hello_timeout_ms: 3000, handshake_timeout_ms: 10000,
            sni_bypass: ['private.example', '*.internal.example'],
            client_certificate_action: 'use_configured', alerts: 'unusual',
          },
          detection: null,
          content: null,
          ssh: null,
          dns: null,
          script: null,
          authentication: null,
        },
        {
          id: 'routing-0', name: 'main', type: 'routing', private_reference_count: 0,
          routing: {
            destination_addresses: ['internet'], destination_ports: ['https'],
            load_balancing_method: 'round-robin', rewrite_sni: '', rewrite_sni_to: '',
          },
          tls: null,
          detection: null,
          content: null,
          ssh: null,
          dns: null,
          script: null,
          authentication: null,
        },
        {
          id: 'detection-0', name: 'detect', type: 'detection', private_reference_count: 0,
          routing: null, tls: null,
          detection: {mode: 1, engines_enabled: true, knowledge_base_enabled: false},
          content: null, ssh: null, dns: null, script: null, authentication: null,
        },
        {
          id: 'dns-0', name: 'resolver', type: 'dns', private_reference_count: 0,
          routing: null, tls: null,
          detection: null, content: null, ssh: null,
          dns: {match_request_id: true, randomize_id: true, cached_responses: false},
          script: null, authentication: null,
        },
        {
          id: 'content-0', name: 'capture', type: 'content', private_reference_count: 0,
          routing: null, tls: null,
          detection: null,
          content: {
            write_payload: false, write_format: 'pcap_single', write_limit_client: 0,
            write_limit_server: 0, webhook_enabled: true,
            webhook_locks_traffic: false, ja4_tls_client_hello: true,
            ja4_tls_client_hello_ignores_sni: false, ja4_tls_server_hello: true,
            ja4_http: false, session_filter: 'tcp.port == 443', session_filter_configured: true,
            rules_present: state.contentRulesPresent ?? true,
            rule_count: state.contentRulesPresent === false ? 0 : 2,
            rules: state.contentRulesPresent === false ? [] : [
              {id: 'content-rule-0-0', match: 'secret', replacement: 'masked',
                match_configured: true, replacement_configured: true,
               replacement_has_value: false, fill_length: true, replace_each_nth: 0},
              {id: 'content-rule-0-1', match: 'token', replacement: '',
                match_configured: true, replacement_configured: true,
               replacement_has_value: true, fill_length: false, replace_each_nth: 3},
            ],
          },
          ssh: null, dns: null, script: null, authentication: null,
        },
        {
          id: 'ssh-0', name: 'default-ssh', type: 'ssh', private_reference_count: 0,
          routing: null, tls: null,
          detection: null, content: null,
          ssh: {
            host_key_configured: true, host_key: '/etc/ssh/ssh_host_ed25519_key',
            host_key_policy: 'strict', shell: true,
            exec: false, subsystem: true, pty: true, environment: false,
            local_forward: false, remote_forward: false, x11: false, agent: false,
          },
          dns: null, script: null, authentication: null,
        },
        {
          id: 'script-0', name: 'audit', type: 'script', private_reference_count: 0,
          routing: null, tls: null,
          detection: null, content: null, ssh: null, dns: null,
          script: {runtime: 'python', module_path_configured: true,
            module_path: '/etc/smithproxy/audit.py'}, authentication: null,
        },
        {
          id: 'authentication-0', name: 'legacy-auth', type: 'authentication',
          private_reference_count: 0, routing: null, tls: null,
          detection: null, content: null, ssh: null, dns: null, script: null,
          authentication: {
            authenticate: true, resolve: true, identity_count: 2, deprecated: true,
            identities: [
              {name: 'alice', detection_profile: 'detect', content_profile: '', tls_profile: '',
                alg_dns_profile: ''},
              {name: 'bob', detection_profile: '', content_profile: '', tls_profile: 'inspect',
                alg_dns_profile: ''},
            ],
          },
        }, ...(state.unusedProfile ? [{
          id: 'detection-1', name: 'unused-detection', type: 'detection',
          private_reference_count: state.privateProfileReferences ?? 0, routing: null, tls: null,
          detection: {mode: 0, engines_enabled: false, knowledge_base_enabled: false},
          content: null, ssh: null, dns: null, script: null, authentication: null,
        }] : []),
      ],
      settings: {
        interface_roles: [{
          id: 'interface-role-0', description: 'LAN', match_type: 'if_name',
          match: 'lan*', role: 'Inside',
        }, ...(state.secondInterfaceRole ? [{
          id: 'interface-role-1', description: 'WAN', match_type: 'if_name',
          match: 'wan0', role: 'Outside',
        }] : [])],
        present_groups: [
          'cli', 'web_rating', 'admin', 'tuning', 'socks', 'http_connect', 'http_api', 'webhook',
        ].filter(group => !state.absentSettingsGroups?.includes(group)),
        accept_tproxy: true, accept_redirect: true, accept_socks: false,
        accept_http_connect: true, accept_api: true,
        extended_local_destination_protection: true,
        policy_fail_open: false,
        access_request_fail_open: false,
        workers: {
          plaintext: 2, tls: 4, udp: 1, dtls: 1, quic: 0, socks: 0, http_connect: 1,
          ...state.workerOverrides,
        },
        ports: {plaintext: 50080, tls: 50443, udp: 50080, dtls: 50443, quic: 443, socks: 1080, http_connect: 3128},
        ocsp_status_ttl: 1800, crl_status_ttl: 86400,
        logging: {
          default_write_payload: false, payload_directory: '/var/lib/payloads',
          payload_directory_configured: true, pcap_single_quota: 100,
          level: 6, file_configured: true, file: '/var/log/smithproxy.log', console: true,
          ssl_key_file_configured: true, ssl_key_file: '/var/log/smithproxy.keys',
          syslog_server_configured: false, syslog_server: '', syslog_port: 514, syslog_facility: 23,
          syslog_level: 6, syslog_family: 4,
        },
        auxiliary: {
          udp_quick_port_count: 1, udp_quick_ports: ['0'], certificates_path_configured: true,
          certificates_path: '/etc/smithproxy/certs',
          certificate_password_configured: true, certificate_password: 'private-ca-password',
          certificate_transparency_log_configured: true,
          certificate_transparency_log: '/etc/smithproxy/ct.log',
          custom_certificate_fallback_directory_configured: true,
          custom_certificate_fallback_directory: '/var/lib/smithproxy/custom-certs',
          ca_bundle_path_configured: true, ca_bundle_path: '/etc/ssl/certs',
          ca_bundle_file_configured: false, ca_bundle_file: '',
          messages_directory_configured: true, messages_directory: '/etc/smithproxy/messages',
          payload_file_prefix_configured: false, payload_file_prefix: '',
          payload_file_suffix_configured: false, payload_file_suffix: '',
          cli_ssh_enabled: true, cli_ssh_address: '127.0.0.1', cli_ssh_port: 2200,
          cli_ssh_bind_interface_configured: false, cli_ssh_bind_interface: '',
          web_rating_key_configured: false, web_rating_key: '',
          admin_group_configured: true, admin_group: 'smithproxy-admin',
          tuning: {
            host_buffer_min: 2048, host_buffer_max_multiplier: 1024, host_write_full: 200000,
            host_io_batch: 262144, tls_write_chunk: 20480, quic_listener_receive_buffer: 1048576,
            quic_inbox_packets: 4096, quic_inbox_bytes: 16777216, host_open_timeout: 7,
            host_idle_timeout: 3600, neighbor_cache_size: 8000,
          },
          thread_pool_logging: false, socks_async_dns: true,
          socks_ip_version_mixing: true, socks_prefer_ipv6: false,
          socks_proxy_authorization: false, http_connect_proxy_authorization: false,
        },
        tls_autodetect: true, tls_autodetect_harder: false, kernel_tls: false,
        nameserver_count: 2, nameservers: ['192.0.2.53', '2001:db8::53'],
        http_api: {
          key_count: 1, keys: ['backend-secret-value'], allowed_ip_count: 1, allowed_ips: ['127.0.0.1'],
          key_timeout: 3600, port: 55555, key_extend_on_access: true,
          loopback_only: true, pam_login: false, allow_api_header: false,
          bind_address_configured: true, bind_address: '127.0.0.1',
          bind_interface_configured: false, bind_interface: '',
        },
        webhook: {
          enabled: false, tls_verify: true, synchronous_mode: false,
          url_configured: false, url: '', sift_enabled: false,
          sift_url_configured: true, sift_url: 'https://sift.example',
          sift_tenant_configured: true, sift_tenant: 'tenant',
          sift_instance_configured: false, sift_instance: '',
          sift_payload_limit_per_direction: 262144, sift_lored_mode: 'disabled',
          sift_lored_include_url: false, hostid_configured: false,
          hostid: '', bind_interface_configured: false, bind_interface: '',
          api_override: false, ping_interval: 120,
          nbr_update_interval: 900, nbr_tag_refresh_age: 300, task_debug: false,
          task_debug_dump: false,
        },
      },
      networking: {
        table: 'smithproxy_networkd', control_socket: '/run/networkd/control.sock',
        placement: 'before', interfaces: ['-'],
        tenant_index: 3, tenant_ranges: ['10.0.0.0/8'],
        tcp_all: true, udp_all: false, ipv6_udp: true,
        tcp_ports: state.emptyNetworkingPortLists ? [] : [80],
        tls_ports: state.emptyNetworkingPortLists ? [] : [443],
        udp_ports: state.emptyNetworkingPortLists ? [] : [53],
        dtls_ports: state.emptyNetworkingPortLists ? [] : [4433],
        drop_udp_ports: state.emptyNetworkingPortLists ? [] : [443],
        redirect_tcp_port: 51080, redirect_tls_port: 51443,
        redirect_dns_port: 51053, redirect_exempt_uids: [0], redirect_exempt_lan: false,
        bypass: [{id: 'network-bypass-0', source: '10.0.0.0/8',
          destination: '192.0.2.10', port: 443},
          ...(state.secondBypassRule ? [{id: 'network-bypass-1', source: '10.1.0.0/16',
            destination: '192.0.2.20', port: 80}] : [])],
        manage_routing: true, manage_sysctls: true, routing_table: 100,
        routing_priority: 10000, forwarding: true, nonlocal_bind: true,
        tcp_low_latency: true, tcp_syn_retries: 3, mark: 1, mask: 255,
        blackhole_max_ttl_ms: 86400000,
      },
      debug: {
        log_data_crc: false, log_sockets: false, log_online_cx_name: false,
        log_srclines: false, log_srclines_always: false, module_override_count: 1,
        module_overrides: [{name: 'proxy', kind: 'integer', value: 6}],
      },
      captures: {
        editable: state.captureEditable ?? true,
        local: {
          enabled: false, directory_configured: true, directory: '/var/lib/captures',
          file_prefix_configured: true, file_prefix: 'capture-',
          file_suffix_configured: true, file_suffix: '.pcap', format: 'pcap_single', quota_mib: 1024,
        },
        remote: {
          enabled: false, tunnel_type: 'gre', gre_format: 'traffic',
          destination_configured: false, destination: '', ttl: 1,
          bind_interface_configured: false, bind_interface: '',
        },
        calculate_checksums: true,
        metadata: true,
        statistics: false,
        transport: true,
        protocol_events: false,
      },
      security_assets: state.emptySecurityAssets ? {
        certificate_authorities: [], certificate_authority_count: 0, certificate_authority_path_count: 0,
        starttls_signature_count: 0, starttls_flow_step_count: 0,
        detection_signature_count: 0, detection_flow_step_count: 0, signatures: [],
      } : {
        certificate_authorities: [{id: 'certificate-authority-0', name: 'default', path_configured: true,
          path: '/etc/smithproxy/default-ca.pem'}],
        certificate_authority_count: 1, certificate_authority_path_count: 1,
        starttls_signature_count: 1, starttls_flow_step_count: 2,
        detection_signature_count: 1, detection_flow_step_count: 1,
        signatures: [
          {
            id: 'starttls-signature-0', kind: 'starttls', category: 'mail', name: 'smtp/starttls',
            side: 'client', severity: 0, group: '', enables: '', engine: '',
            flow: [
              {id: 'starttls-signature-0-flow-0', side: 'r', type: 'regex', expression_configured: true,
               expression: '^STARTTLS\r?\n(?:250[ -].*\n)*$', bytes_start: 0, bytes_max: 16},
              {id: 'starttls-signature-0-flow-1', side: 'w', type: 'regex', expression_configured: true,
               expression: '^220', bytes_start: 0, bytes_max: 512},
            ],
          },
          {
            id: 'detection-signature-0', kind: 'detection', category: 'www', name: 'http/request',
            side: 'client', severity: 4, group: 'base', enables: 'http', engine: 'http1',
            flow: [{
              id: 'detection-signature-0-flow-0', side: 'r', type: 'regex', expression_configured: true,
              expression: '^GET ', bytes_start: 0, bytes_max: 200,
            }],
          },
        ],
      },
      augment_support: Boolean(state.valueOrigins),
      value_origins: state.valueOrigins ?? [],
      }});
    });
  }
}

async function expectNoWcagViolations(page: Page): Promise<void> {
  const result = await new AxeBuilder({page})
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa'])
    .analyze();
  const summary = result.violations.map(violation =>
    `${violation.id}: ${violation.help} (${violation.nodes.length} node${violation.nodes.length === 1 ? '' : 's'})`,
  ).join('\n');
  expect(result.violations, summary).toEqual([]);
}

test('keeps disabled and pending policy state visible in compact rows', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', secondPolicy: true,
    initialDraftChanges: [{path: 'policy.[1].disabled', value: true}],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const policies = page.getByRole('group', {name: 'Policies', exact: true});
  const changed = policies.getByRole('button', {name: /^Policy 2 /});
  for (const width of [320, 621, 900]) {
    await page.setViewportSize({width, height: 800});
    await expect(changed.getByText('Disabled', {exact: true})).toBeVisible();
    await expect(changed.getByText('Pending', {exact: true})).toBeVisible();
    await expect(policies.getByText('Enabled', {exact: true})).toBeHidden();
    expect(await policies.evaluate(el => el.scrollWidth <= el.clientWidth), String(width)).toBe(true);
  }
});

test('keeps both policy endpoints visible across the sidebar breakpoint', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true, false);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const table = page.getByRole('group', {name: 'Policies', exact: true});
  for (const width of [480, 620, 621, 768, 900]) {
    await page.setViewportSize({width, height: 800});
    await expect(table.getByText('Destination', {exact: true})).toBeVisible();
    await expect(table.getByRole('button', {name: /Policy 1 office internet accept/i})).toBeVisible();
    expect(await table.evaluate(el => el.scrollWidth <= el.clientWidth), String(width)).toBe(true);
  }
});

test('keeps policy fields and actions reachable on short phones', async ({page}) => {
  await page.setViewportSize({width: 568, height: 320});
  await mockSystemApi(page, {smithproxy: 'ready', consoleReady: true}, true, false);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  const body = editor.locator('.drawer-body');
  await expect(body.locator('.edit-lock-note')).toBeInViewport({ratio: 0.99});
  await editor.getByRole('button', {name: 'Edit', exact: true}).click();
  await expect.poll(() => body.evaluate(el => el.clientHeight - parseFloat(getComputedStyle(el).paddingTop)
    - parseFloat(getComputedStyle(el).paddingBottom))).toBeGreaterThan(40);
  await editor.locator('.drawer-head').getByRole('button', {name: 'Cancel', exact: true}).click();
  await expect(page.getByPlaceholder('Search configuration')).toBeVisible();
});

test('offers the slide-out CLI only when a real broker capability is available', async ({page}) => {
  const cliInputs: Array<string | Buffer> = [];
  let cliConnections = 0;
  await page.routeWebSocket('**/api/v1/console', socket => {
    cliConnections += 1;
    socket.onMessage(message => cliInputs.push(message));
  });
  await mockSystemApi(page, {smithproxy: 'ready', consoleReady: true}, true, false);
  await page.goto('/');

  const consoleRegion = page.getByRole('region', {name: 'Smithproxy CLI console'});
  const toggle = consoleRegion.getByRole('button', {name: /Console/u});
  await expect(consoleRegion).toBeVisible();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await editor.getByRole('button', {name: 'Open object in CLI'}).click();
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  const objectConsole = editor.getByRole('region', {name: 'Object CLI console'});
  await expect(objectConsole).toBeVisible();
  await expect(objectConsole.getByLabel('Interactive Smithproxy terminal')).toBeVisible();
  await expect.poll(() => cliInputs.at(-1)?.toString())
    .toBe('configure engine\redit policy\redit [0]\r');

  // Reopening an object creates a new isolated CLI session and cannot reuse
  // a location left behind in either the global or previous object console.
  await editor.getByRole('button', {name: 'Close object CLI panel'}).click();
  await expect(objectConsole).toHaveCount(0);
  await editor.getByRole('button', {name: 'Open object in CLI'}).click();
  await expect.poll(() => cliConnections).toBe(2);
  await expect.poll(() => cliInputs.length).toBe(2);
  expect(cliInputs.at(-1)?.toString()).toBe('configure engine\redit policy\redit [0]\r');

  // Reconnecting inside the same drawer must also navigate from the CLI root.
  await objectConsole.getByRole('button', {name: 'Disconnect'}).click();
  await objectConsole.getByRole('button', {name: 'Reconnect'}).click();
  await expect.poll(() => cliConnections).toBe(3);
  await expect.poll(() => cliInputs.map(input => input.toString())).toEqual(
    Array(3).fill('configure engine\redit policy\redit [0]\r'),
  );

  for (const [width, height] of [[568, 320], [375, 640]]) {
    await page.setViewportSize({width, height});
    await objectConsole.scrollIntoViewIfNeeded();
    await expect(objectConsole).toBeInViewport({ratio: 0.99});
    const body = editor.locator('.drawer-body');
    await body.scrollIntoViewIfNeeded();
    await expect(body).toBeInViewport({ratio: 0.99});
    const close = editor.locator('.drawer-foot').getByRole('button', {name: 'Close', exact: true});
    await close.click({trial: true});
  }
  await editor.getByRole('button', {name: 'Close object CLI panel'}).click();
  await expect(page.getByPlaceholder('Search configuration')).toBeVisible();
});

test('keeps terminal Escape inside the CLI while reviewing search results', async ({page}) => {
  const inputs: string[] = [];
  await page.routeWebSocket('**/api/v1/console', socket => {
    socket.onMessage(message => inputs.push(message.toString()));
  });
  await mockSystemApi(page, {smithproxy: 'ready', consoleReady: true}, true, false);
  await page.goto('/');
  const search = page.getByPlaceholder('Search configuration');
  await search.fill('office');
  const results = page.getByRole('group', {name: 'Search results'});
  await expect(results).toBeVisible();
  const cli = page.getByRole('region', {name: 'Smithproxy CLI console'});
  await cli.getByRole('button', {name: /Console/}).click();
  await expect(cli.getByText('Connected', {exact: true})).toBeVisible();
  const input = cli.locator('textarea');
  await input.press('Escape');
  await expect.poll(() => inputs).toContain('\x1b');
  await expect(results).toBeVisible();
  await expect(input).toBeFocused();
  await search.press('Escape');
  await expect(results).toHaveCount(0);
});

test('reconnects the CLI after the broker closes a session', async ({page}) => {
  await page.setViewportSize({width: 320, height: 640});
  let cliConnections = 0;
  await page.routeWebSocket('**/api/v1/console', socket => {
    cliConnections += 1;
    if (cliConnections === 1) void socket.close({code: 1011, reason: 'Test broker restart'});
  });
  await mockSystemApi(page, {smithproxy: 'ready', consoleReady: true}, true, false);
  await page.goto('/');

  const consoleRegion = page.getByRole('region', {name: 'Smithproxy CLI console'});
  await consoleRegion.getByRole('button', {name: /Console/u}).click();
  const reconnect = consoleRegion.getByRole('button', {name: 'Reconnect', exact: true});
  await expect(reconnect).toBeVisible();

  const status = consoleRegion.locator('.state');
  await expect(status).toHaveText('Closed');
  expect(await status.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await reconnect.click();
  await expect.poll(() => cliConnections).toBe(2);
  await expect(consoleRegion.getByText('Connected', {exact: true})).toBeVisible();
  expect(await status.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await consoleRegion.getByRole('button', {name: 'Collapse console'}).click();
  await expect(status).toHaveText('Connected');
});

test('opens the object CLI after a failed terminal import without losing the path', async ({page}) => {
  const errors: string[] = [];
  const inputs: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.routeWebSocket('**/api/v1/console', socket => {
    socket.onMessage(message => inputs.push(message.toString()));
  });
  await mockSystemApi(page, {smithproxy: 'ready', consoleReady: true}, true, false);
  await page.route('**/assets/xterm-*.js', route => route.abort(), {times: 1});
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  await page.getByRole('button', {name: 'Open object in CLI'}).click();
  const cli = page.getByRole('region', {name: 'Object CLI console'});
  await expect(cli.getByText('Load failed')).toBeVisible();
  await cli.getByRole('button', {name: 'Reconnect'}).click();
  await expect.poll(() => inputs).toEqual(['configure engine\redit policy\redit [0]\r']);
  expect(errors).toEqual([]);
});

test('offers recovery when the terminal module fails to load', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', consoleReady: true}, true, false);
  await page.routeWebSocket('**/api/v1/console', () => {});
  await page.route('**/assets/xterm-*.js', route => route.abort(), {times: 1});
  await page.goto('/');
  const cli = page.getByRole('region', {name: 'Smithproxy CLI console'});
  await cli.getByRole('button', {name: 'Expand console'}).click();
  await expect(cli.getByText('Load failed')).toBeVisible();
  await cli.getByRole('button', {name: 'Reconnect'}).click();
  await expect(cli.getByText('Connected', {exact: true})).toBeVisible();
});

test('keeps search focus when the CLI terminal finishes loading late', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', consoleReady: true}, true, false);
  await page.routeWebSocket('**/api/v1/console', () => {});
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  await page.route('**/assets/xterm-*.js', async route => {
    await pending;
    await route.continue();
  });
  await page.goto('/');
  const cli = page.getByRole('region', {name: 'Smithproxy CLI console'});
  const search = page.getByPlaceholder('Search configuration');
  try {
    await cli.getByRole('button', {name: 'Expand console'}).click();
    await expect(cli.getByText('Loading…')).toBeVisible();
    await search.fill('off');
  } finally {
    release();
  }
  await expect(cli.getByText('Connected', {exact: true})).toBeVisible();
  await page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => resolve())));
  await expect(search).toBeFocused();
  await page.keyboard.type('ice');
  await expect(search).toHaveValue('office');
});

test('keeps the collapsed console compact and toggles it with Backquote', async ({page}) => {
  let connections = 0;
  await page.routeWebSocket('**/api/v1/console', () => { connections += 1; });
  await mockSystemApi(page, {smithproxy: 'ready', consoleReady: true}, true, false);
  await page.goto('/');

  const consoleRegion = page.getByRole('region', {name: 'Smithproxy CLI console'});
  const toggle = consoleRegion.getByRole('button', {name: /Console/u});
  await expect(consoleRegion).toHaveCSS('height', '31px');

  for (const width of [320, 620, 621, 768, 900, 901, 1280]) {
    await page.setViewportSize({width, height: 640});
    const main = await page.locator('.main').boundingBox();
    const status = await page.locator('.statusbar').boundingBox();
    const consoleBox = await consoleRegion.boundingBox();
    expect(consoleBox!.x, String(width)).toBe(main!.x);
    expect(consoleBox!.y + consoleBox!.height, String(width)).toBeCloseTo(status!.y);
  }

  await toggle.dispatchEvent('keydown', {
    code: 'Backquote', isComposing: true, bubbles: true, composed: true,
  });
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await page.keyboard.press('`');
  await expect(toggle).toHaveAttribute('aria-expanded', 'true');
  await expect(consoleRegion.locator('.xterm')).toBeVisible();
  const input = consoleRegion.locator('.xterm-helper-textarea');
  await expect(input).toBeFocused();
  await page.keyboard.press('`');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
  await expect(toggle).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(consoleRegion.getByRole('button', {name: 'Expand console'})).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(input).not.toBeFocused();
  await toggle.press('Enter');
  await expect(input).toBeFocused();
  await page.setViewportSize({width: 568, height: 320});
  await expect.poll(async () => {
    const cli = await consoleRegion.boundingBox();
    const status = await page.locator('.statusbar').boundingBox();
    return cli!.y + cli!.height - status!.y;
  }).toBeCloseTo(0);
  await expect(consoleRegion.locator('.xterm-screen')).toBeInViewport({ratio: 0.99});
  expect(connections).toBe(1);
  await page.keyboard.press('`');
  await expect(toggle).toBeFocused();

  // Backquote remains available as ordinary text inside configuration forms.
  const search = page.getByPlaceholder('Search configuration');
  await search.focus();
  await page.keyboard.press('`');
  await expect(search).toHaveValue('`');
  await expect(toggle).toHaveAttribute('aria-expanded', 'false');
});

test('keeps drawer actions above the collapsed CLI console', async ({page}) => {
  await page.setViewportSize({width: 1280, height: 900});
  await mockSystemApi(page, {smithproxy: 'ready', consoleReady: true}, true, false);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();

  const drawer = page.getByRole('dialog', {name: 'Edit Policy 1'});
  const consoleRegion = page.getByRole('region', {name: 'Smithproxy CLI console'});
  const [drawerBox, consoleBox] = await Promise.all([drawer.boundingBox(), consoleRegion.boundingBox()]);

  expect(drawerBox).not.toBeNull();
  expect(consoleBox).not.toBeNull();
  expect(drawerBox!.y + drawerBox!.height).toBeLessThanOrEqual(consoleBox!.y);
  await expect(drawer.locator('.drawer-foot')).toBeInViewport();
});

test('does not imply CLI access when the broker capability is absent', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true, false);
  await page.goto('/');
  await expect(page.getByRole('region', {name: 'Smithproxy CLI console'})).toHaveCount(0);
});

test('requires an explicit edit decision before live configuration fields can change', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true, false);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();

  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  const name = editor.getByLabel('Name');
  const action = editor.getByLabel('Action', {exact: true});
  const edit = editor.getByRole('button', {name: 'Edit', exact: true});
  await expect(editor.getByText('View policy', {exact: true})).toBeVisible();
  await expect(editor.getByText('Protected configuration view')).toBeVisible();
  await expect(editor.getByText(/Select Edit before changing this configuration/u)).toBeVisible();
  await expect(name).toHaveAttribute('readonly', '');
  await expect(action).toBeDisabled();
  await expect(edit).toBeFocused();
  await expect(editor.getByRole('button', {name: 'Save to draft'})).toHaveCount(0);
  await expect(editor.getByRole('button', {name: 'office', exact: true})).toBeEnabled();

  await edit.click();
  await expect(editor.getByText('Edit policy', {exact: true})).toBeVisible();
  await expect(name).toBeEditable();
  await expect(action).toBeEnabled();
  await expect(name).not.toBeFocused();
  await expect(editor.getByRole('button', {name: 'Close Policy 1'})).toBeFocused();
  await expect(editor.locator('.drawer-head').getByRole('button', {name: 'Save to draft'})).toBeVisible();
  await expect(editor.locator('.drawer-head').getByRole('button', {name: 'Cancel'})).toBeVisible();
  await expect(editor.locator('.drawer-foot').getByRole('button', {name: 'Save to draft'})).toHaveCount(0);
  await expect(editor.locator('.drawer-foot').getByRole('button', {name: 'Cancel'})).toHaveCount(0);
  await expectNoWcagViolations(page);
});

test('opens management settings at the selected protected configuration group', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true, false);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Administrators', exact: true}).click();

  await page.getByRole('button', {name: 'Open access settings'}).click();
  let editor = page.getByRole('dialog', {name: 'Edit System settings'});
  await expect(editor.getByText('Protected configuration view')).toBeVisible();
  await expect(editor.getByRole('button', {name: 'Edit', exact: true})).toBeVisible();
  await expect(editor.getByRole('group', {name: 'Management API'})).toBeInViewport();
  await expect(editor.getByLabel('API listener')).toBeDisabled();
  await editor.getByRole('button', {name: 'Close System settings'}).click();

  await page.getByRole('button', {name: 'Integrations', exact: true}).click();
  await page.getByRole('button', {name: 'Open webhook settings'}).click();
  editor = page.getByRole('dialog', {name: 'Edit System settings'});
  await expect(editor.getByText('Protected configuration view')).toBeVisible();
  await expect(editor.getByRole('button', {name: 'Edit', exact: true})).toBeVisible();
  await expect(editor.getByRole('group', {name: 'Webhook integration'})).toBeInViewport();
  await expect(editor.getByLabel('Webhook', {exact: true})).toBeDisabled();
});

test('keeps system section shortcuts accessible while editing on a phone', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  await page.setViewportSize({width: 390, height: 780});
  await page.getByRole('button', {name: 'Open traffic settings'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  const nav = editor.getByRole('navigation', {name: 'System settings sections'});
  expect(await nav.evaluate(bar => bar.scrollHeight <= bar.clientHeight)).toBe(true);
  await expect(nav.getByRole('button', {name: 'Listeners'})).toBeInViewport({ratio: 1});
  await expect(nav).toBeInViewport({ratio: 1});
  const body = editor.locator('.drawer-body');
  for (const width of [621, 900, 901, 1024, 1280]) {
    await page.setViewportSize({width, height: 780});
    await expect.poll(() => body.evaluate(el => el.scrollWidth <= el.clientWidth), String(width)).toBe(true);
  }
  await page.setViewportSize({width: 320, height: 780});
  for (const selector of ['.topbar h1', '.drawer-head', '.drawer-title h2']) {
    const heading = page.locator(selector);
    await expect(heading).toBeVisible();
    expect(await heading.evaluate(node => node.scrollWidth <= node.clientWidth), selector).toBe(true);
  }
  await nav.getByRole('button', {name: 'Listeners'}).press('Enter');
  const port = editor.getByLabel('Plaintext port');
  await expect(port).toBeInViewport();
  await page.keyboard.press('Tab');
  await expect(port).toBeFocused();
  await expect(editor.locator('.drawer-foot')).toBeHidden();
  await port.fill('8123');
  await expect(editor.getByRole('status')).toHaveText('Unsaved changes');
  await expect(editor.getByRole('status')).toBeInViewport();
  await nav.getByRole('button', {name: 'Diagnostics'}).press('Space');
  await expect(editor.locator('summary').filter({hasText: 'Developer diagnostics'})).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(editor.getByLabel('Payload CRC logging')).toBeFocused();
  await expect(editor.getByLabel('Payload CRC logging')).toBeInViewport();
  await expect(nav).toBeInViewport({ratio: 1});
  await nav.getByRole('button', {name: 'Listeners'}).click();
  await expect(port).toBeInViewport();
  await expect(port).toHaveValue('8123');
});

test('cycles keyboard focus through expanded and collapsed diagnostics', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  await page.getByRole('button', {name: 'Open traffic settings'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  const summary = editor.locator('summary').filter({hasText: 'Developer diagnostics'});
  const first = editor.getByRole('button', {name: 'Cancel', exact: true});
  await expect(first).toBeVisible();
  await first.focus();
  await page.keyboard.press('Shift+Tab');
  await expect(summary).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(first).toBeFocused();

  await summary.focus();
  await page.keyboard.press('Enter');
  const crc = editor.getByLabel('Payload CRC logging');
  await expect(crc).toBeVisible();
  await page.keyboard.press('Tab');
  await expect(crc).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(summary).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(editor.getByLabel('Webhook bind interface')).toBeFocused();
});

test('opens each system status card at its protected configuration group', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true, false);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Performance tuning', exact: true})).toHaveCount(0);

  const traffic = page.getByRole('article').filter({hasText: 'Traffic admission'});
  await expect(traffic).toContainText('SOCKSDisabled');
  await expect(traffic.locator('.danger')).toHaveText('Anonymous access');

  const shortcuts = [
    ['Open traffic settings', 'Traffic admission', 'TPROXY listener'],
    ['Open worker settings', 'Worker capacity', 'Plaintext workers'],
    ['Open listener settings', 'Listener endpoints', 'Plaintext port'],
    ['Open logging settings', 'Logging and payloads', 'Log level'],
    ['Open administration settings', 'Local administration', 'SSH port'],
    ['Open resolver settings', 'Name resolution', 'Nameservers'],
    ['Open certificate settings', 'Certificate resources', 'Certificates path'],
    ['Open resource settings', 'Supporting resources', 'Message assets'],
    ['Open tuning settings', 'Performance tuning', 'Initial host buffer (bytes)'],
  ] as const;

  for (const [buttonName, groupName, fieldName] of shortcuts) {
    await page.getByRole('button', {name: buttonName}).click();
    const editor = page.getByRole('dialog', {name: 'Edit System settings'});
    await expect(editor.getByText('Protected configuration view')).toBeVisible();
    await expect(editor.getByRole('group', {name: groupName})).toBeInViewport();
    const field = editor.getByLabel(fieldName, {exact: true});
    await expect(field).toBeVisible();
    expect(await field.evaluate(element => {
      const controls = element.matches('input, select, textarea, button')
        ? [element] : [...element.querySelectorAll('input, select, textarea, button')];
      return controls.length > 0 && controls.every(control =>
        (control as HTMLInputElement).readOnly || (control as HTMLInputElement).disabled);
    })).toBe(true);
    await editor.getByRole('button', {name: 'Close System settings'}).click();
  }
});

test('loads authenticated runtime configuration and saves an atomic policy draft', async ({page}) => {
  test.setTimeout(45_000);
  const state: MockState = {smithproxy: 'ready'};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(page.getByLabel('Policy inventory summary')).toHaveCount(0);
  await expect(page.getByText('Showing 1 of 1', {exact: true})).toBeVisible();
  const policyRow = page.getByRole('button', {name: /Policy 1 office internet accept/i});
  await expect(policyRow).toBeVisible();
  await expect(policyRow).toContainText('TLS inspect');
  await expect(policyRow).toContainText('tcp · any → https');
  await policyRow.click();
  let editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(editor.getByRole('status')).toBeEmpty();
  await expect(editor.getByRole('heading', {name: 'Identity and outcome'})).toBeVisible();
  await expect(editor.getByRole('heading', {name: 'Traffic match'})).toBeVisible();
  await expect(editor.getByRole('heading', {name: 'Inspection pipeline'})).toBeAttached();
  const inspection = editor.locator('section[aria-labelledby^="policy-inspection-"]');
  await expect(inspection.locator('label')).toHaveText([
    'TLS profile', 'Content profile', 'Detection profile', 'Routing profile',
    'SSH profile', 'DNS ALG profile', 'Script profile',
  ]);
  await expect(editor.getByRole('button', {name: 'office', exact: true})).toContainText('CIDR');
  await expect(editor.getByRole('button', {name: 'internet', exact: true})).toContainText('FQDN');
  await editor.getByRole('button', {name: 'internet', exact: true}).click();
  const fqdnEditor = page.getByRole('dialog', {name: 'Edit internet'});
  await expect(fqdnEditor).toBeVisible();
  await expect(fqdnEditor.locator('.address-insight')).toContainText('best-effort DNS check');
  await fqdnEditor.getByRole('button', {name: 'Evaluate'}).click();
  await expect(fqdnEditor.locator('.address-insight')).toContainText(
    'example.test resolves to 192.0.2.10, 2001:db8::10.',
  );
  expect(state.dnsLookupRequests).toEqual(['example.test']);
  await fqdnEditor.getByRole('button', {name: 'Cancel'}).click();
  await expect(fqdnEditor).not.toBeVisible();
  await editor.getByLabel('Name').fill('');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText('Name must contain 1 through 128 characters.')).toBeVisible();
  await expect(editor.getByLabel('Name')).toBeFocused();
  await editor.getByLabel('Name').fill('Office outbound');
  await editor.locator('#policy-enabled-policy-0').uncheck();
  await setReferenceList(editor, 'Destinations', ['office', 'internet']);
  await setReferenceList(editor, 'Source ports', ['any', 'https']);
  const features = editor.getByRole('group', {name: 'Features'});
  await features.getByLabel('sink-all').check();
  await features.getByLabel('statistics').check();
  await features.getByLabel('Legacy: sinkhole').uncheck();
  await editor.getByLabel('NAT', {exact: true}).selectOption('auto');
  const action = editor.getByLabel('Action');
  await action.selectOption('reject');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();
  const updatedPolicyRow = page.getByRole('button', {name: /Office outbound office office, internet reject/i});
  await expect(updatedPolicyRow).toContainText('office, internet');
  await expect(updatedPolicyRow).not.toContainText('office +1');
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await updatedPolicyRow.click();
  editor = page.getByRole('dialog', {name: 'Edit Office outbound'});
  await editor.getByRole('button', {name: /tcp/i}).click();
  const protocolEditor = page.getByRole('dialog', {name: 'Edit tcp'});
  await expect(protocolEditor).toBeVisible();
  await protocolEditor.getByLabel('IP protocol number').fill('17');
  await protocolEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(protocolEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await editor.getByRole('group', {name: 'Destination ports', exact: true})
    .getByRole('button', {name: 'https', exact: true}).click();
  const portEditor = page.getByRole('dialog', {name: 'Edit https'});
  await expect(portEditor).toBeVisible();
  await portEditor.getByLabel('Start').fill('9000');
  await portEditor.getByLabel('End').fill('8000');
  await portEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(portEditor.getByText(/valid port range from 0 to 65535/i)).toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await portEditor.getByLabel('Start').fill('8443');
  await portEditor.getByLabel('End').fill('8443');
  await portEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(portEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await editor.getByRole('button', {name: 'inspect', exact: true}).click();
  const tlsEditor = page.getByRole('dialog', {name: 'Edit inspect'});
  await expect(tlsEditor).toBeVisible();
  await expect(tlsEditor.getByLabel('Allow invalid certificates')).toHaveValue('false');
  await tlsEditor.getByLabel('Client hello timeout').fill('0');
  await tlsEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(tlsEditor.getByText(
    'Client hello timeout must be a whole number from 1 through 2147483647 ms.',
  )).toBeVisible();
  await expect(tlsEditor.getByLabel('Client hello timeout')).toBeFocused();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await tlsEditor.getByLabel('Client hello timeout').fill('4000');
  await tlsEditor.getByLabel('Allow invalid certificates').selectOption('true');
  await tlsEditor.getByLabel('Downstream PFS').selectOption('false');
  await tlsEditor.getByLabel('OCSP certificate checks').selectOption('2');
  await tlsEditor.getByLabel('OCSP stapling policy').selectOption('2');
  await setTlsWarningPorts(tlsEditor, ['443', '8443']);
  await tlsEditor.getByLabel('Certificate failure override').selectOption('true');
  await tlsEditor.getByLabel('Override timeout', {exact: true}).fill('900');
  await tlsEditor.getByLabel('Override timeout behavior').selectOption('1');
  await tlsEditor.getByLabel('Alerts').selectOption('all');
  await tlsEditor.getByLabel('SNI bypass name 1', {exact: true}).fill('internal.example');
  await tlsEditor.getByLabel('SNI bypass name 2', {exact: true}).fill('*.private.example');
  await tlsEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(tlsEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await editor.getByRole('button', {name: 'capture', exact: true}).click();
  const contentEditor = page.getByRole('dialog', {name: 'Edit capture'});
  await expect(contentEditor.getByRole('group', {name: 'Payload capture'})).toBeVisible();
  await expect(contentEditor.getByRole('group', {name: 'Webhook delivery'})).toBeVisible();
  await expect(contentEditor.getByRole('group', {name: 'Traffic fingerprints'})).toBeVisible();
  await expect(contentEditor.getByRole('group', {name: 'Session scope and content rules'})).toBeVisible();
  await contentEditor.getByLabel('Payload capture').selectOption('true');
  await contentEditor.getByLabel('Capture format').selectOption('smcap');
  await contentEditor.getByLabel('Webhook traffic lock').selectOption('true');
  await contentEditor.getByLabel('JA4 HTTP').selectOption('true');
  await contentEditor.getByLabel('Session filter', {exact: true}).fill('policy == "office-secret"');
  await contentEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(contentEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await editor.getByRole('button', {name: 'default-ssh', exact: true}).click();
  const sshEditor = page.getByRole('dialog', {name: 'Edit default-ssh'});
  await expect(sshEditor.getByRole('group', {name: 'Upstream host identity'})).toBeVisible();
  await expect(sshEditor.getByRole('group', {name: 'Session permissions'})).toBeVisible();
  await expect(sshEditor.getByRole('group', {name: 'Forwarding permissions'})).toBeVisible();
  await expect(sshEditor.getByLabel('Host key', {exact: true}))
    .toHaveValue('/etc/ssh/ssh_host_ed25519_key');
  await sshEditor.getByLabel('Host key', {exact: true}).fill('/etc/smithproxy/new-host-key');
  await sshEditor.getByLabel('Upstream host-key policy').selectOption('accept-new');
  await sshEditor.getByLabel('Exec').selectOption('pass');
  await sshEditor.getByLabel('Local forwarding').selectOption('pass');
  await sshEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(sshEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await editor.getByRole('button', {name: 'audit', exact: true}).click();
  const scriptEditor = page.getByRole('dialog', {name: 'Edit audit'});
  await expect(scriptEditor.getByRole('group', {name: 'Script execution'})).toBeVisible();
  await expect(scriptEditor.getByLabel('Module path', {exact: true}))
    .toHaveValue('/etc/smithproxy/audit.py');
  await scriptEditor.getByLabel('Module path', {exact: true}).fill('/opt/smithproxy/new-audit.py');
  await scriptEditor.getByLabel('Runtime').selectOption('go');
  await scriptEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(scriptEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await editor.getByRole('button', {name: 'detect', exact: true}).click();
  const detectionEditor = page.getByRole('dialog', {name: 'Edit detect'});
  await expect(detectionEditor.getByRole('group', {name: 'Detection pipeline'})).toBeVisible();
  await detectionEditor.getByLabel('Detection phase').selectOption('2');
  await detectionEditor.getByLabel('L7 engines').selectOption('false');
  await detectionEditor.getByLabel('Knowledge base').selectOption('true');
  await detectionEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(detectionEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await editor.getByRole('button', {name: 'resolver', exact: true}).click();
  const dnsEditor = page.getByRole('dialog', {name: 'Edit resolver'});
  await expect(dnsEditor.getByRole('group', {name: 'DNS transaction handling'})).toBeVisible();
  await dnsEditor.getByLabel('Match request ID').selectOption('false');
  await dnsEditor.getByLabel('Randomize upstream ID').selectOption('false');
  await dnsEditor.getByLabel('Cached responses').selectOption('true');
  await dnsEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(dnsEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await editor.getByRole('button', {name: 'main', exact: true}).click();
  let routingEditor = page.getByRole('dialog', {name: 'Edit main'});
  await expect(routingEditor.getByRole('group', {name: 'Upstream destinations'})).toBeVisible();
  await expect(routingEditor.getByRole('group', {name: 'SNI rewriting'})).toBeVisible();
  const routingAddresses = routingEditor.getByRole('group', {name: 'Destination addresses'});
  await routingAddresses.getByLabel('Select value to add to Destination addresses').selectOption('office');
  await routingAddresses.getByRole('button', {name: 'Add to Destination addresses'}).click();
  await routingEditor.getByLabel('Load balancing').selectOption('sticky-l4');
  await routingEditor.getByLabel('Rewrite SNI match').fill('old.example');
  await routingEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(routingEditor.getByText(/SNI rewrite requires both values/i)).toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await routingEditor.getByLabel('Rewrite SNI target').fill('new.example');
  await routingEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(routingEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await editor.getByRole('button', {name: 'main', exact: true}).click();
  routingEditor = page.getByRole('dialog', {name: 'Edit main'});
  await routingEditor.getByRole('button', {name: 'internet', exact: true}).click();
  const internetEditor = page.getByRole('dialog', {name: 'Edit internet'});
  await expect(internetEditor).toBeVisible();
  await internetEditor.getByLabel('Address').fill('changed.example.test');
  await internetEditor.getByRole('button', {name: /Policy 1 policy/}).click();
  await expect(internetEditor.getByRole('alert')).toHaveText('Discard unsaved changes in nested editors?');
  await internetEditor.getByRole('button', {name: 'Keep editing'}).click();
  await expect(internetEditor.getByLabel('Address')).toHaveValue('changed.example.test');
  await internetEditor.getByRole('button', {name: /Policy 1 policy/}).click();
  await internetEditor.getByRole('button', {name: 'Discard changes'}).click();
  await expect(internetEditor).not.toBeVisible();
  await expect(routingEditor).not.toBeVisible();
  await expect(editor).not.toHaveAttribute('inert', '');
  await editor.getByRole('group', {name: 'Sources', exact: true})
    .getByRole('button', {name: 'office', exact: true}).click();
  const addressEditor = page.getByRole('dialog', {name: 'Edit office', exact: true});
  await expect(addressEditor).toBeVisible();
  await expect(addressEditor.locator('.address-insight')).toHaveText(
    'IPv4 /24 · 256 addresses · 10.0.0.0 – 10.0.0.255',
  );
  await addressEditor.getByLabel('Address').fill('10.0.1.37/33');
  await expect(addressEditor.locator('.address-insight')).toHaveText('Enter a valid IPv4 or IPv6 CIDR.');
  await addressEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(addressEditor).toBeVisible();
  await addressEditor.getByLabel('Address').fill('10.0.1.37');
  await expect(addressEditor.locator('.address-insight')).toHaveText(
    'IPv4 /32 · single address · 10.0.1.37',
  );
  await addressEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(addressEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await editor.getByRole('button', {name: 'Cancel'}).click();
  await expect(editor).not.toBeVisible();
  const trustPosture = await selectSecurityCategory(page, 'Trust');
  await trustPosture.getByRole('button', {name: /default Certificate authority/i}).click();
  const authorityEditor = page.getByRole('dialog', {name: 'Edit default'});
  await authorityEditor.getByLabel('CA path', {exact: true}).fill('/etc/smithproxy/private/new-default-ca');
  await authorityEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(authorityEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await page.getByRole('button', {name: /Review draft · \d+/u}).click();
  await expect(page.getByRole('heading', {name: 'Workspace draft'})).toBeVisible();
  const preflight = page.getByRole('region', {name: 'Draft preflight'});
  await expect(preflight.getByText('Pending edits leave running and saved settings unchanged.')).toBeVisible();
  await expect(preflight.getByRole('button', {name: 'Commit configuration'})).toBeDisabled();
  await expect(preflight.getByLabel('Affected configuration sections')).toContainText('policy');
  await expect(preflight).toContainText('Smithproxy transaction schemas are not reviewed by this GUI core.');
  await expectNoWcagViolations(page);
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('address_objects.[0].value');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('10.0.1.37/32');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('routing.[0].dnat_lb_method');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('sticky-l4');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('detection_profiles.[0].mode');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('alg_dns_profiles.[0].cached_responses');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('tls_profiles.[0].allow_invalid_certs');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('tls_profiles.[0].redirect_warning_ports');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('443, 8443');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('tls_profiles.[0].ocsp_mode');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('tls_profiles.[0].sni_filter_bypass');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('content_profiles.[0].write_format');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('content_profiles.[0].rules_session_filter');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('policy.[0].sport');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('ssh_profiles.[0].hostkey_policy');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('ssh_profiles.[0].host_key');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('script_profiles.[0].type');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('script_profiles.[0].script-file');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('/etc/smithproxy/new-host-key');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('/opt/smithproxy/new-audit.py');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('internal.example');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('office-secret');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('tls_ca.[0].path');
  await expect(page.getByRole('table', {name: 'Pending draft changes'})).toContainText('/etc/smithproxy/private/new-default-ca');
  const addressDiff = page.getByRole('table', {name: 'Pending draft changes'})
    .getByRole('row').filter({hasText: 'address_objects.[0].value'});
  await expect(addressDiff.locator('.draft-transition-value')).toHaveText([
    /Persistent\s*10\.0\.0\.0\/24/u, /Pending\s*10\.0\.1\.37\/32/u,
  ]);
  const authorityDiff = page.getByRole('table', {name: 'Pending draft changes'})
    .getByRole('row').filter({hasText: 'tls_ca.[0].path'});
  await expect(authorityDiff.locator('.draft-transition-value')).toHaveText([
    /Persistent\s*\/etc\/smithproxy\/default-ca\.pem/u,
    /Pending\s*\/etc\/smithproxy\/private\/new-default-ca/u,
  ]);
  await expect(page.getByRole('button', {name: 'Edit policy.[0].action'})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Edit address_objects.[0].value'})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Edit routing.[0].dnat_lb_method'})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Edit tls_ca.[0].path'})).toBeVisible();
  await page.getByRole('button', {name: 'Remove policy.[0].action from draft'}).click();
  await expect(page.getByRole('button', {name: 'Remove policy.[0].action from draft'})).toHaveCount(0);
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await page.getByRole('button', {name: 'Discard draft'}).click();
  const confirmDiscard = page.getByRole('button', {name: /Confirm discard \d+ operations/u});
  await expect(confirmDiscard).toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await confirmDiscard.click();
  await expect(page.getByText('Draft: 0 changes')).toHaveCount(0);
  await expect(page.getByText('No pending changes')).toBeVisible();
});

test('discards a late FQDN evaluation after its nested editor closes', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', dnsLookupDelayMs: 250};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  const policyEditor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await policyEditor.getByRole('button', {name: 'internet', exact: true}).click();
  const fqdnEditor = page.getByRole('dialog', {name: 'Edit internet'});
  await fqdnEditor.getByRole('button', {name: 'Evaluate'}).click();
  await fqdnEditor.getByRole('button', {name: 'Cancel'}).click();
  await expect(fqdnEditor).not.toBeVisible();
  await expect.poll(() => state.dnsLookupRequests?.length).toBe(1);
  await page.waitForTimeout(300);

  await policyEditor.getByRole('button', {name: 'internet', exact: true}).click();
  const reopened = page.getByRole('dialog', {name: 'Edit internet'});
  await expect(reopened.locator('.address-insight')).toContainText('best-effort DNS check');
  await expect(reopened.locator('.address-insight')).not.toContainText('resolves to');
});

test('preserves an unrecognized NAT mode when renaming a policy', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', policyNat: 'custom-nat', draftMutationBatches: []};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  const nat = editor.getByLabel('NAT', {exact: true});
  await expect(nat.locator('option:checked')).toHaveText('Legacy value: custom-nat');
  await editor.getByLabel('Name').fill('Office');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches).toEqual([[{path: 'policy.[0].name', value: 'Office'}]]);
});

test('saves only fields changed since the editor opened', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', draftMutationBatches: []};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();

  let editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  let nat = editor.getByLabel('NAT', {exact: true});
  const features = editor.getByRole('group', {name: 'Features'});
  await expect(nat).toHaveValue('');
  await expect(nat.locator('option:checked')).toHaveText('Not set');
  await expect(features.getByLabel('Legacy: sinkhole')).toBeChecked();
  await editor.getByLabel('Name').fill('Office minimal draft');
  await editor.getByLabel('Action', {exact: true}).selectOption('reject');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches).toEqual([[
    {path: 'policy.[0].name', value: 'Office minimal draft'},
    {path: 'policy.[0].action', value: 'reject'},
  ]]);
  await expect(page.getByText('Draft: 2 changes')).toBeVisible();

  await page.getByRole('button', {name: /Office minimal draft office internet reject/i}).click();
  editor = page.getByRole('dialog', {name: 'Edit Office minimal draft'});
  nat = editor.getByLabel('NAT', {exact: true});
  await nat.selectOption('auto');
  await nat.selectOption('');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(1);
  await expect(page.getByText('Draft: 2 changes')).toBeVisible();
});

test('saves policy interface-role selectors in one draft mutation', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', draftMutationBatches: []};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();

  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  const ingressRole = editor.getByLabel('Ingress interface role');
  const egressRole = editor.getByLabel('Egress interface role');
  await expect(ingressRole).toHaveValue('Office');
  await expect(egressRole).toHaveValue('Outside');
  await ingressRole.fill('');
  await egressRole.fill('Guest');
  await editor.getByRole('button', {name: 'Save to draft'}).click();

  await expect.poll(() => state.draftMutationBatches).toEqual([[
    {path: 'policy.[0].ingress_role', value: ''},
    {path: 'policy.[0].egress_role', value: 'Guest'},
  ]]);
  await expect(page.getByText('Draft: 2 changes')).toBeVisible();
});

test('saves an existing interface-role rule without replacing the ordered list', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', draftMutationBatches: []};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  const trafficCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Traffic admission'}),
  });
  await trafficCard.getByRole('button', {name: 'Open traffic settings'}).click();

  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  await editor.getByLabel('Description').first().fill('Office LAN');
  await editor.getByLabel('Match type').first().selectOption('if_address');
  await editor.getByLabel('Match', {exact: true}).first().fill('192.0.2.0/24');
  await editor.getByLabel('Assigned role').fill('Office');
  await editor.getByRole('button', {name: 'Save to draft'}).click();

  await expect.poll(() => state.draftMutationBatches).toEqual([[
    {path: 'settings.interfaces.[0].description', value: 'Office LAN'},
    {path: 'settings.interfaces.[0].match_type', value: 'if_address'},
    {path: 'settings.interfaces.[0].match', value: '192.0.2.0/24'},
    {path: 'settings.interfaces.[0].role', value: 'Office'},
  ]]);
});

test('creates and reorders interface-role rules through structural drafts', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, structuralCollections: ['settings.interfaces'],
    structuralMutationRequests: [], configRevision: `sha256:${'1'.repeat(64)}`,
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  await page.getByRole('button', {name: 'New role rule'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  await expect(editor.getByLabel('Match', {exact: true}).last()).toBeInViewport({ratio: 0.99});
  await editor.getByLabel('Description').last().fill('DMZ link');
  await editor.getByLabel('Match type').last().selectOption('if_name');
  await editor.getByLabel('Match', {exact: true}).last().fill('dmz0');
  await editor.getByLabel('New assigned role').fill('DMZ');
  await editor.getByRole('button', {name: 'Add interface role'}).click();

  await expect.poll(() => state.structuralMutationRequests?.length).toBe(1);
  const create = state.structuralMutationRequests![0]!.operation;
  expect(create).toMatchObject({
    op: 'create', collection: 'settings.interfaces', position: {last: true},
    fields: {description: 'DMZ link', match_type: 'if_name', match: 'dmz0', role: 'DMZ'},
  });
  await expect(editor.getByLabel('New assigned role')).toHaveValue('');
  await expect(editor.getByText('Unsaved changes', {exact: true})).toHaveCount(0);
  await expect(editor.getByLabel('Match', {exact: true}).last()).toHaveValue('');
  await expect(editor.getByLabel('Description').last()).toHaveValue('');
  await expect(editor.getByText('Pending create')).toBeVisible();
  await editor.getByRole('button', {name: 'Move DMZ role up'}).click();

  await expect.poll(() => state.structuralMutationRequests?.length).toBe(2);
  expect(state.structuralMutationRequests![1]!.operation).toMatchObject({
    op: 'create', collection: 'settings.interfaces',
    position: {before: 'interface-role-0'},
  });
  const roles = editor.getByLabel('Assigned role', {exact: true});
  await expect(roles).toHaveCount(2);
  await expect(roles.first()).toHaveValue('DMZ');
  await expect(roles.first()).not.toBeEditable();
  await expect(roles.last()).toHaveValue('Inside');
  await expect(roles.last()).toBeEditable();
});

test('keeps interface-role edits with the same rule across priority changes', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, secondInterfaceRole: true,
    structuralCollections: ['settings.interfaces'], draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  await page.getByRole('button', {name: 'Edit role rules'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  const descriptions = editor.getByLabel('Description', {exact: true});
  const matches = editor.getByLabel('Match', {exact: true});
  await descriptions.first().fill('Edited LAN');
  await matches.nth(1).fill('wan1');
  await editor.getByRole('button', {name: 'Move Outside role up'}).click();
  await expect(editor.getByLabel('Assigned role', {exact: true}).first()).toHaveValue('Outside');
  await expect(descriptions.first()).toHaveValue('WAN');
  await expect(descriptions.nth(1)).toHaveValue('Edited LAN');
  await expect(matches.first()).toHaveValue('wan1');
  await expect(matches.nth(1)).toHaveValue('lan*');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches).toEqual([[
    {path: 'settings.interfaces.[0].description', value: 'Edited LAN'},
    {path: 'settings.interfaces.[1].match', value: 'wan1'},
  ]]);
});

test('protects unfinished interface-role fields from the general settings save', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, structuralCollections: ['settings.interfaces'],
    structuralMutationRequests: [], draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  await page.getByRole('button', {name: 'New role rule'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  await page.setViewportSize({width: 390, height: 800});
  const match = editor.getByLabel('Match', {exact: true}).last();
  const save = editor.getByRole('button', {name: 'Save to draft'});
  await match.fill('dmz0');
  await save.click();
  await expect(editor.getByText('Use Add interface role or clear the new rule before saving settings.')).toBeVisible();
  await expect(editor.getByLabel('New assigned role')).toBeFocused();
  await expect(match).toHaveValue('dmz0');
  await editor.getByLabel('Description').first().fill('Updated LAN');
  await editor.getByLabel('New assigned role').fill('DMZ');
  await save.click();
  await expect(editor.getByRole('button', {name: 'Add interface role'})).toBeFocused();
  await expect(editor.getByRole('button', {name: 'Add interface role'})).toBeInViewport({ratio: 0.99});
  expect(state.structuralMutationRequests).toEqual([]);
  expect(state.draftMutationBatches).toEqual([]);
  await editor.getByRole('button', {name: 'Clear new rule'}).click();
  await expect(match).toHaveValue('');
  await expect(editor.getByLabel('New assigned role')).toHaveValue('');
  await save.click();
  await expect(editor).toHaveCount(0);
  expect(state.draftMutationBatches).toEqual([[
    {path: 'settings.interfaces.[0].description', value: 'Updated LAN'},
  ]]);
});

test('keeps unsaved settings protected when adding an interface-role rule', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', commitReady: true, structuralCollections: ['settings.interfaces'],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  await page.getByRole('button', {name: 'New role rule'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  await editor.getByLabel('New assigned role').fill('DMZ');
  await editor.getByLabel('Description').first().fill('Edited LAN');
  await editor.getByLabel('Match', {exact: true}).last().fill('dmz0');
  await editor.getByRole('button', {name: 'Add interface role'}).click();
  await expect(editor.getByLabel('New assigned role')).toHaveValue('');
  await expect(editor.getByLabel('Description').first()).toHaveValue('Edited LAN');
  await expect(editor.getByRole('button', {name: 'Add interface role'})).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(editor.getByRole('button', {name: 'Keep editing'})).toBeVisible();
});

test('requires confirmation before deleting an interface-role rule', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, secondInterfaceRole: true, structuralCollections: ['settings.interfaces'],
    structuralMutationRequests: [], draftMutationBatches: [],
    configRevision: `sha256:${'1'.repeat(64)}`,
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  const trafficCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Traffic admission'}),
  });
  await trafficCard.getByRole('button', {name: 'Open traffic settings'}).click();

  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  await editor.getByLabel('Description', {exact: true}).nth(1).fill('Edited WAN');
  await editor.getByRole('button', {name: 'Delete Inside interface role'}).click();
  await expect(editor.getByRole('button', {name: 'Delete Inside interface role'}))
    .toHaveText('Confirm delete');
  expect(state.structuralMutationRequests).toHaveLength(0);
  await editor.getByRole('button', {name: 'Delete Inside interface role'}).click();

  await expect.poll(() => state.structuralMutationRequests?.length).toBe(1);
  expect(state.structuralMutationRequests![0]!.operation).toMatchObject({
    op: 'delete', collection: 'settings.interfaces', entity_id: 'interface-role-0',
  });
  await expect(editor.getByRole('button', {name: 'Delete Inside interface role'})).toHaveCount(0);

  await expect(editor.getByLabel('Description', {exact: true}).first()).toHaveValue('Edited WAN');
  await editor.getByLabel('Plaintext port').fill('51081');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches?.length).toBe(1);
  expect(state.draftMutationBatches![0]).toContainEqual({
    path: 'settings.plaintext_port', value: 51081,
  });
  expect(state.draftMutationBatches![0]).toContainEqual({
    path: 'settings.interfaces.[1].description', value: 'Edited WAN',
  });
  expect(state.draftMutationBatches![0]!.some(change =>
    change.path.startsWith('settings.interfaces.[0].'))).toBe(false);
});

test('renames referenced configuration entities atomically across pending references', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, namedRenamesReady: true, draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  const addresses = page.getByRole('group', {name: 'Address objects'});
  await addresses.getByRole('button').filter({hasText: 'internet'}).click();
  const addressEditor = page.getByRole('dialog', {name: 'Edit internet'});
  await addressEditor.getByLabel('Name').fill('public internet');
  await addressEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(addressEditor.getByText(
    'A configuration-safe address object name is required.',
  )).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(0);
  await addressEditor.getByLabel('Name').fill('office');
  await addressEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(addressEditor.getByText('Address object names must be unique.')).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(0);
  await addressEditor.getByLabel('Name').fill('public-internet');
  await addressEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches?.[0]).toEqual([
    {path: 'address_objects.[1].name', value: 'public-internet'},
    {path: 'policy.[0].dst', value: ['public-internet']},
    {path: 'routing.[0].dnat_address', value: ['public-internet']},
  ]);
  await expect(addressEditor).not.toBeVisible();

  const ports = page.getByRole('group', {name: 'Port objects'});
  await ports.getByRole('button').filter({hasText: 'https'}).click();
  const portEditor = page.getByRole('dialog', {name: 'Edit https'});
  await portEditor.getByLabel('Name').fill('web-tls');
  await portEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches?.[1]).toEqual([
    {path: 'port_objects.[0].name', value: 'web-tls'},
    {path: 'policy.[0].dport', value: ['web-tls']},
    {path: 'routing.[0].dnat_port', value: ['web-tls']},
  ]);
  await expect(portEditor).not.toBeVisible();

  const protocols = page.getByRole('group', {name: 'Protocol objects'});
  await protocols.getByRole('button').filter({hasText: 'tcp'}).click();
  const protocolEditor = page.getByRole('dialog', {name: 'Edit tcp'});
  await protocolEditor.getByLabel('Name').fill('tcp-stream');
  await protocolEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches?.[2]).toEqual([
    {path: 'proto_objects.[0].name', value: 'tcp-stream'},
    {path: 'policy.[0].proto', value: 'tcp-stream'},
  ]);
  await expect(protocolEditor).not.toBeVisible();

  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  await profiles.getByRole('button').filter({hasText: 'inspect'}).click();
  const profileEditor = page.getByRole('dialog', {name: 'Edit inspect'});
  await profileEditor.getByLabel('Name', {exact: true}).fill('strict-inspection');
  await profileEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches?.[3]).toEqual([
    {path: 'tls_profiles.[0].name', value: 'strict-inspection'},
    {path: 'policy.[0].tls_profile', value: 'strict-inspection'},
  ]);
  await expect(page.getByText('Draft: 10 changes')).toBeVisible();
});

test('navigates object categories as dedicated views', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');

  const objects = page.getByRole('button', {name: 'Objects', exact: true});
  await objects.click();
  await expect(objects).toHaveAttribute('aria-expanded', 'true');
  const categories = page.getByRole('group', {name: 'Object categories', exact: true});
  await expect(categories).toBeVisible();
  await expect(categories.getByTitle('Address objects').locator('.nav-count')).toHaveText('2');
  await expect(categories.getByTitle('Port objects').locator('.nav-count')).toHaveText('1');
  await expect(categories.getByTitle('Protocol objects').locator('.nav-count')).toHaveText('1');
  await expect(categories.getByTitle('Profiles and routing').locator('.nav-count')).toHaveText('8');
  await expect(categories.getByTitle('Trust').locator('.nav-count')).toHaveText('1');
  await expect(categories.getByTitle('Signatures').locator('.nav-count')).toHaveText('2');

  await categories.getByRole('button', {name: 'Address objects'}).click();
  await expect(page.getByRole('heading', {level: 1, name: 'Address objects'})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Address objects'})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Port objects'})).toHaveCount(0);
  await expect(page.getByRole('button', {name: 'New address'})).toBeVisible();
  await expect(page.getByRole('button', {name: 'New port'})).toHaveCount(0);
  await expectNoWcagViolations(page);

  await categories.getByRole('button', {name: 'Profiles and routing'}).click();
  await expect(page.getByRole('heading', {level: 1, name: 'Profiles and routing'})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Profiles and routing'})).toBeVisible();
  await expect(page.getByRole('button', {name: 'New profile'})).toBeVisible();

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  // A leaf page leaves the previous group open when there is room.
  await expect(objects).toHaveAttribute('aria-expanded', 'true');
  await objects.click();
  await expect(objects).toHaveAttribute('aria-expanded', 'true');
  await expect(page.getByRole('heading', {level: 1, name: 'Profiles and routing'})).toBeVisible();
});

test('counts pending object creates and deletes in their own navigation categories', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', structuralDraftsReady: true, commitReady: true,
    initialStructuralOperations: [{
      op: 'delete', local_id: 'delete-address-count', collection: 'address_objects',
      entity_id: 'address-0',
    }, {
      op: 'create', local_id: 'create-port-count', client_id: 'create-port-count',
      collection: 'port_objects', position: {last: true},
      fields: {name: 'pending-port', start: 9443, end: 9443},
    }, {
      op: 'create', local_id: 'create-tls-count', client_id: 'create-tls-count',
      collection: 'tls_profiles', position: {last: true},
      fields: {name: 'pending-tls', inspect: true},
    }, {
      op: 'delete', local_id: 'delete-signature-count', collection: 'starttls_signatures',
      entity_id: 'signature-0',
    }],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  const categories = page.getByRole('group', {name: 'Object categories', exact: true});
  await expect(categories.getByTitle('All objects').locator('.nav-count')).toHaveText('15');
  await expect(categories.getByTitle('Address objects').locator('.nav-count')).toHaveText('1');
  await expect(categories.getByTitle('Port objects').locator('.nav-count')).toHaveText('2');
  await expect(categories.getByTitle('Profiles and routing').locator('.nav-count')).toHaveText('9');
  await expect(categories.getByTitle('Signatures').locator('.nav-count')).toHaveText('1');

  await categories.getByRole('button', {name: 'Profiles and routing'}).click();
  const profiles = page.getByRole('group', {name: 'Profile categories'});
  await expect(profiles.getByRole('button')).toHaveCount(8);
  await expect(profiles.locator('.nav-count')).toHaveCount(0);

  await categories.getByRole('button', {name: 'Signatures', exact: true}).click();
  const signatures = page.getByRole('group', {name: 'Security categories'});
  await expect(signatures.getByRole('button')).toHaveCount(5);
  await expect(signatures.locator('.nav-count')).toHaveCount(0);
});

test('collapses all-object sections and reopens filtered results', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  const addressSection = page.locator('details.object-section').filter({
    has: page.getByRole('heading', {level: 3, name: 'Address objects'}),
  });
  const addresses = page.getByRole('group', {name: 'Address objects'});
  await expect(addressSection).toHaveAttribute('open', '');
  await addressSection.locator('summary').click();
  await expect(addressSection).not.toHaveAttribute('open', '');
  await expect(addresses).not.toBeVisible();

  const query = page.getByRole('searchbox', {name: 'Filter object list'});
  await query.fill('office');
  await expect(addressSection).toHaveAttribute('open', '');
  await expect(addresses).toContainText('office');

  await query.clear();
  await expect(addressSection).not.toHaveAttribute('open', '');
  await addressSection.locator('summary').click();
  await expect(addresses).toBeVisible();
  await expectNoWcagViolations(page);
});

test('rejects an entity rename when an affected reference is augment-owned', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, namedRenamesReady: true,
    draftMutationBatches: [],
    valueOrigins: [{
      path: 'policy.[0].dst',
      persistent_value: ['internet'],
      effective_value: ['maintenance-target'],
      layers: [{
        id: 'maintenance-routing', priority: 100,
        value: ['maintenance-target'], active: true,
      }],
      editable: false,
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Address objects'})
    .getByRole('button').filter({hasText: 'internet'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit internet'});
  await editor.getByLabel('Name').fill('public-internet');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText(
    'policy.[0].dst is owned by an active augment layer and cannot be changed here.',
  )).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(0);
  await expect(page.getByText('Draft: 0 changes')).toHaveCount(0);
});

test('renames an already pending entity without retaining an intermediate reference', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, namedRenamesReady: true,
    draftMutationBatches: [],
    initialDraftChanges: [
      {path: 'address_objects.[1].name', value: 'public-internet'},
      {path: 'policy.[0].dst', value: ['public-internet']},
      {path: 'routing.[0].dnat_address', value: ['public-internet']},
    ],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Address objects'})
    .getByRole('button').filter({hasText: 'public-internet'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit public-internet'});
  await editor.getByLabel('Name').fill('external-network');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches).toEqual([[
    {path: 'address_objects.[1].name', value: 'external-network'},
    {path: 'policy.[0].dst', value: ['external-network']},
    {path: 'routing.[0].dnat_address', value: ['external-network']},
  ]]);
  await expect(page.getByText('Draft: 3 changes')).toBeVisible();
});

test('jumps to field and structural draft sections without narrowing the commit', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, commitRequests: [],
    initialDraftChanges: [
      {path: 'settings.ssl_workers', value: 8},
      {path: 'address_objects.[0].value', value: '192.0.2.1/32'},
      {path: 'settings.accept_api', value: false},
      {path: 'routing.[0].dnat_lb_method', value: 'sticky-l4'},
    ],
    initialStructuralOperations: [{
      op: 'move', local_id: 'move-policy-1', collection: 'policy',
      entity_id: 'cfg:policy:second', position: {before: 'cfg:policy:first'},
    }, {
      op: 'delete', local_id: 'delete-role', collection: 'settings.interfaces', entity_id: 'interface-role-0',
    }],
  };
  await mockSystemApi(page, state, true);
  await page.setViewportSize({width: 390, height: 800});
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 6'}).click();
  const sections = page.getByRole('group', {name: 'Affected configuration sections'});
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  await sections.getByRole('button', {name: 'policy · 1'}).press('Enter');
  const move = table.getByRole('row').filter({hasText: 'policy · move'});
  await expect(move).toBeFocused();
  await expect(move).toBeInViewport();
  await sections.getByRole('button', {name: 'settings · 3'}).click();
  await expect(table.getByRole('row').filter({hasText: 'settings.ssl_workers'})).toBeFocused();
  await expect(table.getByRole('row')).toHaveCount(7);
  await expect(page.getByText('Version 1 · 6 pending operations')).toBeVisible();
  expect(state.commitRequests).toHaveLength(0);
});

test('returns from draft review to Networkd fields after a preceding bypass deletion', async ({page}) => {
  await page.setViewportSize({width: 390, height: 680});
  await mockSystemApi(page, {
    smithproxy: 'ready', secondBypassRule: true,
    initialDraftChanges: [
      {path: 'networking.bypass.[1].port', value: 8080},
      {path: 'networking.routing_table', value: 101},
      {path: 'networking.tls_ports', value: [8443]},
    ],
    initialStructuralOperations: [
      {op: 'delete', local_id: 'remove-first', collection: 'networking.bypass', entity_id: 'network-bypass-0'},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 4'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Network interception'});
  for (const [path, label, value] of [
    ['bypass.[1].port', 'Destination port', '8080'],
    ['routing_table', 'Routing table', '101'],
    ['tls_ports', 'TLS ports value 1', '8443'],
  ] as const) {
    const edit = page.getByRole('button', {name: `Edit networking.${path}`, exact: true});
    await edit.click();
    const control = editor.getByLabel(label, {exact: true});
    await expect(control).toHaveValue(value);
    for (const width of [390, 1280, 390]) {
      await page.setViewportSize({width, height: 800});
      await expect(control).toBeInViewport({ratio: 1});
    }
    await expect(control).not.toBeFocused();
    const body = editor.locator('.drawer-body');
    // Deliver the scroll before changing the layout again.
    await body.evaluate(node => new Promise<void>(resolve => {
      node.addEventListener('scroll', () => resolve(), {once: true});
      node.scrollTop = 0;
    }));
    await expect(control).not.toBeInViewport();
    await page.setViewportSize({width: 1280, height: 800});
    await expect(editor.getByLabel('Table name', {exact: true})).toBeInViewport();
    await page.setViewportSize({width: 390, height: 680});
    await page.keyboard.press('Escape');
    await expect(edit).toBeFocused();
  }
});

test('returns from draft review to the exact interface field after a rule insertion', async ({page}) => {
  await page.setViewportSize({width: 390, height: 680});
  await mockSystemApi(page, {
    smithproxy: 'ready', secondInterfaceRole: true,
    initialDraftChanges: [
      {path: 'settings.interfaces.[1].description', value: 'External network'},
      {path: 'settings.interfaces.[1].match_type', value: 'if_address'},
      {path: 'settings.interfaces.[1].match', value: '198.51.100.0/24'},
      {path: 'settings.interfaces.[1].role', value: 'External'},
    ],
    initialStructuralOperations: [
      {op: 'create', local_id: 'add-dmz', client_id: 'dmz', collection: 'settings.interfaces',
        position: {first: true}, fields: {description: 'DMZ link', match_type: 'if_name', match: 'dmz0', role: 'DMZ'}},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 5'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  for (const [field, label, value] of [
    ['description', 'Description', 'External network'],
    ['match_type', 'Match type', 'if_address'],
    ['match', 'Match', '198.51.100.0/24'],
    ['role', 'Assigned role', 'External'],
  ] as const) {
    const edit = page.getByRole('button', {name: `Edit settings.interfaces.[1].${field}`, exact: true});
    await edit.click();
    const control = editor.getByRole('group', {name: 'Interface roles'}).getByLabel(label, {exact: true}).nth(2);
    await expect(control).toHaveValue(value);
    await expect(control).toBeInViewport({ratio: 1});
    await page.keyboard.press('Escape');
    await expect(edit).toBeFocused();
  }
});

test('returns from draft review to the matching system settings section', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'settings.ssl_workers', value: 8},
      {path: 'settings.accept_api', value: false},
      {path: 'settings.webhook.url', value: 'https://example.test/events'},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 3'}).click();
  await expect(page.getByLabel('Affected configuration sections')).toHaveCount(0);
  await expect(page.getByRole('button', {name: /Review draft/})).toHaveCount(0);
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const values = table.getByRole('row').filter({hasText: 'settings.ssl_workers'}).locator('.draft-transition-value');
  await expect(values).toHaveCount(2);
  const [before, after] = await values.evaluateAll(items => items.map(item => item.getBoundingClientRect()));
  expect(before.right).toBeLessThan(after.left);
  expect(await table.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  for (const [field, label] of [
    ['ssl_workers', 'TLS workers'],
    ['accept_api', 'Management API listener'],
    ['webhook.url', 'Webhook URL'],
  ]) {
    const edit = page.getByRole('button', {name: `Edit settings.${field}`, exact: true});
    await edit.click();
    const control = editor.getByLabel(label, {exact: true});
    await expect(control).toBeInViewport({ratio: 1});
    await expect(control).not.toBeFocused();
    const marker = editor.locator('[data-jump-target]');
    await expect(marker).toHaveAttribute('data-setting', `settings.${field}`);
    await expect(marker).toBeInViewport({ratio: 1});
    if (field === 'webhook.url') {
      await page.setViewportSize({width: 844, height: 390});
      await expect(marker).toBeInViewport({ratio: 1});
      await expect(control).toBeInViewport({ratio: 1});
      // A sticky shortcut bar can cover an element that still intersects the viewport.
      const shortcuts = editor.getByRole('navigation', {name: 'System settings sections'});
      await expect.poll(async () => {
        const bar = await shortcuts.boundingBox();
        const target = await marker.boundingBox();
        return bar && target && target.y >= bar.y + bar.height;
      }).toBe(true);
      await shortcuts.getByRole('button', {name: 'Listeners', exact: true}).press('Enter');
      await expect(marker).toHaveCount(0);
      await expect(editor.getByLabel('Plaintext port')).toBeInViewport();
    }
    await page.keyboard.press('Escape');
    await expect(edit).toBeFocused();
  }
});

test('removes ordinary pending values when editors restore the live configuration', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    draftReconcileRequests: [],
    initialDraftChanges: [
      {path: 'policy.[0].action', value: 'reject'},
      {path: 'settings.ssl_workers', value: 8},
    ],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 2'}).click();
  await page.getByRole('button', {name: 'Edit policy.[0].action'}).click();
  const policyEditor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await policyEditor.getByLabel('Action', {exact: true}).selectOption('accept');
  await policyEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftReconcileRequests?.[0]).toEqual({
    expectedVersion: 1,
    changes: [],
    removePaths: ['policy.[0].action'],
  });
  await expect(policyEditor).not.toBeVisible();

  await page.getByRole('button', {name: 'Edit settings.ssl_workers'}).click();
  const settingsEditor = page.getByRole('dialog', {name: 'Edit System settings'});
  await settingsEditor.getByLabel('TLS workers', {exact: true}).fill('4');
  await settingsEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftReconcileRequests?.[1]).toEqual({
    expectedVersion: 2,
    changes: [],
    removePaths: ['settings.ssl_workers'],
  });
  await expect(page.getByText('Draft: 0 changes')).toHaveCount(0);
});

test('removes a pending rename and its cascaded references when restored', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, namedRenamesReady: true,
    draftReconcileRequests: [],
    initialDraftChanges: [
      {path: 'address_objects.[1].name', value: 'public-internet'},
      {path: 'policy.[0].dst', value: ['public-internet']},
      {path: 'routing.[0].dnat_address', value: ['public-internet']},
    ],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Address objects'})
    .getByRole('button').filter({hasText: 'public-internet'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit public-internet'});
  await editor.getByLabel('Name').fill('internet');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftReconcileRequests).toEqual([{
    expectedVersion: 1,
    changes: [],
    removePaths: [
      'address_objects.[1].name',
      'policy.[0].dst',
      'routing.[0].dnat_address',
    ],
  }]);
  await expect(page.getByText('Draft: 0 changes')).toHaveCount(0);
});

test('reveals long draft dependency lists on demand without mutating the draft', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', draftRemovalRequests: [],
    initialDraftChanges: [
      {path: 'address_objects.[1].name', value: 'public-internet'},
      {path: 'policy.[0].src', value: ['public-internet']},
      {path: 'policy.[0].dst', value: ['public-internet']},
      {path: 'routing.[0].dnat_address', value: ['public-internet']},
    ],
  };
  await mockSystemApi(page, state, true);
  await page.setViewportSize({width: 390, height: 800});
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 4'}).click();
  const link = page.getByRole('button', {name: 'routing.[0].dnat_address', exact: true});
  await expect(link).toBeHidden();
  await page.getByText('Used by 3 changes').click();
  await link.click();
  const remove = page.getByRole('button', {name: 'Remove routing.[0].dnat_address from draft'});
  await expect(page.getByRole('row').filter({has: remove})).toBeFocused();
  await expect(remove).toBeInViewport();
  expect(state.draftRemovalRequests).toHaveLength(0);
});

test('removes a pending rename only after its draft reference changes', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', draftRemovalRequests: [],
    initialDraftChanges: [
      {path: 'address_objects.[1].name', value: 'public-internet'},
      {path: 'policy.[0].dst', value: ['public-internet']},
      {path: 'routing.[0].dnat_address', value: ['public-internet']},
    ],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await page.getByRole('button', {name: 'Review draft · 3'}).click();
  const renameRemove = page.getByRole('button', {
    name: 'Remove address_objects.[1].name from draft',
  });
  await expect(renameRemove).toBeDisabled();
  await expect(renameRemove).toHaveAttribute(
    'title', 'Remove pending references before removing this rename change.',
  );
  const policyLink = page.getByRole('button', {name: 'policy.[0].dst', exact: true});
  await policyLink.press('Enter');
  const policyRow = page.getByRole('row').filter({has: page.getByRole('button', {name: 'Edit policy.[0].dst'})});
  await expect(policyRow).toBeFocused();
  await expect(policyRow).toBeInViewport();
  expect(state.draftRemovalRequests).toHaveLength(0);
  await page.getByRole('button', {name: 'Remove policy.[0].dst from draft'}).click();
  await expect(policyLink).toHaveCount(0);
  await expect(page.getByRole('button', {name: 'routing.[0].dnat_address', exact: true})).toBeVisible();
  await expect(renameRemove).toBeDisabled();
  await page.getByRole('button', {name: 'Remove routing.[0].dnat_address from draft'}).click();
  await expect(renameRemove).toBeEnabled();
  await renameRemove.click();
  await expect(page.getByText('No pending changes')).toBeVisible();
  expect(state.draftRemovalRequests).toEqual([{
    expectedVersion: 1, paths: ['policy.[0].dst'],
    keys: ['expected_version', 'path'], csrf: '1',
  }, {
    expectedVersion: 2, paths: ['routing.[0].dnat_address'],
    keys: ['expected_version', 'path'], csrf: '1',
  }, {
    expectedVersion: 3, paths: ['address_objects.[1].name'],
    keys: ['expected_version', 'path'], csrf: '1',
  }]);
});

test('keeps the immutable workspace draft blocked without atomic commit transport', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    validationRequests: [],
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByRole('button', {name: 'Refresh config'})).toHaveCount(0);
  await page.getByRole('button', {name: 'Review draft · 1'}).click();

  const preflight = page.getByRole('region', {name: 'Draft preflight'});
  await expect(preflight.getByRole('button', {name: 'Commit configuration'})).toBeDisabled();
  await expect(preflight).toContainText('The GUI core atomic commit transport is not enabled yet.');
  expect(state.validationRequests).toEqual([]);
  await expectNoWcagViolations(page);
});

test('rehydrates pending scalar and reference values when an editor is reopened', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'policy.[0].name', value: 'Pending office policy'},
      {path: 'policy.[0].action', value: 'reject'},
      {path: 'policy.[0].dst', value: ['office']},
      {path: 'policy.[0].sport', value: ['https']},
      {path: 'starttls_signatures.[0].flow.[0].side', value: 'w'},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 5'}).click();
  await expect(page.getByRole('button', {
    name: 'Edit starttls_signatures.[0].flow.[0].side',
  })).toBeVisible();
  await page.getByRole('button', {name: 'Edit policy.[0].name'}).click();

  const editor = page.getByRole('dialog', {name: 'Edit Pending office policy'});
  await expect(editor.getByLabel('Name', {exact: true})).toHaveValue('Pending office policy');
  await expect(editor.getByLabel('Action')).toHaveValue('reject');
  await expect(editor.getByRole('group', {name: 'Destinations', exact: true})
    .getByRole('button', {name: 'office', exact: true})).toBeVisible();
  await expect(editor.getByRole('group', {name: 'Source ports', exact: true})
    .getByRole('button', {name: 'https', exact: true})).toBeVisible();
});

test('selects only known policy references while editing', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();

  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  const sources = editor.getByRole('group', {name: 'Sources', exact: true});
  await expect(sources.getByRole('button', {name: 'office', exact: true})).toBeVisible();
  await expect(sources.getByLabel('Select value to add to Sources').locator('option[value="internet"]'))
    .toHaveText('@ FQDN · internet');
  await expect(sources.getByLabel('Select value to add to Sources').locator('option[value="any6"]'))
    .toHaveText('* IPv6 · any6');
  await expect(sources.getByLabel('Select value to add to Sources')
    .locator('option[value="possible-expression"]')).toHaveCount(0);
  const ports = editor.getByRole('group', {name: 'Source ports', exact: true});
  await expect(ports.locator('.reference-builtin')).toHaveText('any port');
  await expect(ports.locator('.reference-advisory')).toHaveCount(0);
  await setReferenceList(editor, 'Sources', ['any', 'any6']);
  await expect(sources.locator('.reference-builtin')).toHaveText(['any IPv4', 'any6 IPv6']);
  await expect(sources.locator('.reference-advisory')).toHaveCount(0);
  await expect(sources.getByLabel('Select value to add to Sources')).toHaveValue('');
  await sources.getByRole('button', {name: 'Add to Sources'}).click();
  await expect(sources.getByRole('button', {name: 'internet', exact: true})).toHaveCount(0);
  const picker = sources.getByLabel('Select value to add to Sources');
  await picker.selectOption('internet');
  await sources.getByRole('button', {name: 'Remove any6 from Sources'}).click();
  await expect(picker).toHaveValue('internet');
  await sources.getByRole('button', {name: 'Add to Sources'}).click();
  const summary = editor.locator('[aria-label="Policy at a glance"]');
  await expect(summary.getByRole('button', {name: 'Show observed connections'})).toBeDisabled();
  await expect(summary).toContainText('From any, internet to internet');
  const enabled = editor.getByLabel('Accept traffic for evaluation');
  await enabled.uncheck();
  await expect(summary).toContainText('Disabled');
  await enabled.check();
  await expect(summary).toContainText('Enabled');
  const action = editor.getByLabel('Action', {exact: true});
  await action.selectOption('deny');
  await expect(summary).toContainText(/Outcome deny/i);
  await action.selectOption('accept');
  await expect(summary).toContainText(/Outcome accept/i);
  await expect(sources.getByRole('button', {name: 'internet', exact: true})).toBeVisible();

  const protocol = editor.getByLabel('Protocol');
  await expect(protocol.locator('option[value="custom-protocol"]')).toHaveCount(0);
  await protocol.selectOption('tcp');
  await expect(protocol.locator('..').getByRole('button', {name: 'tcp', exact: true})).toBeVisible();

  const detection = editor.getByLabel('Detection profile');
  await expect(detection.locator('option[value="possible-profile"]')).toHaveCount(0);
  await detection.selectOption('detect');
  await expect(detection.locator('..').getByRole('button', {name: 'detect', exact: true})).toBeVisible();
});

test('keeps routing errors readable in an unchanged phone drawer', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  await page.getByRole('dialog', {name: 'Edit Policy 1'})
    .getByRole('button', {name: 'main', exact: true}).click();
  await page.setViewportSize({width: 360, height: 720});
  const editor = page.getByRole('dialog', {name: 'Edit main'});
  const add = editor.getByRole('button', {name: 'Add custom value to Destination addresses'});
  const input = editor.getByLabel('Custom value for Destination addresses');
  const status = editor.locator('.drawer-foot [role=status]');
  await add.click();
  await expect(status).toContainText('Enter a destination');
  await expect(status).toHaveClass(/warning/);
  const host = 'x'.repeat(60);
  await input.fill(host + ', ' + host);
  await add.click();
  await expect(status).toContainText(host);
  await expect.poll(() => editor.evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
  await expect(input).toBeInViewport();
  await expect(status).toBeInViewport({ratio: 1});
});

test('uses pending routing references for links and live previews', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'routing.[0].dnat_address', value: ['office']},
      {path: 'routing.[0].dnat_port', value: ['https']},
    ],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  await page.getByRole('dialog', {name: 'Edit Policy 1'})
    .getByRole('button', {name: 'main', exact: true}).click();

  const editor = page.getByRole('dialog', {name: 'Edit main'});
  const addresses = editor.getByRole('group', {name: 'Destination addresses'});
  await expect(addresses.getByRole('button', {name: 'office', exact: true})).toBeVisible();
  await addresses.getByRole('button', {name: 'Remove office from Destination addresses'}).click();
  await addresses.getByLabel('Select value to add to Destination addresses').selectOption('internet');
  await addresses.getByRole('button', {name: 'Add to Destination addresses'}).click();
  await expect(addresses.getByLabel('Select value to add to Destination addresses')).toHaveValue('');
  const custom = addresses.getByLabel('Custom value for Destination addresses');
  const add = addresses.getByRole('button', {name: 'Add custom value to Destination addresses'});
  await custom.fill('upstream-literal, internet');
  await add.click();
  const duplicate = editor.getByText('Duplicate destination “internet”.', {exact: false});
  await expect(duplicate).toBeVisible();
  await expect(custom).toHaveValue('upstream-literal, internet');
  await expect(custom).toBeFocused();
  await expect(addresses.locator('.reference-advisory')).toHaveCount(0);
  await custom.fill('upstream-literal');
  await add.click();
  await expect(duplicate).toHaveCount(0);
  await expect(custom).toHaveValue('');
  await expect(addresses.getByRole('button', {name: 'internet', exact: true})).toBeVisible();
  await expect(addresses.locator('.reference-advisory'))
    .toContainText('upstream-literalLiteral or unresolved');
});

test('resolves pending renamed entities throughout nested reference chains', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'address_objects.[1].name', value: 'public-internet'},
      {path: 'port_objects.[0].name', value: 'web-tls'},
      {path: 'proto_objects.[0].name', value: 'tcp-stream'},
      {path: 'tls_profiles.[0].name', value: 'strict-inspection'},
      {path: 'policy.[0].dst', value: ['public-internet']},
      {path: 'policy.[0].dport', value: ['web-tls']},
      {path: 'policy.[0].proto', value: 'tcp-stream'},
      {path: 'policy.[0].tls_profile', value: 'strict-inspection'},
      {path: 'routing.[0].dnat_address', value: ['public-internet']},
      {path: 'routing.[0].dnat_port', value: ['web-tls']},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office public-internet accept/i}).click();

  const policyEditor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await policyEditor.getByRole('button', {name: 'public-internet', exact: true}).click();
  const addressEditor = page.getByRole('dialog', {name: 'Edit public-internet'});
  await expect(addressEditor).toBeVisible();
  await addressEditor.getByRole('button', {name: 'Cancel'}).click();

  await policyEditor.getByRole('button', {name: 'web-tls', exact: true}).click();
  const portEditor = page.getByRole('dialog', {name: 'Edit web-tls'});
  await expect(portEditor).toBeVisible();
  await portEditor.getByRole('button', {name: 'Cancel'}).click();

  await policyEditor.getByRole('button', {name: 'tcp-stream', exact: true}).click();
  const protocolEditor = page.getByRole('dialog', {name: 'Edit tcp-stream'});
  await expect(protocolEditor).toBeVisible();
  await protocolEditor.getByRole('button', {name: 'Cancel'}).click();

  const tlsLink = policyEditor.getByRole('button', {name: 'strict-inspection', exact: true});
  await expect(tlsLink).toHaveAttribute('title', 'Open strict-inspection');
  await expect(policyEditor.getByLabel('TLS profile', {exact: true})).toHaveValue('strict-inspection');
  for (const width of [390, 1280]) {
    await page.setViewportSize({width, height: 800});
    await expect.poll(() => tlsLink.evaluate(link => {
      const row = link.parentElement!.getBoundingClientRect();
      const button = link.getBoundingClientRect();
      const select = link.previousElementSibling!.getBoundingClientRect();
      return button.right <= row.right + 1 && select.right < button.left && select.bottom > button.top;
    })).toBe(true);
  }
  const ports = policyEditor.getByRole('group', {name: /^(Source|Destination) ports$/});
  await expect(ports).toHaveCount(2);
  await expect.poll(() => ports.evaluateAll(([source, destination]) => {
    const left = source!.getBoundingClientRect();
    const right = destination!.getBoundingClientRect();
    return left.top === right.top && left.right < right.left;
  })).toBe(true);
  await tlsLink.click();
  const tlsEditor = page.getByRole('dialog', {name: 'Edit strict-inspection'});
  await expect(tlsEditor).toBeVisible();
  await tlsEditor.getByRole('button', {name: 'Cancel'}).click();

  await policyEditor.getByRole('button', {name: 'main', exact: true}).click();
  const routingEditor = page.getByRole('dialog', {name: 'Edit main'});
  await routingEditor.getByRole('button', {name: 'public-internet', exact: true}).click();
  await expect(page.getByRole('dialog', {name: 'Edit public-internet'})).toBeVisible();
  await page.getByRole('dialog', {name: 'Edit public-internet'})
    .getByRole('button', {name: 'Cancel'}).click();
  await routingEditor.getByRole('button', {name: 'web-tls', exact: true}).click();
  await expect(page.getByRole('dialog', {name: 'Edit web-tls'})).toBeVisible();
});

test('atomically removes only the active editor changes from the workspace draft', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    draftRemovalRequests: [],
    initialDraftChanges: [
      {path: 'policy.[0].name', value: 'Pending office policy'},
      {path: 'policy.[0].action', value: 'reject'},
      {path: 'settings.policy_fail_open', value: true},
    ],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 3'}).click();
  await page.getByRole('button', {name: 'Edit policy.[0].name'}).click();

  const editor = page.getByRole('dialog', {name: 'Edit Pending office policy'});
  await expect(editor.getByLabel('Name', {exact: true})).toHaveValue('Pending office policy');
  await editor.getByRole('button', {name: 'Remove 2 draft changes'}).click();
  const confirm = editor.getByRole('button', {name: 'Confirm remove 2 draft changes'});
  await expect(confirm).toBeVisible();
  await confirm.click();

  await expect(page.getByText('Draft: 1 change')).toBeVisible();
  await expect(editor.getByLabel('Name', {exact: true})).toHaveValue('Policy 1');
  await expect(editor.getByLabel('Action')).toHaveValue('accept');
  await expect(editor.getByRole('button', {name: /remove .* draft change/i})).toHaveCount(0);
  expect(state.draftRemovalRequests).toEqual([{
    expectedVersion: 1,
    paths: ['policy.[0].name', 'policy.[0].action'],
    keys: ['expected_version', 'paths'],
    csrf: '1',
  }]);
});

test('shows pending policy and object values in their configuration lists', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'policy.[0].name', value: 'Pending policy'},
      {path: 'policy.[0].dst', value: ['office']},
      {path: 'policy.[0].action', value: 'reject'},
      {path: 'policy.[0].disabled', value: true},
      {path: 'address_objects.[0].name', value: 'pending-office'},
      {path: 'address_objects.[0].type', value: 'fqdn'},
      {path: 'address_objects.[0].value', value: 'pending.example'},
      {path: 'port_objects.[0].name', value: 'pending-https'},
      {path: 'port_objects.[0].start', value: 8443},
      {path: 'port_objects.[0].end', value: 9443},
      {path: 'proto_objects.[0].name', value: 'pending-tcp'},
      {path: 'proto_objects.[0].id', value: 17},
      {path: 'routing.[0].name', value: 'pending-main'},
    ],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await expect(page.getByRole('button', {name: 'Review draft · 13'})).toBeVisible();
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const policies = page.getByRole('group', {name: 'Policies'});
  await expect(policies.getByRole('button', {name: /Pending policy office office reject Disabled Pending/i}))
    .toBeVisible();

  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await expect(page.getByRole('group', {name: 'Address objects'})
    .getByRole('button', {name: /pending-office fqdn pending.example .* Pending/i})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Port objects'})
    .getByRole('button', {name: /pending-https Port range 8443–9443 .* Pending/i})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Protocol objects'})
    .getByRole('button', {name: /pending-tcp IP protocol 17 .* Pending/i})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button', {name: /pending-main routing 1 destination · round-robin Pending/i})).toBeVisible();

  const search = page.getByRole('searchbox', {name: 'Search'});
  await search.fill('Pending policy');
  await expect(page.getByRole('group', {name: 'Search results'})
    .getByRole('button', {name: /Pending policy Policy Pending reject/i})).toBeVisible();
  await search.fill('pending.example');
  await expect(page.getByRole('group', {name: 'Search results'})
    .getByRole('button', {name: /pending-office Address Pending @ FQDN · pending.example/i})).toBeVisible();
});

test('shows and reopens structural creates from primary policy and object lists', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true, structuralDraftsReady: true,
    initialStructuralOperations: [{
      op: 'create', local_id: 'list-policy', client_id: 'list-policy',
      collection: 'policy', position: {last: true},
      fields: {
        name: 'pending-policy', disabled: false, proto: 'pending-protocol', src: ['pending-address'],
        sport: [], dst: ['internet'], dport: ['pending-port'], features: [], action: 'accept', nat: '',
        routing: 'pending-routing', tls_profile: '', ssh_profile: '', detection_profile: '',
        content_profile: '', alg_dns_profile: '', script_profile: '',
      },
    }, {
      op: 'create', local_id: 'list-address', client_id: 'list-address',
      collection: 'address_objects', position: {last: true},
      fields: {name: 'pending-address', type: 'cidr', value: '203.0.113.0/24'},
    }, {
      op: 'create', local_id: 'list-port', client_id: 'list-port',
      collection: 'port_objects', position: {last: true},
      fields: {name: 'pending-port', start: 8443, end: 8444},
    }, {
      op: 'create', local_id: 'list-protocol', client_id: 'list-protocol',
      collection: 'proto_objects', position: {last: true},
      fields: {name: 'pending-protocol', id: 143},
    }, {
      op: 'create', local_id: 'list-routing', client_id: 'list-routing',
      collection: 'routing', position: {last: true},
      fields: {
        name: 'pending-routing', dnat_address: ['pending-address'], dnat_port: ['pending-port'],
        dnat_lb_method: 'round-robin', rewrite_sni: '', rewrite_sni_to: '',
      },
    }],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const policies = page.getByRole('group', {name: 'Policies'});
  const pendingPolicy = policies.getByRole('button').filter({hasText: 'pending-policy'});
  await expect(pendingPolicy).toContainText('Pending create');
  await expect(pendingPolicy).toContainText('pending-address');
  await pendingPolicy.click();
  let editor = page.getByRole('dialog', {name: 'Create policy'});
  await expect(editor.getByLabel('Name')).toHaveValue('pending-policy');
  await expect(editor.getByRole('button', {name: /pending-address pending draft/i})).toContainText('CIDR');
  await editor.getByRole('button', {name: 'Cancel'}).click();

  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  for (const [groupName, itemName, usageCount] of [
    ['Address objects', 'pending-address', 2],
    ['Port objects', 'pending-port', 2],
    ['Protocol objects', 'pending-protocol', 1],
    ['Profiles and routing', 'pending-routing', 1],
  ] as const) {
    const row = page.getByRole('group', {name: groupName})
      .getByRole('button').filter({hasText: itemName});
    await expect(row).toContainText('Pending create');
    await expect(row).toContainText(`Uses: ${usageCount} draft`);
  }
  await page.getByRole('group', {name: 'Address objects'})
    .getByRole('button').filter({hasText: 'pending-address'}).click();
  editor = page.getByRole('dialog', {name: 'Create address object'});
  await expect(editor.getByLabel('Address', {exact: true})).toHaveValue('203.0.113.0/24');
  await expect(editor.getByRole('heading', {name: 'Used in draft'})).toBeVisible();
  const routingLink = editor.getByRole('button', {name: /pending-routing Routing/});
  await expect(editor.getByRole('button', {name: /pending-policy Policy/})).toBeVisible();
  await routingLink.click();
  const routing = page.getByRole('dialog', {name: 'Create profile'});
  await expect(routing.getByLabel('Name')).toHaveValue('pending-routing');
  await routing.getByRole('button', {name: 'Cancel'}).click();
  await expect(routingLink).toBeFocused();
  await editor.getByRole('button', {name: 'Cancel'}).click();
  await page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button').filter({hasText: 'pending-routing'}).click();
  editor = page.getByRole('dialog', {name: 'Create profile'});
  await expect(editor.getByRole('button', {name: /pending-policy Policy/})).toBeVisible();
  await expect(editor.getByLabel('Name')).toHaveValue('pending-routing');
});

test('renders pending policy creates and moves in effective draft order', async ({page}) => {
  const policyFields = (name: string) => ({
    name, disabled: false, proto: 'tcp', src: ['office'], sport: [], dst: ['internet'], dport: [],
    features: [], action: 'accept', nat: '', routing: '', tls_profile: '', ssh_profile: '',
    detection_profile: '', content_profile: '', alg_dns_profile: '', script_profile: '',
  });
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true, structuralDraftsReady: true,
    secondPolicy: true,
    initialStructuralOperations: [{
      op: 'create', local_id: 'ordered-first', client_id: 'ordered-first',
      collection: 'policy', position: {first: true}, fields: policyFields('Pending first'),
    }, {
      op: 'create', local_id: 'ordered-before', client_id: 'ordered-before',
      collection: 'policy', position: {before: 'policy-0'}, fields: policyFields('Pending before'),
    }, {
      op: 'move', local_id: 'ordered-move', collection: 'policy',
      entity_id: 'policy-0', position: {last: true},
    }],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const rows = page.getByRole('group', {name: 'Policies'}).getByRole('button');
  await expect(rows).toHaveCount(4);
  await expect(rows.nth(0)).toContainText('Pending first');
  await expect(rows.nth(1)).toContainText('Pending before');
  await expect(rows.nth(2)).toContainText('Policy 2');
  await expect(rows.nth(3)).toContainText('Policy 1');

  await rows.nth(0).click();
  let editor = page.getByRole('dialog', {name: 'Create policy'});
  await expect(editor.getByLabel('Placement')).toHaveValue('first');
  await editor.getByRole('button', {name: 'Cancel'}).click();

  await rows.nth(3).click();
  editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(editor.getByLabel('Draft order')).toHaveValue('last');
});

test('reviews relative policy positions in the same direction as the policy list', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', commitReady: true, validationReady: true, structuralDraftsReady: true, secondPolicy: true,
    initialStructuralOperations: [{
      op: 'move', local_id: 'move-office', collection: 'policy',
      entity_id: 'policy-0', position: {after: 'policy-1'},
    }],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const rows = page.getByRole('group', {name: 'Policies'}).getByRole('button');
  await expect(rows.nth(0)).toContainText('Policy 2');
  await expect(rows.nth(1)).toContainText('Policy 1');
  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const move = page.getByRole('row').filter({hasText: 'policy · move'});
  await expect(move).toContainText('After Policy 2 (policy-1)');
  await expect(move).toContainText('Policy 1 (policy-0)');
  const edit = move.getByRole('button', {name: 'Edit', exact: true});
  await edit.click();
  const order = page.getByRole('dialog', {name: 'Edit Policy 1'}).getByLabel('Draft order');
  await expect(order).toHaveValue('after:policy-1');
  await expect(order.locator('option:checked')).toHaveText('After Policy 2');
  await page.keyboard.press('Escape');
  await expect(edit).toBeFocused();
  await expect(edit).toHaveAccessibleDescription(/Policy 1 .*After Policy 2/);
  await expect(move.getByRole('button', {name: /Remove move/})).toHaveAccessibleDescription(/Policy 1 .*After Policy 2/);
});

test('projects ordered draft operations in request order', async ({page}) => {
  const fields = (name: string) => ({
    name, disabled: false, proto: 'tcp', src: ['office'], sport: [], dst: ['internet'], dport: [],
    features: [], action: 'accept', nat: '', routing: '', tls_profile: '', ssh_profile: '',
    detection_profile: '', content_profile: '', alg_dns_profile: '', script_profile: '',
  });
  await mockSystemApi(page, {
    smithproxy: 'ready', structuralDraftsReady: true, secondPolicy: true,
    initialStructuralOperations: [{
      op: 'create', local_id: 'ordered-anchor', client_id: 'ordered-anchor',
      collection: 'policy', position: {last: true}, fields: fields('Pending anchor'),
    }, {
      op: 'move', local_id: 'ordered-live-move', collection: 'policy',
      entity_id: 'policy-0', position: {before: 'client:ordered-anchor'},
    }, {
      op: 'create', local_id: 'ordered-after-move', client_id: 'ordered-after-move',
      collection: 'policy', position: {before: 'policy-0'}, fields: fields('Pending after move'),
    }],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const rows = page.getByRole('group', {name: 'Policies'}).getByRole('button');
  await expect(rows).toHaveCount(4);
  await expect(rows.nth(0)).toContainText('Policy 2');
  await expect(rows.nth(1)).toContainText('Pending after move');
  await expect(rows.nth(2)).toContainText('Policy 1');
  await expect(rows.nth(3)).toContainText('Pending anchor');
});

for (const direction of ['before', 'after'] as const) {
  test(`chains ordered creates and moves through earlier client identifiers (${direction})`, async ({page}) =>
    exerciseOrderedChain(page, direction));
}

async function exerciseOrderedChain(page: Page, direction: 'before' | 'after') {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true, structuralDraftsReady: true,
    structuralMutationRequests: [],
    initialStructuralOperations: [{
      op: 'create', local_id: 'chain-policy', client_id: 'chain-policy', collection: 'policy',
      position: {[direction]: 'policy-0'},
      fields: {
        name: 'pending-anchor', disabled: true, proto: 'tcp', src: ['office'], sport: ['ephemeral'], ingress_role: 'inside',
        dst: ['internet'], dport: ['https'], egress_role: 'outside', features: [], action: 'accept', nat: 'auto', routing: '',
        tls_profile: '', ssh_profile: '', detection_profile: '', content_profile: '',
        alg_dns_profile: '', script_profile: '',
      },
    }, {
      op: 'create', local_id: 'chain-policy-later', client_id: 'chain-policy-later', collection: 'policy',
      position: {last: true},
      fields: {
        name: 'pending-later', disabled: false, proto: 'tcp', src: ['office'], sport: [],
        dst: ['internet'], dport: [], features: [], action: 'accept', nat: '', routing: '',
        tls_profile: '', ssh_profile: '', detection_profile: '', content_profile: '',
        alg_dns_profile: '', script_profile: '',
      },
    }, {
      op: 'create', local_id: 'chain-rule', client_id: 'chain-rule',
      collection: 'content_profiles.content_rules', parent_id: 'content-0', position: {last: true},
      fields: {
        match: '[redacted:replace]', fill_length: false, replace_each_nth: 0,
      },
    }, {
      op: 'create', local_id: 'chain-flow', client_id: 'chain-flow',
      collection: 'starttls_signatures.flow', parent_id: 'starttls-signature-0', position: {last: true},
      fields: {
        side: 'r', type: 'regex', bytes_start: 0, bytes_max: 32, signature: '[redacted:replace]',
      },
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('group', {name: 'Policies'}).getByRole('button')
    .filter({hasText: 'pending-anchor'}).click();
  let editor = page.getByRole('dialog', {name: 'Create policy'});
  await expect(editor.getByLabel('Placement')).toHaveValue(`${direction}:policy-0`);
  await expect(editor.getByLabel('Placement').locator(`option[value="${direction}:client:chain-policy-later"]`))
    .toHaveCount(0);
  await editor.getByRole('button', {name: 'Cancel'}).click();
  await page.getByRole('group', {name: 'Policies'}).getByRole('button', {name: /Policy 1/i}).click();
  editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await editor.getByLabel('Draft order').selectOption(`${direction}:client:chain-policy-later`);
  await editor.getByRole('button', {name: 'Save order to draft'}).click();
  await expect(editor.getByText('Saved to draft')).toBeVisible();
  await editor.getByRole('button', {name: 'Cancel'}).click();
  await page.getByRole('button', {name: 'New policy'}).click();
  editor = page.getByRole('dialog', {name: 'Create policy'});
  await editor.getByLabel('Name').fill('before-pending-policy');
  await editor.getByLabel('Placement').selectOption(`${direction}:client:chain-policy`);
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  await selectObjectCategory(page, 'Profiles and routing');
  await page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button', {name: /capture content/i}).click();
  let parent = page.getByRole('dialog', {name: 'Edit capture'});
  await parent.getByRole('group', {name: 'Content rules'})
    .getByRole('button', {name: /Rule 1/i}).click();
  editor = page.getByRole('dialog', {name: 'Edit Content rule 1'});
  await editor.getByLabel('Draft order').selectOption(`${direction}:client:chain-rule`);
  await editor.getByRole('button', {name: 'Save order to draft'}).click();
  await expect(editor.getByText('Saved to draft')).toBeVisible();
  await editor.getByRole('button', {name: 'Cancel'}).click();
  await parent.getByRole('button', {name: 'New content rule'}).click();
  editor = page.getByRole('dialog', {name: 'Create content rule'});
  await editor.getByLabel('Placement', {exact: true}).selectOption(`${direction}:client:chain-rule`);
  await editor.getByLabel('New content match expression').fill('CHAIN-RULE');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();
  await parent.getByRole('button', {name: 'Cancel'}).click();

  const trust = await selectSecurityCategory(page, 'STARTTLS signatures');
  await trust.getByRole('button', {name: /smtp\/starttls STARTTLS signature/i}).click();
  parent = page.getByRole('dialog', {name: 'Edit smtp/starttls'});
  await parent.getByRole('button', {name: /1\. R · regex/i}).click();
  editor = page.getByRole('dialog', {name: 'Edit Flow R'});
  await editor.getByLabel('Draft order').selectOption(`${direction}:client:chain-flow`);
  await editor.getByRole('button', {name: 'Save order to draft'}).click();
  await expect(editor.getByText('Saved to draft')).toBeVisible();
  await editor.getByRole('button', {name: 'Cancel'}).click();
  await parent.getByRole('button', {name: 'New flow step'}).click();
  editor = page.getByRole('dialog', {name: 'Create signature flow step'});
  await editor.getByLabel('Placement', {exact: true}).selectOption(`${direction}:client:chain-flow`);
  await editor.getByLabel('New signature flow expression').fill('CHAIN-FLOW');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(6);
  expect(state.structuralMutationRequests!.map(request => request.operation.position)).toEqual([
    {[direction]: 'client:chain-policy-later'},
    {[direction]: 'client:chain-policy'},
    {[direction]: 'client:chain-rule'},
    {[direction]: 'client:chain-rule'},
    {[direction]: 'client:chain-flow'},
    {[direction]: 'client:chain-flow'},
  ]);
}

test('shows and reopens pending security rules and flow creates in context', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true, structuralDraftsReady: true,
    initialStructuralOperations: [{
      op: 'create', local_id: 'context-ca', client_id: 'context-ca',
      collection: 'tls_ca', position: {last: true},
      fields: {name: 'pending-ca', path: '[redacted:replace]'},
    }, {
      op: 'create', local_id: 'context-signature', client_id: 'context-signature',
      collection: 'starttls_signatures', position: {last: true},
      fields: {
        cat: 'mail', name: 'pending-smtp', side: 'server', severity: 4,
        group: 'mail', enables: 'tls', engine: 'builtin',
      },
    }, {
      op: 'create', local_id: 'context-signature-first-flow', client_id: 'context-signature-first-flow',
      collection: 'starttls_signatures.flow', parent_id: 'context-signature', position: {last: true},
      fields: {
        side: 'w', type: 'simple', bytes_start: 0, bytes_max: 128,
        signature: '[redacted:replace]',
      },
    }, {
      op: 'create', local_id: 'context-content-rule', client_id: 'context-content-rule',
      collection: 'content_profiles.content_rules', parent_id: 'content-0', position: {last: true},
      fields: {
        match: '[redacted:replace]', replace: '[redacted:clear]',
        fill_length: true, replace_each_nth: 3,
      },
    }, {
      op: 'create', local_id: 'context-signature-flow', client_id: 'context-signature-flow',
      collection: 'starttls_signatures.flow', parent_id: 'starttls-signature-0', position: {last: true},
      fields: {
        side: 'r', type: 'regex', bytes_start: 8, bytes_max: 256,
        signature: '[redacted:replace]',
      },
    }],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  const trust = await selectSecurityCategory(page, 'Trust');
  const pendingAuthority = trust.getByRole('button').filter({hasText: 'pending-ca'});
  await expect(pendingAuthority).toContainText('Pending create');
  const search = page.getByRole('searchbox', {name: 'Filter object list'});
  await search.fill('unknown-ca');
  await expect(page.getByText('1 new object hidden by filters')).toBeVisible();
  await search.clear();
  await pendingAuthority.click();
  let editor = page.getByRole('dialog', {name: 'Create certificate authority'});
  await expect(editor.getByLabel('Name')).toHaveValue('pending-ca');
  await expect(editor.getByLabel('New CA path')).toHaveValue('');
  await editor.getByRole('button', {name: 'Cancel'}).click();

  const starttls = await selectSecurityCategory(page, 'STARTTLS signatures');
  const pendingSignature = starttls.getByRole('button').filter({hasText: 'pending-smtp'});
  await expect(pendingSignature).toContainText('1 flow step');
  await pendingSignature.click();
  editor = page.getByRole('dialog', {name: 'Create signature'});
  await expect(editor.getByLabel('Name')).toHaveValue('pending-smtp');
  await expect(editor.getByLabel('New signature first flow expression')).toHaveValue('');
  await editor.getByRole('button', {name: 'Cancel'}).click();

  await selectObjectCategory(page, 'Profiles and routing');
  await page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button', {name: /^capture content /u}).click();
  const contentEditor = page.getByRole('dialog', {name: 'Edit capture'});
  const pendingRule = contentEditor.getByRole('group', {name: 'Content rules'})
    .getByRole('button').filter({hasText: 'Pending rule'});
  await expect(pendingRule).toContainText('empty replacement');
  await expect(pendingRule).toContainText('Pending create');
  await pendingRule.click();
  editor = page.getByRole('dialog', {name: 'Create content rule'});
  await expect(editor.getByLabel('New content match expression')).toHaveValue('');
  await editor.getByRole('button', {name: 'Cancel'}).click();
  await contentEditor.getByRole('button', {name: 'Cancel'}).click();

  const refreshedTrust = await selectSecurityCategory(page, 'STARTTLS signatures');
  await refreshedTrust.getByRole('button').filter({hasText: 'smtp/starttls'}).click();
  const signatureEditor = page.getByRole('dialog', {name: 'Edit smtp/starttls'});
  const pendingFlow = signatureEditor.getByRole('group', {name: 'Signature flow steps'})
    .getByRole('button').filter({hasText: 'Pending'});
  await expect(pendingFlow).toContainText('bytes 8…256');
  await pendingFlow.click();
  editor = page.getByRole('dialog', {name: 'Create signature flow step'});
  await expect(editor.getByLabel('New signature flow expression')).toHaveValue('');
});

for (const scenario of ['validation', 'commit', 'invalid header', 'missing record'] as const) {
  test(`looks up a failed draft request in audit · ${scenario}`, async ({page}) => {
    const revision = `sha256:${'1'.repeat(64)}`;
    await mockSystemApi(page, {
      smithproxy: 'ready', validationReady: true, commitReady: true,
      configRevision: revision, savedConfigRevision: revision,
      initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
    }, true);
    const committing = scenario === 'commit';
    const operation = committing ? 'commit' : 'validate';
    await page.route(`**/api/v1/config/draft/${operation}`, route => route.fulfill({
      status: committing ? 503 : 422,
      headers: {'X-Request-ID': scenario === 'invalid header' ? 'invalid' : 'abc123-7'},
      ...committing ? {body: ''} : {json: {error: {
        message: 'transaction validation rejected', request_id: 'abc123-7',
        details: {code: 'duplicate_entry', detail: 'Duplicate entry.', path: 'address_objects', operation: 0},
      }}},
    }));
    const requests = scenario === 'missing record' ? [] : ['abc123-7', 'abc123-71'];
    const entries = requests.map((request, index) => ({
      id: `audit-${index + 1}`, occurred_at_unix_ms: Date.now() - 30000 + index, request_id: request,
      operation: `config.draft.${operation}`, outcome: 'rejected', authentication: 'gateway', actor: null,
      target_count: 1, targets: ['policy.[0].action'], targets_truncated: false,
    }));
    // Leave the operator on an older page whose filters exclude the failed request.
    if (committing) {
      for (let i = 1; i <= 27; i++) {
        entries.push({
          ...entries[0]!, id: `audit-${i + 2}`, request_id: `def456-${i}`,
          occurred_at_unix_ms: Date.now() - 20000 + i, authentication: 'session', outcome: 'conflict',
          targets: [`policy.[${i}].action`],
        });
      }
    }
    await page.route('**/api/v1/audit/recent', route => route.fulfill({json: {
      source: 'gui-core', actor_available: false, entries,
    }}));
    await page.goto('/');
    const click = (name: string) => page.getByRole('button', {name, exact: true}).click();
    const regularSearch = page.getByRole('searchbox', {name: /Request ID/});
    const outcome = page.getByRole('combobox', {name: 'Outcome', exact: true});
    const method = page.getByRole('combobox', {name: 'Authentication', exact: true});
    const pages = page.getByRole('group', {name: 'Audit pages'});
    if (committing) {
      await click('Logs');
      await click('Management audit');
      await regularSearch.fill('policy');
      await outcome.selectOption('conflict');
      await method.selectOption('session');
      await click('Older');
      await expect(pages).toContainText('26–27 of 27');
    }
    await page.getByRole('button', {name: 'Review draft · 1'}).click();
    await page.getByRole('button', {name: 'Commit configuration'}).click();
    const find = page.getByRole('button', {name: 'Find in audit'});
    if (scenario === 'invalid header') {
      await expect(page.getByRole('alert').filter({hasText: /422|duplicate/i})).toBeVisible();
      await expect(find).toHaveCount(0);
      return;
    }
    await expect(find).toBeVisible();
    await find.click();
    await expect(page.locator('.logs-content')).toBeFocused();
    const search = page.getByRole('searchbox', {name: 'Exact request ID'});
    await expect(search).toHaveValue('abc123-7');
    await expect(method).toHaveValue('all');
    await expect(outcome).toHaveValue('all');
    if (scenario === 'missing record') {
      await expect(page.getByText('No record for this request in the recent audit history.')).toBeVisible();
      await click('Clear filters');
      await expect(page.getByText('No recent audit records.')).toBeVisible();
      return;
    }
    const audit = page.getByRole('list', {name: 'Management audit'});
    await expect(audit.getByRole('listitem')).toHaveCount(1);
    await expect(audit.getByText('abc123-7')).toBeVisible();
    await expect(audit.locator('strong')).toHaveText(committing ? 'Configuration commit' : 'Draft validation');
    const status = audit.getByText('Rejected', {exact: true});
    for (const width of [390, 1280]) {
      await page.setViewportSize({width, height: 800});
      await expect.poll(() => status.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
    }
    if (committing) {
      await click('Review draft · 1');
      await expect(find).toBeVisible();
      await click('Logs');
      await click('Management audit');
      await expect(regularSearch).toHaveValue('policy');
      await expect(outcome).toHaveValue('conflict');
      await expect(method).toHaveValue('session');
      await expect(pages).toContainText('26–27 of 27');
      await expect(audit.getByRole('listitem').first()).toContainText('policy.[2].action');
      return;
    }
    await search.fill('abc123');
    await expect(audit.getByRole('listitem')).toHaveCount(2);
    await page.getByRole('button', {name: 'Clear filters'}).click();
    await expect(page.getByRole('searchbox', {name: /Request ID/})).toHaveValue('');
  });
}

test('validates and atomically commits the draft with one administrator action', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    configRevision: `sha256:${'1'.repeat(64)}`,
    savedConfigRevision: `sha256:${'1'.repeat(64)}`,
    validationRequests: [],
    commitRequests: [],
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 1'}).click();

  const preflight = page.getByRole('region', {name: 'Draft preflight'});
  const commit = preflight.getByRole('button', {name: 'Commit configuration'});
  await expect(commit).toBeEnabled();
  await commit.click();

  await expect(page.getByText('Draft: 0 changes')).toHaveCount(0);
  await expect(page.getByText('No pending changes')).toBeVisible();
  await expect(page.getByRole('status').filter({hasText: 'Configuration committed'})).toContainText(
    '1 operation · 1 warning · restart required',
  );
  await expect(page.getByRole('status').filter({
    hasText: 'Running configuration changed.',
  })).toHaveCount(0);
  expect(state.commitRequests).toEqual([{
    expectedVersion: 1,
    keys: ['expected_version'],
    csrf: '1',
  }]);
  expect(state.validationRequests).toEqual([{
    expectedVersion: 1,
    keys: ['expected_version'],
    csrf: '1',
  }]);
  await expectNoWcagViolations(page);
});

test('does not report its own revision when polling overlaps an atomic commit', async ({page}) => {
  const firstRevision = `sha256:${'1'.repeat(64)}`;
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    commitResponseDelayMs: 3_000, configFetches: 0,
    configRevision: firstRevision, savedConfigRevision: firstRevision,
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  await page.getByRole('region', {name: 'Draft preflight'})
    .getByRole('button', {name: 'Commit configuration'}).click();

  // Smithproxy has installed the revision, but the commit response which
  // identifies it as local is deliberately still in flight.
  await expect.poll(() => state.configRevision).toBe(`sha256:${'2'.repeat(64)}`);
  await expect.poll(() => page.locator('smithproxy-gui').evaluate((app: HTMLElement & {
    draftCommitting: boolean; localCommitPending: boolean;
  }) => app.draftCommitting && app.localCommitPending)).toBe(true);
  await page.evaluate(() => {
    const advanced = Date.now() + 31_000;
    Date.now = () => advanced;
    window.dispatchEvent(new Event('online'));
  });
  await expect.poll(() => state.configFetches).toBeGreaterThan(1);
  await expect.poll(() => page.locator('smithproxy-gui').evaluate((app: HTMLElement & {
    localCommitPending: boolean;
  }) => app.localCommitPending)).toBe(true);

  await expect(page.getByRole('status').filter({
    hasText: 'Running configuration changed.',
  })).toHaveCount(0);
  await expect(page.getByRole('status').filter({hasText: 'Configuration committed:'})).toBeVisible();
  await expect(page.getByRole('heading', {name: 'No pending changes'})).toBeVisible();
  await expect(page.getByRole('contentinfo')).not.toContainText('Draft:');

  // Once the committed revision has been acknowledged, a later unrelated
  // revision must still be reported as external work.
  await expect.poll(() => page.locator('smithproxy-gui').evaluate((app: HTMLElement & {
    localCommitPending: boolean;
  }) => app.localCommitPending)).toBe(false);
  const acknowledgedFetches = state.configFetches ?? 0;
  state.configRevision = `sha256:${'3'.repeat(64)}`;
  await page.evaluate(() => {
    const advanced = Date.now() + 31_000;
    Date.now = () => advanced;
    window.dispatchEvent(new Event('online'));
  });
  await expect.poll(() => state.configFetches ?? 0).toBeGreaterThan(acknowledgedFetches);
  await expect(page.getByRole('status').filter({
    hasText: 'Running configuration changed.',
  })).toBeVisible();
});

test('reviews and removes a structural draft operation', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    structuralRemovalRequests: [],
    initialStructuralOperations: [{
      op: 'move', local_id: 'move-policy-1', collection: 'policy',
      entity_id: 'cfg:policy:second', position: {before: 'cfg:policy:first'},
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 1'}).click();

  await expect(page.getByText('Version 1 · 1 pending operation')).toBeVisible();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(table).toContainText('policy · move');
  await expect(table).toContainText('cfg:policy:second');
  await expect(table.getByRole('row').filter({hasText: 'policy · move'}).locator('.draft-transition-value'))
    .toHaveText([
      /Persistent\s*cfg:policy:second · Current position/u,
      /Pending\s*Before cfg:policy:first/u,
    ]);
  await table.getByRole('button', {name: /Remove move operation move-policy-1/u}).click();

  await expect(page.getByText('No pending changes')).toBeVisible();
  expect(state.structuralRemovalRequests).toEqual([{
    expectedVersion: 1, localId: 'move-policy-1', csrf: '1',
  }]);
});

test('removes pending create operations only after their draft dependents', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', structuralRemovalRequests: [],
    initialStructuralOperations: [{
      op: 'create', local_id: 'create-address-pending', collection: 'address_objects',
      client_id: 'create-address-pending', position: {last: true},
      fields: {name: 'pending-office', type: 'cidr', value: '192.0.2.0/24'},
    }, {
      op: 'create', local_id: 'create-policy-pending', collection: 'policy',
      client_id: 'create-policy-pending', position: {last: true},
      fields: {
        name: 'pending-policy', disabled: false, proto: 'tcp', src: ['pending-office'],
        sport: [], dst: ['internet'], dport: [], features: [], action: 'accept', nat: '',
        routing: '', tls_profile: '', ssh_profile: '', detection_profile: '',
        content_profile: '', alg_dns_profile: '', script_profile: '',
      },
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 2'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const addressRow = table.getByRole('row').filter({hasText: 'address_objects · create'});
  const policyRow = table.getByRole('row').filter({hasText: 'policy · create'});
  await expect(addressRow.locator('.draft-value')).toHaveText('pending-office · CIDR 192.0.2.0/24 · Last');
  await expect(policyRow).toContainText('pending-policy · Last');
  await expect(policyRow.locator('.action-badge')).toHaveText('accept');
  await expect(policyRow.locator('.draft-transition-value')).toHaveText([
    /Source\s*pending-office/u, /Destination\s*internet/u,
  ]);
  const addressRemove = addressRow.getByRole('button', {name: /Remove create operation/u});
  await expect(addressRemove).toBeDisabled();
  await expect(addressRemove).toHaveAttribute(
    'title', 'Remove pending draft references before removing this create operation.',
  );

  await addressRow.getByRole('button', {name: 'pending-policy', exact: true}).click();
  await expect(policyRow).toBeFocused();
  expect(state.structuralRemovalRequests).toHaveLength(0);
  await policyRow.getByRole('button', {name: /Remove create operation/u}).click();
  await expect(addressRemove).toBeEnabled();
  await addressRemove.click();
  await expect(page.getByText('No pending changes')).toBeVisible();
  expect(state.structuralRemovalRequests).toEqual([{
    expectedVersion: 1, localId: 'create-policy-pending', csrf: '1',
  }, {
    expectedVersion: 2, localId: 'create-address-pending', csrf: '1',
  }]);
});

test('blocks removal of pending ordered anchors until position dependents are removed', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', structuralRemovalRequests: [],
    initialStructuralOperations: [{
      op: 'create', local_id: 'ordered-anchor', client_id: 'ordered-anchor',
      collection: 'policy', position: {last: true},
      fields: {
        name: 'pending-anchor', disabled: true, proto: 'tcp', src: ['office'], sport: ['ephemeral'], ingress_role: 'inside',
        dst: ['internet'], dport: ['https'], egress_role: 'outside', features: [], action: 'accept', nat: 'auto', routing: '',
        tls_profile: '', ssh_profile: '', detection_profile: '', content_profile: '',
        alg_dns_profile: '', script_profile: '',
      },
    }, {
      op: 'move', local_id: 'ordered-dependent', collection: 'policy',
      entity_id: 'policy-0', position: {before: 'client:ordered-anchor'},
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 2'}).click();

  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const anchorRow = table.getByRole('row').filter({hasText: 'policy · create'});
  await expect(anchorRow).toContainText('Disabled');
  await expect(anchorRow).toContainText('NAT: auto');
  await expect(anchorRow.locator('.draft-transition-value')).toHaveText([
    /Source\s*office\s*Ports: ephemeral\s*Role: inside/u,
    /Destination\s*internet\s*Ports: https\s*Role: outside/u,
  ]);
  const dependentRow = table.getByRole('row').filter({hasText: 'policy · move'});
  const anchorRemove = anchorRow.getByRole('button', {name: /Remove create operation/u});
  await expect(anchorRemove).toBeDisabled();
  await expect(anchorRemove).toHaveAttribute(
    'title', 'Remove dependent draft changes before removing this pending item.',
  );

  await anchorRow.getByRole('button', {name: 'Move policy-0', exact: true}).click();
  await expect(dependentRow).toBeFocused();
  expect(state.structuralRemovalRequests).toHaveLength(0);
  await expect(dependentRow).toContainText('Before pending-anchor (client:ordered-anchor)');
  await dependentRow.getByRole('button', {name: /Remove move operation/u}).click();
  await expect(anchorRemove).toBeEnabled();
  await anchorRemove.click();
  await expect(page.getByText('No pending changes')).toBeVisible();
  expect(state.structuralRemovalRequests).toEqual([{
    expectedVersion: 1, localId: 'ordered-dependent', csrf: '1',
  }, {
    expectedVersion: 2, localId: 'ordered-anchor', csrf: '1',
  }]);
});

test('creates and reopens an address object through a structural drawer', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    primitiveStructuralDraftsReady: true,
    structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Address objects');
  const create = page.getByRole('button', {name: 'New address'});
  await expect(create).toBeEnabled();
  await create.click();

  let editor = page.getByRole('dialog', {name: 'Create address object'});
  await expect(editor.getByLabel('Type').locator('option')).toHaveText(['CIDR', 'FQDN']);
  await editor.getByLabel('Name').fill('office');
  await editor.getByLabel('Address', {exact: true}).fill('192.0.2.0/24');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText('An address object with this name already exists.')).toBeVisible();
  expect(state.structuralMutationRequests).toEqual([]);

  await editor.getByLabel('Name').fill('branch-office');
  await editor.getByLabel('Type').selectOption('fqdn');
  await editor.getByLabel('Address', {exact: true}).fill('bad..example');
  await expect(editor.locator('.address-insight')).toContainText('Enter a valid ASCII DNS host name');
  await expect(editor.getByRole('button', {name: 'Evaluate'})).toBeDisabled();
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText('FQDN address objects require a valid ASCII DNS host name.')).toBeVisible();
  expect(state.structuralMutationRequests).toEqual([]);

  await editor.getByLabel('Type').selectOption('cidr');
  await editor.getByLabel('Address', {exact: true}).fill('192.0.2.37');
  await expect(editor.locator('.address-insight'))
    .toHaveText('IPv4 /32 · single address · 192.0.2.37');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(1);
  const request = state.structuralMutationRequests![0]!;
  expect(request.expectedVersion).toBe(0);
  expect(request.csrf).toBe('1');
  expect(request.operation).toMatchObject({
    op: 'create', collection: 'address_objects', position: {last: true},
    fields: {name: 'branch-office', type: 'cidr', value: '192.0.2.37/32'},
  });
  expect(request.operation.local_id).toMatch(/^create-address-[0-9a-f-]{36}$/u);
  expect(request.operation.client_id).toBe(request.operation.local_id);

  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(table).toContainText('address_objects · create');
  await expect(table).toContainText('branch-office');
  await table.getByRole('button', {name: 'Edit'}).click();
  editor = page.getByRole('dialog', {name: 'Create address object'});
  await expect(editor.getByLabel('Name')).toHaveValue('branch-office');
  await expect(editor.getByLabel('Address', {exact: true})).toHaveValue('192.0.2.37/32');
});

test('creates and reopens bounded port and protocol objects', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    primitiveStructuralDraftsReady: true,
    structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  await selectObjectCategory(page, 'Port objects');
  await page.getByRole('button', {name: 'New port'}).click();
  let editor = page.getByRole('dialog', {name: 'Create port object'});
  await editor.getByLabel('Name').fill('https');
  await editor.getByLabel('First port').fill('9000');
  await editor.getByLabel('Last port').fill('8000');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText(/valid ascending port range/u)).toBeVisible();
  expect(state.structuralMutationRequests).toEqual([]);
  await editor.getByLabel('First port').fill('8443');
  await editor.getByLabel('Last port').fill('8444');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText('Port object names must be unique.')).toBeVisible();
  expect(state.structuralMutationRequests).toEqual([]);
  await editor.getByLabel('Name').fill('branch-tls');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  await selectObjectCategory(page, 'Protocol objects');
  await page.getByRole('button', {name: 'New protocol'}).click();
  editor = page.getByRole('dialog', {name: 'Create protocol object'});
  await editor.getByLabel('Name').fill('branch-tcp');
  await editor.getByLabel('IP protocol number').fill('0');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText(/protocol number from 1 to 255/u)).toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(1);
  await editor.getByLabel('IP protocol number').fill('6');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText('Protocol object names and numbers must be unique.')).toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(1);
  await editor.getByLabel('IP protocol number').fill('17');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(2);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operation: {
      op: 'create', collection: 'port_objects', position: {last: true},
      fields: {name: 'branch-tls', start: 8443, end: 8444},
    },
    csrf: '1',
  });
  expect(state.structuralMutationRequests![1]).toMatchObject({
    expectedVersion: 1,
    operation: {
      op: 'create', collection: 'proto_objects', position: {last: true},
      fields: {name: 'branch-tcp', id: 17},
    },
    csrf: '1',
  });

  await page.getByRole('button', {name: 'Review draft · 2'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const portRow = table.getByRole('row').filter({hasText: 'port_objects · create'});
  const protocolRow = table.getByRole('row').filter({hasText: 'proto_objects · create'});
  await expect(portRow).toContainText('branch-tls · Ports 8443–8444 · Last');
  await expect(protocolRow).toContainText('branch-tcp · IP protocol 17 · Last');
  await portRow.getByRole('button', {name: 'Edit'}).click();
  editor = page.getByRole('dialog', {name: 'Create port object'});
  await expect(editor.getByLabel('First port')).toHaveValue('8443');
  await expect(editor.getByLabel('Last port')).toHaveValue('8444');
  await expectNoWcagViolations(page);
});

test('enables all named profile editors without exposing ordered structural operations', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    namedStructuralDraftsReady: true, draftMutationBatches: [],
  };
  // This flow opens an always-editable nested identity drawer. Do not let the
  // generic protected-view helper race the parent Edit button while it closes.
  await mockSystemApi(page, state, true, false);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  await expect(page.getByRole('button', {name: /^New (address|port|protocol|profile)$/u})).toHaveCount(0);
  await selectObjectCategory(page, 'Address objects');
  await expect(page.getByRole('button', {name: 'New address'})).toBeEnabled();
  await selectObjectCategory(page, 'Profiles and routing');
  await expect(page.getByRole('button', {name: 'New profile'})).toBeEnabled();
  await page.getByRole('button', {name: 'New profile'}).click();
  const editor = page.getByRole('dialog', {name: 'Create profile'});
  await expect(editor.getByLabel('Name')).toBeEditable();
  await expect(editor.getByLabel('Profile type')).toBeEnabled();
  await expect(editor.getByLabel('Profile type').locator('option[value="authentication"]')).toHaveCount(1);
  await editor.getByRole('button', {name: 'Cancel'}).click();
  const authentication = page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button', {name: /legacy-auth/i});
  await expect(authentication).toBeVisible();
  await authentication.click();
  const authenticationEditor = page.getByRole('dialog', {name: 'Edit legacy-auth'});
  await authenticationEditor.getByRole('button', {name: /2 entries/i}).click();
  const identityEditor = page.getByRole('dialog', {name: 'legacy-auth identities'});
  await identityEditor.getByRole('button', {name: 'Edit', exact: true}).click();
  await expect(identityEditor.getByLabel('Identity name').nth(0)).toHaveValue('alice');
  await expect(identityEditor.getByLabel('Detection').nth(0)).toHaveValue('detect');
  await expect(identityEditor.getByLabel('Identity name').nth(1)).toHaveValue('bob');
  await expect(identityEditor.getByLabel('TLS').nth(1)).toHaveValue('inspect');
  await identityEditor.getByLabel('Content').nth(0).selectOption('capture');
  await identityEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(identityEditor).not.toBeVisible();
  expect(state.draftMutationBatches).toEqual([[{
    path: 'auth_profiles.[0].identities',
    value: [
      {name: 'alice', detection_profile: 'detect', content_profile: 'capture'},
      {name: 'bob', tls_profile: 'inspect'},
    ],
  }]]);

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(page.getByRole('button', {name: 'New policy'})).toBeDisabled();
});

test('creates an authentication profile and complete identity mappings', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    namedStructuralDraftsReady: true, structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Profiles and routing');
  await page.getByRole('button', {name: 'New profile'}).click();
  let editor = page.getByRole('dialog', {name: 'Create profile'});
  await editor.getByLabel('Name').fill('branch-auth');
  await editor.getByLabel('Profile type').selectOption('authentication');
  await editor.getByLabel('Authenticate').selectOption('true');
  await editor.getByLabel('Resolve identities').selectOption('false');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operation: {
      op: 'create', collection: 'auth_profiles',
      fields: {name: 'branch-auth', authenticate: true, resolve: false},
    },
  });

  await page.getByRole('button', {name: /branch-auth authentication/i}).click();
  editor = page.getByRole('dialog', {name: 'Create profile'});
  await editor.getByRole('button', {name: /No mappings configured/i}).click();
  const identities = page.getByRole('dialog', {name: 'branch-auth identities'});
  await identities.getByLabel('Identity name').fill('branch_user');
  await identities.getByLabel('Detection').selectOption('detect');
  await identities.getByLabel('TLS').selectOption('inspect');
  await identities.getByRole('button', {name: 'Save to draft'}).click();
  await expect(identities).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(2);
  expect(state.structuralMutationRequests![1]).toMatchObject({
    expectedVersion: 1,
    operation: {
      op: 'create', collection: 'auth_profiles',
      fields: {
        name: 'branch-auth', authenticate: true, resolve: false,
        identities: [{name: 'branch_user', detection_profile: 'detect', tls_profile: 'inspect'}],
      },
    },
  });
});

test('creates complete typed routing detection and DNS profiles', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    structuralDraftsReady: true,
    structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  await selectObjectCategory(page, 'Profiles and routing');
  await page.getByRole('button', {name: 'New profile'}).click();
  let editor = page.getByRole('dialog', {name: 'Create profile'});
  await editor.getByLabel('Name').fill('branch-route');
  await expect(editor.getByRole('group', {name: 'Upstream destinations'})).toBeVisible();
  await expect(editor.getByRole('group', {name: 'SNI rewriting'})).toBeVisible();
  const createAddresses = editor.getByRole('group', {name: 'Destination addresses'});
  await createAddresses.getByLabel('Custom value for Destination addresses').fill('backend-a');
  await createAddresses.getByRole('button', {name: 'Add custom value to Destination addresses'}).click();
  await createAddresses.getByLabel('Custom value for Destination addresses').fill('backend-b');
  await createAddresses.getByRole('button', {name: 'Add custom value to Destination addresses'}).click();
  const createPorts = editor.getByRole('group', {name: 'Destination ports'});
  await createPorts.getByLabel('Select value to add to Destination ports').selectOption('https');
  await createPorts.getByRole('button', {name: 'Add to Destination ports'}).click();
  const port = createPorts.getByLabel('Custom value for Destination ports');
  await port.fill('8443, 8443');
  await createPorts.getByRole('button', {name: 'Add custom value to Destination ports'}).click();
  await expect(editor.getByText(/Duplicate destination “8443”/)).toBeVisible();
  await expect(port).toHaveValue('8443, 8443');
  await createPorts.getByLabel('Custom value for Destination ports').fill('8443');
  await createPorts.getByRole('button', {name: 'Add custom value to Destination ports'}).click();
  await editor.getByLabel('Load balancing').selectOption('sticky-l4');
  await editor.getByLabel('Rewrite SNI match').fill('public.example');
  await editor.getByLabel('Rewrite SNI target').fill('private.example');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  await page.getByRole('button', {name: 'New profile'}).click();
  editor = page.getByRole('dialog', {name: 'Create profile'});
  await editor.getByLabel('Name').fill('branch-detect');
  await editor.getByLabel('Profile type').selectOption('detection');
  await expect(editor.getByLabel('Name')).toHaveValue('branch-detect');
  await editor.getByLabel('Detection phase').selectOption({label: 'Post-read'});
  await editor.getByLabel('Detection engines').selectOption('false');
  await editor.getByLabel('Knowledge base').selectOption('true');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  await page.getByRole('button', {name: 'New profile'}).click();
  editor = page.getByRole('dialog', {name: 'Create profile'});
  await editor.getByLabel('Profile type').selectOption('dns');
  await editor.getByLabel('Name').fill('branch-dns');
  await editor.getByLabel('Match request ID').selectOption('false');
  await editor.getByLabel('Randomize response ID').selectOption('true');
  await editor.getByLabel('Cached responses').selectOption('false');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(3);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0, csrf: '1', operation: {
      op: 'create', collection: 'routing', position: {last: true},
      fields: {
        name: 'branch-route', dnat_address: ['backend-a', 'backend-b'], dnat_port: ['https', '8443'],
        dnat_lb_method: 'sticky-l4', rewrite_sni: 'public.example', rewrite_sni_to: 'private.example',
      },
    },
  });
  expect(state.structuralMutationRequests![1]).toMatchObject({
    expectedVersion: 1, csrf: '1', operation: {
      op: 'create', collection: 'detection_profiles',
      fields: {name: 'branch-detect', mode: 2, engines_enabled: false, kb_enabled: true},
    },
  });
  expect(state.structuralMutationRequests![2]).toMatchObject({
    expectedVersion: 2, csrf: '1', operation: {
      op: 'create', collection: 'alg_dns_profiles',
      fields: {name: 'branch-dns', match_request_id: false, randomize_id: true, cached_responses: false},
    },
  });
  for (const request of state.structuralMutationRequests!) {
    expect(request.operation.local_id).toMatch(/^create-profile-[0-9a-f-]{36}$/u);
    expect(request.operation.client_id).toBe(request.operation.local_id);
  }

  await page.getByRole('button', {name: 'Review draft · 3'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const routeRow = table.getByRole('row').filter({hasText: 'routing · create'});
  await expect(routeRow).toContainText('branch-route');
  await expect(table).toContainText('detection_profiles · create');
  await expect(table).toContainText('alg_dns_profiles · create');
  await routeRow.getByRole('button', {name: 'Edit'}).click();
  editor = page.getByRole('dialog', {name: 'Create profile'});
  await expect(editor.getByLabel('Profile type')).toHaveValue('routing');
  await expect(editor.getByRole('group', {name: 'Destination addresses'}).locator('.reference-advisory'))
    .toContainText(['backend-aLiteral or unresolved', 'backend-bLiteral or unresolved']);
  await expect(editor.getByLabel('Rewrite SNI target')).toHaveValue('private.example');
  await expectNoWcagViolations(page);
});

test('creates and reopens complete content SSH and script profiles', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  await selectObjectCategory(page, 'Profiles and routing');
  await page.getByRole('button', {name: 'New profile'}).click();
  let editor = page.getByRole('dialog', {name: 'Create profile'});
  await editor.getByLabel('Profile type').selectOption('content');
  await editor.getByLabel('Name').fill('branch-content');
  await expect(editor.getByRole('group', {name: 'Payload capture'})).toBeVisible();
  await expect(editor.getByRole('group', {name: 'Webhook delivery'})).toBeVisible();
  await expect(editor.getByRole('group', {name: 'Traffic fingerprints'})).toBeVisible();
  await expect(editor.getByRole('group', {name: 'Session scope'})).toBeVisible();
  await editor.getByLabel('Payload capture').selectOption('true');
  await editor.getByLabel('Capture format').selectOption('pcap_single');
  await editor.getByLabel('Client capture limit (bytes)').fill('4096');
  await editor.getByLabel('Server capture limit (bytes)').fill('8192');
  await editor.getByLabel('Webhook', {exact: true}).selectOption('true');
  await editor.getByLabel('JA4 TLS ClientHello').selectOption('true');
  await editor.getByLabel('Session filter', {exact: true}).fill('PRIVATE-CONTENT-FILTER');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  await page.getByRole('button', {name: 'New profile'}).click();
  editor = page.getByRole('dialog', {name: 'Create profile'});
  await editor.getByLabel('Profile type').selectOption('ssh');
  await editor.getByLabel('Name').fill('branch-ssh');
  await expect(editor.getByRole('group', {name: 'Upstream host identity'})).toBeVisible();
  await expect(editor.getByRole('group', {name: 'Session permissions'})).toBeVisible();
  await expect(editor.getByRole('group', {name: 'Forwarding permissions'})).toBeVisible();
  await editor.getByLabel('Upstream host-key policy').selectOption('strict');
  await editor.getByLabel('Host-key path', {exact: true}).fill('/private/branch-host-key');
  await editor.getByLabel('Exec').selectOption('pass');
  await editor.getByLabel('Subsystem').selectOption('pass');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  await page.getByRole('button', {name: 'New profile'}).click();
  editor = page.getByRole('dialog', {name: 'Create profile'});
  await editor.getByLabel('Profile type').selectOption('script');
  await editor.getByLabel('Name').fill('branch-script');
  await editor.getByLabel('Runtime').selectOption('0');
  await editor.getByLabel('Module path', {exact: true}).fill('/private/branch.py');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(3);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0, csrf: '1', operation: {
      op: 'create', collection: 'content_profiles',
      fields: {
        name: 'branch-content', write_payload: true, write_format: 'pcap_single',
        write_limit_client: 4096, write_limit_server: 8192,
        webhook_enable: true, webhook_lock_traffic: false,
        ja4_tls_ch: true, ja4_tls_ch_ignore_sni: false, ja4_tls_sh: false, ja4_http: false,
        rules_session_filter: 'PRIVATE-CONTENT-FILTER',
      },
    },
  });
  expect(state.structuralMutationRequests![1]).toMatchObject({
    expectedVersion: 1, csrf: '1', operation: {
      op: 'create', collection: 'ssh_profiles',
      fields: {
        name: 'branch-ssh', hostkey_policy: 'strict', host_key: '/private/branch-host-key',
        shell: 'reject', exec: 'pass', subsystem: 'pass', pty: 'reject', environment: 'reject',
        local_forward: 'reject', remote_forward: 'reject', x11: 'reject', agent: 'reject',
      },
    },
  });
  expect(state.structuralMutationRequests![2]).toMatchObject({
    expectedVersion: 2, csrf: '1', operation: {
      op: 'create', collection: 'script_profiles',
      fields: {name: 'branch-script', type: 0, 'script-file': '/private/branch.py'},
    },
  });

  await page.getByRole('button', {name: 'Review draft · 3'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const contentRow = table.getByRole('row').filter({hasText: 'content_profiles · create'});
  await contentRow.getByRole('button', {name: 'Edit'}).click();
  editor = page.getByRole('dialog', {name: 'Create profile'});
  await expect(editor.getByLabel('Session filter', {exact: true})).toHaveValue('PRIVATE-CONTENT-FILTER');
  await editor.getByLabel('Name').fill('branch-content-updated');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(4);
  await expectNoWcagViolations(page);
});

test('schema compatibility keeps configuration visible with a persistent read-only warning', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', schemaWarning: 'GUI is older than Smithproxy Core. Upgrade the GUI.',
    disabledConfigurationFeatures: ['config_write', 'drafts', 'draft_preflight'],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await expect(page.locator('.schema-warning')).toContainText('Configuration is read-only.');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Profiles and routing');
  await expect(page.locator('.schema-warning')).toContainText('Upgrade the GUI.');
  await expect(page.getByRole('button', {name: 'New profile'})).toBeDisabled();
});

test('schema compatibility blocks login on a newer Core epoch', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', gatewayMode: 'standalone', gatewayAuthenticated: false, coreEpoch: 2,
  });
  await page.goto('/');
  await page.setViewportSize({width: 320, height: 640});
  await expect(page.locator('.brand span').last()).toHaveText('Smithproxy');
  await expect(page.locator('.brand span').last()).toBeVisible();
  await expect(page.getByRole('alert')).toContainText('GUI upgrade required');
  await expect(page.getByLabel('Administrator', {exact: true})).toBeDisabled();
  await expect(page.getByLabel('Password', {exact: true})).toBeDisabled();
  await expect(page.getByRole('button', {name: 'Sign in'})).toBeDisabled();
});

test('creates and reopens a complete fail-closed TLS profile', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Profiles and routing');
  await page.getByRole('button', {name: 'New profile'}).click();
  let editor = page.getByRole('dialog', {name: 'Create profile'});
  await editor.getByLabel('Profile type').selectOption('tls');
  await editor.getByLabel('Name').fill('branch-tls');
  await expect(editor.getByRole('group', {name: 'Inspection and TLS sessions'})).toBeVisible();
  await expect(editor.getByRole('group', {name: 'Certificate validation'}))
    .toContainText('upstream certificates');
  await expect(editor.getByRole('group', {name: 'Certificate selection and bypass'}))
    .toContainText('custom certificates');
  await expect(editor.getByRole('group', {name: 'Certificate failure handling'}))
    .toContainText('validation fails');
  await expect(editor.getByRole('group', {name: 'Timing and diagnostics'}))
    .toContainText('Handshake deadlines');
  const alignment = editor.getByLabel('Mirror upstream TLS parameters');
  await expect(alignment.locator('option:checked')).toHaveText('Disabled');
  await alignment.selectOption({label: 'Enabled'});
  await editor.getByLabel('OCSP certificate checks').selectOption('2');
  await setTlsWarningPorts(editor, ['443', '8443']);
  await editor.getByLabel('Override timeout', {exact: true}).fill('900');
  await editor.getByRole('button', {name: 'Add bypass name'}).click();
  await editor.getByLabel('SNI bypass name 1', {exact: true}).fill('private.example');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0, csrf: '1', operation: {
      op: 'create', collection: 'tls_profiles', position: {last: true},
      fields: {
        name: 'branch-tls', inspect: true, use_pfs: true, left_use_pfs: true, right_use_pfs: true,
        left_disable_reuse: false, right_disable_reuse: false, align_crypto_params: true,
        allow_untrusted_issuers: false, allow_invalid_certs: false, allow_self_signed: false,
        ct_enable: true, ocsp_mode: 2, ocsp_stapling: true, ocsp_stapling_mode: 1,
        alpn_block: false, sni_based_cert: true, ip_based_cert: true, only_custom_certs: false,
        no_fallback_bypass: true, sni_filter_use_dns_cache: true,
        sni_filter_use_dns_domain_tree: true, redirect_warning_ports: [443, 8443],
        failed_certcheck_replacement: true, failed_certcheck_override: false,
        failed_certcheck_override_timeout: 900, failed_certcheck_override_timeout_type: 0,
        sslkeylog: false, client_hello_timeout: 3000, handshake_timeout: 10000,
        client_cert_action: 'block_or_replacement', alerts: 'unusual',
        sni_filter_bypass: ['private.example'],
      },
    },
  });
  expect(state.structuralMutationRequests![0]!.operation.local_id)
    .toMatch(/^create-profile-[0-9a-f-]{36}$/u);
  expect(Object.keys(state.structuralMutationRequests![0]!.operation.fields as object)).toHaveLength(33);

  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(table).toContainText('tls_profiles · create');
  await table.getByRole('row').filter({hasText: 'tls_profiles · create'})
    .getByRole('button', {name: 'Edit'}).click();
  editor = page.getByRole('dialog', {name: 'Create profile'});
  await expect(editor.getByLabel('Profile type')).toHaveValue('tls');
  await expect(editor.getByLabel('Mirror upstream TLS parameters').locator('option:checked')).toHaveText('Enabled');
  await expect(editor.getByLabel('OCSP certificate checks')).toHaveValue('2');
  const warningPorts = editor.getByRole('group', {name: 'Certificate warning ports', exact: true});
  await expect(warningPorts.getByRole('textbox')).toHaveCount(2);
  await expect(warningPorts.getByRole('textbox').nth(0)).toHaveValue('443');
  await expect(warningPorts.getByRole('textbox').nth(1)).toHaveValue('8443');
  await expect(editor.getByLabel('SNI bypass name 1', {exact: true})).toHaveValue('private.example');
  await editor.getByRole('button', {name: 'Remove SNI bypass name 1'}).click();
  await expect(editor.getByText('No bypass names configured.')).toBeVisible();
  await editor.getByRole('button', {name: 'Add bypass name'}).click();
  await editor.getByLabel('SNI bypass name 1', {exact: true}).fill('private.example');
  await editor.getByLabel('Name', {exact: true}).fill('branch-tls-updated');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(2);
  await expectNoWcagViolations(page);
});

test('creates deletes and reopens certificate authorities with complete paths', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  const authorities = await selectSecurityCategory(page, 'Trust');

  await authorities.getByRole('button', {name: /default Certificate authority/i}).click();
  const existingEditor = page.getByRole('dialog', {name: 'Edit default'});
  await existingEditor.getByRole('button', {name: 'Delete certificate authority'}).click();
  await existingEditor.getByRole('button', {name: 'Confirm delete certificate authority'}).click();
  await expect(existingEditor).toBeHidden();
  await expect(authorities.getByRole('button', {name: /default Certificate authority/i}))
    .toContainText('Pending delete');

  await page.getByRole('button', {name: 'New certificate authority'}).click();
  let createEditor = page.getByRole('dialog', {name: 'Create certificate authority'});
  await createEditor.getByLabel('Name').fill('branch-ca');
  await createEditor.getByLabel('New CA path').fill('/private/pki/branch-ca.pem');
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(2);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0, csrf: '1',
    operation: {op: 'delete', collection: 'tls_ca', entity_id: 'certificate-authority-0'},
  });
  expect(state.structuralMutationRequests![1]).toMatchObject({
    expectedVersion: 1, csrf: '1', operation: {
      op: 'create', collection: 'tls_ca', position: {last: true},
      fields: {name: 'branch-ca', path: '/private/pki/branch-ca.pem'},
    },
  });
  expect(state.structuralMutationRequests![1]!.operation.local_id)
    .toMatch(/^create-authority-[0-9a-f-]{36}$/u);

  await page.getByRole('button', {name: 'Review draft · 2'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(table).toContainText('tls_ca · delete');
  await expect(table.getByRole('button', {name: 'Undo deletion of default (certificate-authority-0)'})).toBeVisible();
  await expect(table).not.toContainText('/private/pki/branch-ca.pem');
  await expect(table).toContainText('tls_ca · create');
  await table.getByRole('row').filter({hasText: 'tls_ca · create'})
    .getByRole('button', {name: 'Edit'}).click();
  createEditor = page.getByRole('dialog', {name: 'Create certificate authority'});
  await expect(createEditor.getByLabel('Name')).toHaveValue('branch-ca');
  await expect(createEditor.getByLabel('New CA path')).toHaveValue('/private/pki/branch-ca.pem');
  await createEditor.getByLabel('Name').fill('branch-ca-updated');
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(3);
  await expectNoWcagViolations(page);
});

test('duplicates a certificate authority with its complete administrator-visible path', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, structuralDraftsReady: true,
    structuralMutationRequests: [],
    initialDraftChanges: [{path: 'tls_ca.[0].name', value: 'default revised'}],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  const authorities = await selectSecurityCategory(page, 'Trust');
  await authorities.getByRole('button', {name: /default revised Certificate authority/i}).click();

  const liveEditor = page.getByRole('dialog', {name: 'Edit default revised'});
  await liveEditor.getByRole('button', {name: 'Duplicate authority'}).click();
  const createEditor = page.getByRole('dialog', {name: 'Create certificate authority'});
  await expect(createEditor.getByLabel('Name')).toHaveValue('default-revised-copy');
  await expect(createEditor.getByLabel('New CA path')).toHaveValue('/etc/smithproxy/default-ca.pem');
  await expect(createEditor.locator('.scope-note')).toContainText(
    'Persistent and pending values are copied; temporary augment overlays are not.',
  );
  await expect(createEditor.locator('.scope-note')).toContainText(
    'The complete authority path is copied for administrator review.',
  );
  expect(state.structuralMutationRequests).toEqual([]);

  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 1, csrf: '1', operation: {
      op: 'create', collection: 'tls_ca',
      fields: {name: 'default-revised-copy', path: '/etc/smithproxy/default-ca.pem'},
    },
  });
  await expect(page.getByText('/etc/smithproxy/default-ca.pem').first()).toBeVisible();
});

test('duplicates signature metadata with its complete first matcher expression', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, structuralDraftsReady: true,
    structuralBatchMutationRequests: [],
    initialDraftChanges: [
      {path: 'starttls_signatures.[0].name', value: 'smtp/starttls revised'},
      {path: 'starttls_signatures.[0].flow.[0].bytes_max', value: 64},
    ],
    valueOrigins: [
      {
        path: 'starttls_signatures.[0].severity', persistent_value: 2, effective_value: 9,
        layers: [{id: 'temporary-severity', priority: 100, value: 9, active: true}], editable: false,
      },
      {
        path: 'starttls_signatures.[0].flow.[0].type', persistent_value: 'simple', effective_value: 'regex',
        layers: [{id: 'temporary-matcher', priority: 100, value: 'regex', active: true}], editable: false,
      },
    ],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  const trust = await selectSecurityCategory(page, 'STARTTLS signatures');
  await trust.getByRole('button', {name: /smtp\/starttls revised STARTTLS signature/i}).click();

  const liveEditor = page.getByRole('dialog', {name: 'Edit smtp/starttls revised'});
  await liveEditor.getByRole('button', {name: 'Duplicate signature'}).click();
  const createEditor = page.getByRole('dialog', {name: 'Create signature'});
  await expect(createEditor.getByLabel('Name')).toHaveValue('smtp/starttls revised copy');
  await expect(createEditor.getByLabel('Severity')).toHaveValue('2');
  await expect(createEditor.getByLabel('Matcher')).toHaveValue('simple');
  await expect(createEditor.getByLabel('Byte window')).toHaveValue('64');
  await expect(createEditor.getByLabel('New signature first flow expression'))
    .toHaveValue('^STARTTLS\n?\n(?:250[ -].*\n)*$');
  await expect(createEditor.locator('.scope-note')).toContainText(
    'temporary augment overlays are not',
  );
  await expect(createEditor.locator('.scope-note')).toContainText(
    'including the first matcher expression; temporary augment overlays are not.',
  );
  await expect(createEditor.locator('.scope-note')).toContainText('1 additional flow step is not copied.');
  expect(state.structuralBatchMutationRequests).toEqual([]);

  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();
  expect(state.structuralBatchMutationRequests).toHaveLength(1);
  expect(state.structuralBatchMutationRequests![0]).toMatchObject({
    expectedVersion: 1,
    operations: [{
      op: 'create', collection: 'starttls_signatures',
      fields: {
        cat: 'mail', name: 'smtp/starttls revised copy', side: 'client', severity: 2,
        group: '', enables: '', engine: '',
      },
    }, {
      op: 'create', collection: 'starttls_signatures.flow',
      fields: {
        side: 'r', type: 'simple', bytes_start: 0, bytes_max: 64,
        signature: '^STARTTLS\r?\n(?:250[ -].*\n)*$',
      },
    }],
    csrf: '1',
  });
});

test('blocks signature duplication while its ordered flow has pending structural work', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', commitReady: true, structuralDraftsReady: true,
    initialStructuralOperations: [{
      op: 'move', local_id: 'move-signature-flow-pending',
      collection: 'starttls_signatures.flow', entity_id: 'starttls-signature-0-flow-0',
      position: {last: true},
    }],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  const trust = await selectSecurityCategory(page, 'STARTTLS signatures');
  await trust.getByRole('button', {name: /smtp\/starttls STARTTLS signature/i}).click();

  const duplicate = page.getByRole('dialog', {name: 'Edit smtp/starttls'})
    .getByRole('button', {name: 'Duplicate signature'});
  await expect(duplicate).toBeDisabled();
  await expect(duplicate).toHaveAttribute(
    'title', 'Resolve pending signature flow structure before duplicating the signature.',
  );
});

test('creates an ordered policy and opens referenced objects from its drawer', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    policyStructuralDraftsReady: true,
    structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const create = page.getByRole('button', {name: 'New policy'});
  await expect(create).toBeEnabled();
  await create.click();

  let editor = page.getByRole('dialog', {name: 'Create policy'});
  await expect(editor.getByRole('heading', {level: 3})).toHaveText([
    'Identity and outcome', 'Traffic match', 'Inspection pipeline', 'Features',
  ]);
  await setReferenceList(editor, 'Sources', ['office']);
  await setReferenceList(editor, 'Destinations', ['internet']);
  await editor.getByRole('group', {name: 'Sources', exact: true})
    .getByRole('button', {name: 'office', exact: true}).click();
  const addressEditor = page.getByRole('dialog', {name: 'Edit office'});
  await expect(addressEditor).toBeVisible();
  await addressEditor.getByRole('button', {name: 'Cancel'}).click();
  await expect(addressEditor).toBeHidden();

  editor = page.getByRole('dialog', {name: 'Create policy'});
  await editor.getByLabel('Name').fill('Policy 1');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText('Policy names must be unique.')).toBeVisible();
  expect(state.structuralMutationRequests).toEqual([]);

  await editor.getByLabel('Name').fill('branch-policy');
  const action = editor.getByLabel('Action', {exact: true});
  await action.evaluate(control => {
    const option = document.createElement('option');
    option.value = 'drop';
    option.textContent = 'Injected';
    control.append(option);
    control.value = 'drop';
    control.dispatchEvent(new Event('change', {bubbles: true}));
  });
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText('Select a supported policy action.')).toBeVisible();
  await expect(action).toBeFocused();
  expect(state.structuralMutationRequests).toEqual([]);
  await action.selectOption('accept');
  const features = editor.getByRole('group', {name: 'Features'});
  await features.evaluate(control => {
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.value = 'injected';
    input.checked = true;
    control.append(input);
  });
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText('Uncheck the unsupported feature “injected” to continue.')).toBeVisible();
  await expect(features.locator('input[value="injected"]')).toBeFocused();
  expect(state.structuralMutationRequests).toEqual([]);
  await features.locator('input[value="injected"]').evaluate(input => input.remove());
  await features.getByLabel('statistics').check();
  await features.getByLabel('access-request').check();
  await editor.getByLabel('Placement').selectOption({label: 'Before Policy 1'});
  await setReferenceList(editor, 'Sources', []);
  await setReferenceList(editor, 'Destinations', []);
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(1);
  const request = state.structuralMutationRequests![0]!;
  expect(request.expectedVersion).toBe(0);
  expect(request.csrf).toBe('1');
  expect(request.operation).toMatchObject({
    op: 'create', collection: 'policy', position: {before: 'policy-0'},
    fields: {
      name: 'branch-policy', disabled: false, proto: 'tcp', src: [], dst: [],
      action: 'accept', nat: 'auto', sport: [], dport: [], features: ['statistics', 'access-request'],
    },
  });
  expect(request.operation.local_id).toMatch(/^create-policy-[0-9a-f-]{36}$/u);
  expect(request.operation.client_id).toBe(request.operation.local_id);

  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(table).toContainText('policy · create');
  await expect(table).toContainText('branch-policy');
  await table.getByRole('button', {name: 'Edit'}).click();
  editor = page.getByRole('dialog', {name: 'Create policy'});
  await expect(editor.getByLabel('Name')).toHaveValue('branch-policy');
  await expect(editor.getByLabel('Placement')).toHaveValue('before:policy-0');
  await expect(editor.getByRole('group', {name: 'Features'}).getByLabel('statistics')).toBeChecked();
  await expect(editor.getByRole('group', {name: 'Features'}).getByLabel('access-request')).toBeChecked();
});

test('keeps new and existing policy controls inside the drawer on phones and desktops', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true, policyStructuralDraftsReady: true,
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  for (const [trigger, title] of [
    ['New policy', 'Create policy'],
    [/Policy 1 office internet accept/i, 'Edit Policy 1'],
  ] as const) {
    await page.setViewportSize({width: 1280, height: 800});
    await page.getByRole('button', {name: trigger}).click();
    const editor = page.getByRole('dialog', {name: title});
    const enabled = editor.getByLabel('Accept traffic for evaluation');
    for (const width of [1280, 390]) {
      await page.setViewportSize({width, height: 800});
      await expect(enabled).toBeVisible();
      await expect.poll(() => enabled.evaluate(input => {
        const label = input.closest('label')!;
        return input.clientWidth < 32 && label.clientHeight < 36;
      })).toBe(true);
      await expect.poll(() => editor.locator('.drawer-body').evaluate(body =>
        body.scrollWidth <= body.clientWidth)).toBe(true);
    }
    await page.keyboard.press('Escape');
    await expect(editor).toHaveCount(0);
  }
});

test('duplicates a real policy into an explicit draft create without baking augment overlays', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, structuralDraftsReady: true, secondPolicy: true,
    structuralMutationRequests: [],
    initialDraftChanges: [
      {path: 'policy.[0].name', value: 'Policy 1 revised'},
      {path: 'policy.[0].action', value: 'deny'},
    ],
    valueOrigins: [{
      path: 'policy.[0].tls_profile', persistent_value: 'inspect', effective_value: 'temporary-inspect',
      layers: [{id: 'temporary-tls', priority: 100, value: 'temporary-inspect', active: true}],
      editable: false,
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('group', {name: 'Policies'})
    .getByRole('button', {name: /Policy 1 revised/i}).click();

  const liveEditor = page.getByRole('dialog', {name: 'Edit Policy 1 revised'});
  await liveEditor.getByRole('button', {name: 'Duplicate policy'}).click();
  const createEditor = page.getByRole('dialog', {name: 'Create policy'});
  await expect(createEditor.getByLabel('Name')).toHaveValue('Policy 1 revised copy');
  await expect(createEditor.getByLabel('Placement')).toHaveValue('before:policy-1');
  await expect(createEditor.getByLabel('Action', {exact: true})).toHaveValue('deny');
  await expect(createEditor.getByLabel('TLS profile')).toHaveValue('inspect');
  await expect(createEditor.locator('.scope-note')).toContainText(
    'Copied from Policy 1 revised including any pending changes. Temporary overlays are excluded.',
  );
  await expect(createEditor.getByRole('group', {name: 'Features'}).getByLabel('Legacy: sinkhole')).toBeChecked();
  await expect(createEditor.getByLabel('NAT', {exact: true}).locator('option:checked'))
    .toHaveText('Choose a NAT mode');
  expect(state.structuralMutationRequests).toEqual([]);

  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor.getByText('Uncheck the unsupported feature “sinkhole” to continue.')).toBeVisible();
  await expect(createEditor.getByLabel('Legacy: sinkhole')).toBeFocused();
  expect(state.structuralMutationRequests).toEqual([]);
  await createEditor.getByRole('group', {name: 'Features'}).getByLabel('Legacy: sinkhole').uncheck();
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor.getByText('Choose Automatic or None for NAT.')).toBeVisible();
  await expect(createEditor.getByLabel('NAT', {exact: true})).toBeFocused();
  expect(state.structuralMutationRequests).toEqual([]);
  await createEditor.getByLabel('NAT', {exact: true}).selectOption('auto');
  await expectNoWcagViolations(page);
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 1,
    operation: {
      op: 'create', collection: 'policy', position: {before: 'policy-1'},
      fields: {
        name: 'Policy 1 revised copy', disabled: false, proto: 'tcp',
        src: ['office'], sport: ['any'], dst: ['internet'], dport: ['https'],
        features: [], action: 'deny', nat: 'auto', routing: 'main', tls_profile: 'inspect',
        ssh_profile: 'default-ssh', detection_profile: 'detect', content_profile: 'capture',
        alg_dns_profile: 'resolver', script_profile: 'audit',
      },
    },
    csrf: '1',
  });
});

test('duplicates real primitive objects into explicit creates without baking augment overlays', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, structuralDraftsReady: true,
    structuralMutationRequests: [],
    initialDraftChanges: [
      {path: 'address_objects.[0].name', value: 'branch-office'},
      {path: 'port_objects.[0].end', value: 8443},
    ],
    valueOrigins: [{
      path: 'address_objects.[0].value', persistent_value: '10.0.0.0/24',
      effective_value: '192.0.2.0/24',
      layers: [{id: 'temporary-office', priority: 100, value: '192.0.2.0/24', active: true}],
      editable: false,
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  await page.getByRole('group', {name: 'Address objects'})
    .getByRole('button', {name: /branch-office/i}).click();
  let liveEditor = page.getByRole('dialog', {name: 'Edit branch-office'});
  await liveEditor.getByRole('button', {name: 'Duplicate object'}).click();
  let createEditor = page.getByRole('dialog', {name: 'Create address object'});
  await expect(createEditor.getByLabel('Name')).toHaveValue('branch-office-copy');
  await expect(createEditor.getByLabel('Type')).toHaveValue('cidr');
  await expect(createEditor.getByLabel('Address', {exact: true})).toHaveValue('10.0.0.0/24');
  await expect(createEditor.locator('.scope-note')).toContainText(
    'Persistent and pending values are copied; temporary augment overlays are not.',
  );
  expect(state.structuralMutationRequests).toEqual([]);
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 1,
    operation: {
      op: 'create', collection: 'address_objects',
      fields: {name: 'branch-office-copy', type: 'cidr', value: '10.0.0.0/24'},
    },
    csrf: '1',
  });
  await liveEditor.getByRole('button', {name: 'Cancel'}).click();

  await page.getByRole('group', {name: 'Port objects'})
    .getByRole('button', {name: /https/i}).click();
  liveEditor = page.getByRole('dialog', {name: 'Edit https'});
  await liveEditor.getByRole('button', {name: 'Duplicate object'}).click();
  createEditor = page.getByRole('dialog', {name: 'Create port object'});
  await expect(createEditor.getByLabel('Name')).toHaveValue('https-copy');
  await expect(createEditor.getByLabel('First port')).toHaveValue('443');
  await expect(createEditor.getByLabel('Last port')).toHaveValue('8443');
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();
  expect(state.structuralMutationRequests![1]).toMatchObject({
    expectedVersion: 2,
    operation: {
      op: 'create', collection: 'port_objects',
      fields: {name: 'https-copy', start: 443, end: 8443},
    },
  });
  await liveEditor.getByRole('button', {name: 'Cancel'}).click();

  await page.getByRole('group', {name: 'Protocol objects'})
    .getByRole('button', {name: /tcp/i}).click();
  liveEditor = page.getByRole('dialog', {name: 'Edit tcp'});
  await liveEditor.getByRole('button', {name: 'Duplicate object'}).click();
  createEditor = page.getByRole('dialog', {name: 'Create protocol object'});
  await expect(createEditor.getByLabel('Name')).toHaveValue('tcp-copy');
  await expect(createEditor.getByLabel('IP protocol number')).toHaveValue('6');
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor.getByText('Protocol object names and numbers must be unique.')).toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(2);
  await createEditor.getByLabel('IP protocol number').fill('17');
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();
  expect(state.structuralMutationRequests![2]).toMatchObject({
    expectedVersion: 3,
    operation: {
      op: 'create', collection: 'proto_objects', fields: {name: 'tcp-copy', id: 17},
    },
  });
});

test('duplicates a typed profile from persistent and pending values without augment overlays', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, structuralDraftsReady: true,
    structuralMutationRequests: [],
    initialDraftChanges: [{path: 'detection_profiles.[0].mode', value: 2}],
    valueOrigins: [{
      path: 'detection_profiles.[0].engines_enabled', persistent_value: false, effective_value: true,
      layers: [{id: 'temporary-detection', priority: 100, value: true, active: true}],
      editable: false,
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button', {name: /detect detection/i}).click();

  const liveEditor = page.getByRole('dialog', {name: 'Edit detect'});
  await liveEditor.getByRole('button', {name: 'Duplicate profile'}).click();
  const createEditor = page.getByRole('dialog', {name: 'Create profile'});
  await expect(createEditor.getByLabel('Profile type')).toHaveValue('detection');
  await expect(createEditor.getByLabel('Profile type')).toBeDisabled();
  await expect(createEditor.getByLabel('Name')).toHaveValue('detect-copy');
  await expect(createEditor.getByLabel('Detection phase')).toHaveValue('2');
  await expect(createEditor.getByLabel('Detection phase').locator('option:checked')).toHaveText('Post-read');
  await expect(createEditor.getByLabel('Detection engines')).toHaveValue('false');
  await expect(createEditor.getByLabel('Knowledge base')).toHaveValue('false');
  await expect(createEditor.locator('.scope-note')).toContainText(
    'Persistent and pending values are copied; temporary augment overlays are not.',
  );
  expect(state.structuralMutationRequests).toEqual([]);

  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 1,
    operation: {
      op: 'create', collection: 'detection_profiles',
      fields: {name: 'detect-copy', mode: 2, engines_enabled: false, kb_enabled: false},
    },
    csrf: '1',
  });
});

test('copies readable values while keeping nested rules separate in a duplicated content profile', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, structuralDraftsReady: true,
    structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button', {name: /capture content/i}).click();

  const liveEditor = page.getByRole('dialog', {name: 'Edit capture'});
  await liveEditor.getByRole('button', {name: 'Duplicate profile'}).click();
  const createEditor = page.getByRole('dialog', {name: 'Create profile'});
  await expect(createEditor.getByLabel('Name')).toHaveValue('capture-copy');
  await expect(createEditor.getByLabel('Profile type')).toHaveValue('content');
  await expect(createEditor.getByLabel('Session filter', {exact: true})).toHaveValue('tcp.port == 443');
  await expect(createEditor.locator('.scope-note')).toContainText(
    '2 nested content rules are not copied',
  );
  await expect(createEditor.getByLabel('Capture format')).toHaveValue('pcap_single');
  await expect(createEditor.getByLabel('Client capture limit (bytes)')).toHaveValue('0');
  await expect(createEditor.getByLabel('Server capture limit (bytes)')).toHaveValue('0');
  await expect(createEditor.getByLabel('Webhook', {exact: true})).toHaveValue('true');

  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    operation: {
      op: 'create', collection: 'content_profiles',
      fields: {
        name: 'capture-copy', write_payload: false, write_format: 'pcap_single',
        write_limit_client: 0, write_limit_server: 0,
        webhook_enable: true, webhook_lock_traffic: false, ja4_tls_ch: true,
        ja4_tls_ch_ignore_sni: false, ja4_tls_sh: true, ja4_http: false,
        rules_session_filter: 'tcp.port == 443',
      },
    },
  });
  expect(state.structuralMutationRequests![0].operation.fields).not.toHaveProperty('content_rules');
});

test('projects pending SSH channel actions into the editor, copy, inventory and search', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', commitReady: true, structuralDraftsReady: true,
    initialDraftChanges: [
      {path: 'ssh_profiles.[0].shell', value: 'reject'},
      {path: 'ssh_profiles.[0].exec', value: 'pass'},
      {path: 'ssh_profiles.[0].local_forward', value: 'pass'},
    ],
  }, true);
  await page.goto('/');
  await selectObjectCategory(page, 'Profiles and routing');
  const profile = page.getByRole('button', {name: /^default-ssh ssh /i});
  await profile.click();
  const editor = page.getByRole('dialog', {name: 'Edit default-ssh'});
  const checkActions = async (drawer: Locator) => {
    await expect(drawer.getByLabel('Shell', {exact: true})).toHaveValue('reject');
    await expect(drawer.getByLabel('Exec', {exact: true})).toHaveValue('pass');
    await expect(drawer.getByLabel('Local forwarding')).toHaveValue('pass');
    await expect(drawer.getByLabel('Remote forwarding')).toHaveValue('reject');
  };
  await checkActions(editor);
  await editor.getByRole('button', {name: 'Duplicate profile'}).click();
  await checkActions(page.getByRole('dialog', {name: 'Create profile'}));
  await page.keyboard.press('Escape');
  await page.keyboard.press('Escape');
  await expect(profile).toContainText('4/9 channels allowed');
  await page.getByRole('searchbox', {name: 'Search', exact: true}).fill('local forwarding');
  const results = page.getByRole('group', {name: 'Search results'});
  await expect(results).toContainText('Local forwarding: Pass');
});

test('prefills every remaining typed profile with complete administrator values', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', commitReady: true, structuralDraftsReady: true,
  }, true);
  await page.goto('/');
  await selectObjectCategory(page, 'Profiles and routing');
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});

  const duplicate = async (source: RegExp, name: string) => {
    await profiles.getByRole('button', {name: source}).click();
    const liveEditor = page.getByRole('dialog', {name: `Edit ${name}`});
    await liveEditor.getByRole('button', {name: 'Duplicate profile'}).click();
    return page.getByRole('dialog', {name: 'Create profile'});
  };
  const closePair = async (createEditor: Locator) => {
    await createEditor.getByRole('button', {name: 'Cancel'}).click();
    await page.getByRole('dialog', {name: /^Edit /u}).getByRole('button', {name: 'Cancel'}).click();
  };

  let createEditor = await duplicate(/main routing/i, 'main');
  await expect(createEditor.getByLabel('Profile type')).toHaveValue('routing');
  await expect(createEditor.getByRole('group', {name: 'Destination addresses'})
    .getByRole('button', {name: 'internet', exact: true})).toBeVisible();
  await expect(createEditor.getByRole('group', {name: 'Destination ports'})
    .getByRole('button', {name: 'https', exact: true})).toBeVisible();
  await closePair(createEditor);

  createEditor = await duplicate(/inspect tls/i, 'inspect');
  const warningPorts = createEditor.getByRole('group', {name: 'Certificate warning ports', exact: true});
  await expect(warningPorts.getByRole('textbox')).toHaveCount(2);
  await expect(warningPorts.getByRole('textbox').nth(0)).toHaveValue('443');
  await expect(warningPorts.getByRole('textbox').nth(1)).toHaveValue('44443');
  await expect(createEditor.getByLabel('SNI bypass name 1', {exact: true})).toHaveValue('private.example');
  await expect(createEditor.getByLabel('SNI bypass name 2', {exact: true})).toHaveValue('*.internal.example');
  await closePair(createEditor);

  createEditor = await duplicate(/resolver dns/i, 'resolver');
  await expect(createEditor.getByLabel('Randomize response ID')).toHaveValue('true');
  await expect(createEditor.getByLabel('Cached responses')).toHaveValue('false');
  await closePair(createEditor);

  createEditor = await duplicate(/default-ssh ssh/i, 'default-ssh');
  await expect(createEditor.getByLabel('Host-key path', {exact: true}))
    .toHaveValue('/etc/ssh/ssh_host_ed25519_key');
  await expect(createEditor.getByLabel('Shell')).toHaveValue('pass');
  await expect(createEditor.getByLabel('Exec')).toHaveValue('reject');
  await closePair(createEditor);

  createEditor = await duplicate(/audit script/i, 'audit');
  await expect(createEditor.getByLabel('Runtime')).toHaveValue('0');
  await expect(createEditor.getByLabel('Module path', {exact: true})).toHaveValue('/etc/smithproxy/audit.py');
});

test('blocks primitive object duplication while deletion is pending', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', commitReady: true, structuralDraftsReady: true,
    initialStructuralOperations: [{
      op: 'delete', local_id: 'delete-address-pending',
      collection: 'address_objects', entity_id: 'address-0',
    }],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Address objects'})
    .getByRole('button', {name: /office/i}).click();

  const editor = page.getByRole('dialog', {name: 'Edit office'});
  const duplicate = editor.getByRole('button', {name: 'Duplicate object'});
  await expect(duplicate).toBeDisabled();
  await expect(duplicate).toHaveAttribute('title', 'Remove the pending object deletion before duplicating it.');
});

test('links policy references to objects created earlier in the same draft', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Address objects');
  await page.getByRole('button', {name: 'New address'}).click();
  let addressEditor = page.getByRole('dialog', {name: 'Create address object'});
  await addressEditor.getByLabel('Name').fill('pending-branch');
  await addressEditor.getByLabel('Address', {exact: true}).fill('198.51.100.0/24');
  await expect(addressEditor.locator('.address-insight')).toHaveText(
    'IPv4 /24 · 256 addresses · 198.51.100.0 – 198.51.100.255',
  );
  await addressEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(addressEditor).not.toBeVisible();

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: 'New policy'}).click();
  const policyEditor = page.getByRole('dialog', {name: 'Create policy'});
  await policyEditor.getByLabel('Name').fill('pending-branch-policy');
  await setReferenceList(policyEditor, 'Sources', ['pending-branch']);
  await setReferenceList(policyEditor, 'Destinations', ['internet']);
  const pendingReference = policyEditor.getByRole('button', {name: /pending-branch pending draft/u});
  await expect(pendingReference).toBeVisible();
  await pendingReference.click();
  addressEditor = page.getByRole('dialog', {name: 'Create address object'});
  await expect(addressEditor.getByLabel('Name')).toHaveValue('pending-branch');
  await addressEditor.getByRole('button', {name: 'Cancel'}).click();

  await policyEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(policyEditor).not.toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(2);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operation: {op: 'create', collection: 'address_objects', fields: {name: 'pending-branch'}},
  });
  expect(state.structuralMutationRequests![1]).toMatchObject({
    expectedVersion: 1,
    operation: {
      op: 'create', collection: 'policy', fields: {src: ['pending-branch'], dst: ['internet']},
    },
  });
  await expectNoWcagViolations(page);
});

test('keeps repeated object creation and policy reference edits connected to draft review', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, structuralMutationRequests: [], draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Address objects');

  for (const [name, value] of [['branch-one', '192.0.2.1'], ['branch-two', '192.0.2.2']] as const) {
    await page.getByRole('button', {name: 'New address'}).click();
    const editor = page.getByRole('dialog', {name: 'Create address object'});
    await editor.getByLabel('Name').fill(name);
    await editor.getByLabel('Address', {exact: true}).fill(value);
    await editor.getByRole('button', {name: 'Save to draft'}).click();
    await expect(editor).not.toBeVisible();
    await page.getByRole('button', {name: `Review draft · ${state.structuralMutationRequests!.length}`}).click();
    await expect(page.getByRole('heading', {name: 'Workspace draft'})).toBeVisible();
    await page.getByRole('button', {name: 'Objects', exact: true}).click();
    await selectObjectCategory(page, 'Address objects');
  }

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1.*accept/i}).click();
  const policyEditor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await setReferenceList(policyEditor, 'Sources', ['office', 'branch-two']);
  await policyEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(policyEditor).not.toBeVisible();
  await page.getByRole('button', {name: 'Review draft · 3'}).click();

  await expect(page.getByRole('heading', {name: 'Workspace draft'})).toBeVisible();
  expect(state.draftMutationBatches).toEqual([[
    {path: 'policy.[0].src', value: ['office', 'branch-two']},
  ]]);
});

test('confirms policy deletion and blocks removal of referenced objects', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    structuralDraftsReady: true,
    structuralMutationRequests: [],
    structuralRemovalRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');

  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Address objects'})
    .getByRole('button', {name: /office/i}).click();
  let editor = page.getByRole('dialog', {name: 'Edit office'});
  const referencedDelete = editor.getByRole('button', {name: 'Delete address object'});
  await expect(referencedDelete).toBeDisabled();
  await expect(referencedDelete).toHaveAttribute('title', 'This object is referenced by 1 configuration entry.');
  await editor.getByRole('button', {name: 'Cancel'}).click();

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('group', {name: 'Policies'}).getByRole('button', {name: /Policy 1/i}).click();
  editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await editor.getByLabel('Action', {exact: true}).selectOption('deny');
  await expect(editor.getByRole('button', {name: 'Delete policy'})).toBeDisabled();
  await expect(editor.getByRole('button', {name: 'Delete policy'}))
    .toHaveAttribute('title', 'Discard or save unsaved editor changes first.');
  await editor.getByRole('button', {name: 'Cancel'}).click();
  await editor.getByRole('button', {name: 'Discard changes'}).click();
  await expect(editor).toBeHidden();
  await page.getByRole('group', {name: 'Policies'}).getByRole('button', {name: /Policy 1/i}).click();
  editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await editor.getByRole('button', {name: 'Delete policy'}).click();
  await expect(editor.getByRole('button', {name: 'Confirm delete policy'})).toBeVisible();
  await expect(editor.getByRole('status')).toHaveText('Confirm deletion of this policy.');
  await expectNoWcagViolations(page);
  await editor.getByRole('button', {name: 'Confirm delete policy'}).click();
  await expect(editor).toBeHidden();

  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operation: {op: 'delete', collection: 'policy', entity_id: 'policy-0'},
    csrf: '1',
  });
  expect(state.structuralMutationRequests![0]!.operation.local_id)
    .toMatch(/^delete-policy-[0-9a-f-]{36}$/u);
  await expect(page.getByRole('group', {name: 'Policies'}).getByText('Pending')).toBeVisible();

  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(table).toContainText('policy · delete');
  await expect(table).toContainText('policy-0');
  await table.getByRole('button', {name: /Undo deletion of .*policy-0/u}).click();
  await expect(page.getByText('No pending changes')).toBeVisible();
  expect(state.structuralRemovalRequests).toHaveLength(1);
});

test('moves a stable policy and removes the operation when order is restored', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    structuralDraftsReady: true,
    secondPolicy: true,
    structuralMutationRequests: [],
    structuralRemovalRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('group', {name: 'Policies'}).getByRole('button', {name: /Policy 1/i}).click();

  let editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  const placement = editor.getByLabel('Draft order');
  await expect(placement).toHaveValue('first');
  await placement.selectOption('last');
  await editor.getByRole('button', {name: 'Save order to draft'}).click();
  await expect(editor.getByText('Saved to draft')).toBeVisible();
  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operation: {op: 'move', collection: 'policy', entity_id: 'policy-0', position: {last: true}},
    csrf: '1',
  });
  expect(state.structuralMutationRequests![0]!.operation.local_id)
    .toMatch(/^move-policy-[0-9a-f-]{36}$/u);

  await editor.getByRole('button', {name: 'Cancel'}).click();
  let policyRows = page.getByRole('group', {name: 'Policies'}).getByRole('button');
  await expect(policyRows.nth(0)).toContainText('Policy 2');
  await expect(policyRows.nth(1)).toContainText('Policy 1');
  await expect(policyRows.nth(1)).toContainText('Pending move');
  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const moveRow = table.getByRole('row').filter({hasText: 'policy · move'});
  await expect(moveRow).toContainText('policy-0');
  await moveRow.getByRole('button', {name: 'Edit'}).click();

  editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(editor.getByLabel('Draft order')).toHaveValue('last');
  await editor.getByLabel('Draft order').selectOption('first');
  await editor.getByRole('button', {name: 'Update draft order'}).click();
  await expect(page.getByText('Draft: 0 changes')).toHaveCount(0);
  await expect(editor.getByLabel('Draft order')).toHaveValue('first');
  await editor.getByRole('button', {name: 'Cancel'}).click();
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  policyRows = page.getByRole('group', {name: 'Policies'}).getByRole('button');
  await expect(policyRows.nth(0)).toContainText('Policy 1');
  await expect(policyRows.nth(1)).toContainText('Policy 2');
  expect(state.structuralRemovalRequests).toHaveLength(1);
  expect(state.structuralRemovalRequests![0]).toMatchObject({expectedVersion: 1, csrf: '1'});
  expect(state.structuralRemovalRequests![0]!.localId)
    .toBe(state.structuralMutationRequests![0]!.operation.local_id);
});

test('deletes an unused stable profile and blocks referenced profiles', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    structuralDraftsReady: true,
    unusedProfile: true,
    structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  await profiles.getByRole('button', {name: /unused-detection detection/i}).click();

  const unusedEditor = page.getByRole('dialog', {name: 'Edit unused-detection'});
  await unusedEditor.getByRole('button', {name: 'Delete detection profile'}).click();
  await expect(unusedEditor.getByText('Confirm deletion of this detection profile.')).toBeVisible();
  await unusedEditor.getByRole('button', {name: 'Confirm delete detection profile'}).click();
  await expect(unusedEditor).toBeHidden();
  await expect(page.getByText('Draft: 1 change')).toBeVisible();
  await expect(profiles.getByRole('button', {name: /unused-detection detection/i})).toContainText('Pending');
  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operation: {op: 'delete', collection: 'detection_profiles', entity_id: 'detection-1'},
    csrf: '1',
  });
  expect(state.structuralMutationRequests![0]!.operation.local_id)
    .toMatch(/^delete-profile-[0-9a-f-]{36}$/u);

  await profiles.getByRole('button', {name: /detect detection/i}).click();
  const referencedEditor = page.getByRole('dialog', {name: 'Edit detect'});
  const deleteButton = referencedEditor.getByRole('button', {name: 'Delete detection profile'});
  await expect(deleteButton).toBeDisabled();
  await expect(deleteButton).toHaveAttribute('title', 'This object is referenced by 1 configuration entry.');
});

test('blocks profile deletion for authentication identity references', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, unusedProfile: true, privateProfileReferences: 1,
    draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  const profileRow = profiles.getByRole('button', {name: /unused-detection detection/i});
  await expect(profileRow).toContainText('1');
  await profileRow.click();

  const editor = page.getByRole('dialog', {name: 'Edit unused-detection'});
  await expect(editor.getByText(
    '1 reference is inside authentication identity mappings.',
  )).toBeVisible();
  const deleteButton = editor.getByRole('button', {name: 'Delete detection profile'});
  await expect(deleteButton).toBeDisabled();
  await expect(deleteButton).toHaveAttribute(
    'title', 'This object is referenced by 1 configuration entry.',
  );
  await editor.getByLabel('Name').fill('renamed-detection');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText(
    'Replace or clear the authentication mappings before renaming this profile.',
  )).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(0);
  await expectNoWcagViolations(page);
});

test('respects a new focus destination while a draft operation is being removed', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [{path: 'settings.ssl_workers', value: 8}],
    initialStructuralOperations: [{
      op: 'move', local_id: 'move-policy-1', collection: 'policy',
      entity_id: 'cfg:policy:second', position: {before: 'cfg:policy:first'},
    }],
  }, true);
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  await page.route('**/api/v1/config/draft/operations/remove', async route => {
    await pending;
    await route.fallback();
  });
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 2'}).click();
  const remove = page.getByRole('button', {name: /Remove move operation/});
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  try {
    await remove.press('Enter');
    await expect(remove).toBeDisabled();
    await search.focus();
  } finally {
    release();
  }
  await expect(remove).toHaveCount(0);
  await expect(page.getByRole('button', {name: /Remove settings.ssl_workers/})).toBeEnabled();
  await expect(search).toBeFocused();
});

test('keeps draft disclosure and keyboard focus with surviving rows after removal', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'policy.[0].dst', value: ['first', 'second', 'third', 'last-network']},
      {path: 'policy.[0].src', value: ['one', 'two', 'three', 'last-source']},
      {path: 'settings.ssl_workers', value: 8},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 3'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const source = table.getByRole('row').filter({hasText: 'policy.[0].src'});
  await source.locator('summary').press('Enter');
  await expect(source.getByText('last-source', {exact: true})).toBeVisible();
  await table.getByRole('button', {name: 'Remove policy.[0].dst from draft'}).press('Enter');
  await expect(table.getByRole('row')).toHaveCount(3);
  await expect(source.getByText('last-source', {exact: true})).toBeVisible();
  await expect(source).toBeFocused();
  await table.getByRole('button', {name: 'Remove settings.ssl_workers from draft'}).press('Enter');
  await expect(table.getByRole('row')).toHaveCount(2);
  await expect(source).toBeFocused();
  await source.getByRole('button', {name: /Remove/}).press('Enter');
  await expect(page.getByRole('heading', {name: 'No pending changes'})).toBeFocused();
});

test('reads long draft values to the end using only the keyboard', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  const names = Array.from({length: 40}, (_, i) => 'office-network-' + i);
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'policy.[0].dst', value: names},
      {path: 'settings.webhook.url', value: 'https://example.test/' + 'segment/'.repeat(75)},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 2'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  for (const selector of ['ol', 'pre']) {
    const detail = table.locator('details').filter({has: page.locator(selector)});
    await detail.locator('summary').press('Enter');
    const value = detail.locator(selector);
    expect(await value.evaluate(node => node.scrollHeight > node.clientHeight)).toBe(true);
    await page.keyboard.press('Tab');
    await expect(value).toBeFocused();
    await page.keyboard.press('End');
    await expect.poll(() => value.evaluate(node =>
      node.scrollHeight - node.clientHeight - node.scrollTop)).toBeLessThan(2);
    await page.keyboard.press('Shift+Tab');
    await expect(detail.locator('summary')).toBeFocused();
    await page.keyboard.press('Enter');
  }
});

test('reveals values beyond draft previews without entering an editor', async ({page}) => {
  const name = 'office-'.repeat(24) + 'east';
  const state: MockState = {
    smithproxy: 'ready', commitRequests: [],
    initialDraftChanges: [
      {path: 'policy.[0].dst', value: ['first', 'second', 'third', 'last-network']},
      {path: 'policy.[0].name', value: name},
    ],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 2'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const list = table.getByRole('list');
  await expect(list).not.toBeVisible();
  await table.locator('summary').filter({hasText: '4 items'}).press('Enter');
  await expect(list.getByRole('listitem')).toHaveText(['first', 'second', 'third', 'last-network']);
  await table.locator('summary').filter({hasText: 'office-'}).click();
  await expect(table.getByText('Full value', {exact: true})).toBeVisible();
  await expect(table.locator('summary').getByText(/office-/)).toBeHidden();
  await expect(table.locator('pre')).toHaveText(name);
  await page.setViewportSize({width: 320, height: 740});
  expect(await table.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(state.commitRequests).toEqual([]);
});

test('compares identity profile assignments in draft review', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [{
      path: 'auth_profiles.[0].identities',
      value: [{name: 'alice', tls_profile: 'inspect'}, {name: 'bob', detection_profile: 'detect'}],
    }],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const row = page.getByRole('row').filter({hasText: 'auth_profiles.[0].identities'});
  await expect(row).toBeVisible();
  await expect(row).not.toContainText('[object Object]');
  await expect(row.locator('.draft-transition-value')).toHaveText([
    /Persistent.*alice.*Detection: detect.*bob.*TLS: inspect/s,
    /Pending.*alice.*TLS: inspect.*bob.*Detection: detect/s,
  ]);
  await page.setViewportSize({width: 320, height: 740});
  expect(await row.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
});

test('blocks profile deletion for identity references in the workspace draft', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, unusedProfile: true,
    initialDraftChanges: [{
      path: 'auth_profiles.[0].identities',
      value: [{name: 'private_user', detection_profile: 'unused-detection'}],
    }],
    privateDraftProfileReferences: [{profile_id: 'detection-1', count: 1}],
    privateDraftProfileReferencesComplete: true,
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  const profileRow = profiles.getByRole('button', {name: /unused-detection detection/i});
  await profileRow.click();

  const editor = page.getByRole('dialog', {name: 'Edit unused-detection'});
  await expect(editor.getByText(
    '1 reference is inside effective authentication identity mappings after pending changes.',
  )).toBeVisible();
  await expect(editor.getByRole('button', {name: 'Delete detection profile'})).toHaveAttribute(
    'title', 'This object is referenced by 1 configuration entry.',
  );
  await expectNoWcagViolations(page);
});

test('uses effective identity references for pending profile deletion', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, unusedProfile: true, privateProfileReferences: 1,
    draftMutationBatches: [],
    initialDraftChanges: [{
      path: 'auth_profiles.[0].identities',
      value: [{name: 'private_user', content_profile: 'capture'}],
    }],
    privateDraftProfileReferencesComplete: true,
    privateDraftProfileReferences: [{profile_id: 'content-0', count: 1}],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  const profileRow = profiles.getByRole('button', {name: /unused-detection detection/i});
  await expect(profileRow).toHaveAccessibleName(/Uses: 0$/);
  await profileRow.click();

  const editor = page.getByRole('dialog', {name: 'Edit unused-detection'});
  await expect(editor.getByText(
    'Pending identity changes remove all authentication references to this profile.',
  )).toBeVisible();
  await expect(editor.getByRole('button', {name: 'Delete detection profile'})).toBeEnabled();
  await editor.getByLabel('Name').fill('renamed-detection');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches?.[0]).toContainEqual({
    path: 'detection_profiles.[1].name', value: 'renamed-detection',
  });
  await expectNoWcagViolations(page);
});

test('blocks deletion when a new policy references the object in the same draft', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, unusedProfile: true, structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: 'New policy'}).click();
  const policyEditor = page.getByRole('dialog', {name: 'Create policy'});
  await policyEditor.getByLabel('Name').fill('pending-profile-reference');
  await policyEditor.getByLabel('Detection profile').selectOption('unused-detection');
  await policyEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(policyEditor).not.toBeVisible();

  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  await profiles.getByRole('button', {name: /unused-detection detection/i}).click();
  const profileEditor = page.getByRole('dialog', {name: 'Edit unused-detection'});
  await expect(profileEditor.getByText('Configuration references: 0 · Draft changes: 1')).toBeVisible();
  const dependency = profileEditor.getByRole('listitem').filter({hasText: 'pending-profile-reference'});
  await expect(dependency.getByText('Draft', {exact: true})).toBeVisible();
  const link = dependency.getByRole('button');
  await link.click();
  const linkedPolicy = page.getByRole('dialog', {name: 'Create policy'});
  await expect(linkedPolicy.getByLabel('Name', {exact: true})).toHaveValue('pending-profile-reference');
  await expect(linkedPolicy.getByLabel('Detection profile')).toHaveValue('unused-detection');
  await linkedPolicy.getByRole('button', {name: 'Cancel'}).click();
  await expect(link).toBeFocused();
  const deleteButton = profileEditor.getByRole('button', {name: 'Delete detection profile'});
  await expect(deleteButton).toBeDisabled();
  await expect(deleteButton).toHaveAttribute(
    'title', 'This object is referenced by a pending workspace draft entry.',
  );
  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    operation: {
      op: 'create', collection: 'policy', fields: {detection_profile: 'unused-detection'},
    },
  });
  await expectNoWcagViolations(page);
});

test('blocks deletion when a pending policy edit adds the reference', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, unusedProfile: true, draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1.*accept/i}).click();
  const policyEditor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await policyEditor.getByLabel('Detection profile').selectOption('unused-detection');
  await policyEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(policyEditor).not.toBeVisible();

  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  await profiles.getByRole('button', {name: /unused-detection detection/i}).click();
  const profileEditor = page.getByRole('dialog', {name: 'Edit unused-detection'});
  await expect(profileEditor.getByText('Configuration references: 0 · Draft changes: 1')).toBeVisible();
  const dependency = profileEditor.getByRole('listitem').filter({hasText: 'policy.[0].detection_profile'});
  await expect(dependency.getByText('Draft', {exact: true})).toBeVisible();
  await expect(profileEditor.getByRole('button', {name: 'Delete detection profile'})).toHaveAttribute(
    'title', 'This object is referenced by a pending workspace draft entry.',
  );
  const name = profileEditor.getByLabel('Name', {exact: true});
  await name.fill('unsaved-local-name');
  const link = dependency.getByRole('button');
  await link.click();
  const linkedPolicy = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(linkedPolicy.getByLabel('Name', {exact: true})).toHaveValue('Policy 1');
  await expect(linkedPolicy.getByLabel('Detection profile')).toHaveValue('unused-detection');
  await linkedPolicy.getByRole('button', {name: 'Cancel'}).click();
  await expect(link).toBeFocused();
  await expect(name).toHaveValue('unsaved-local-name');
  expect(state.draftMutationBatches).toEqual([[
    {path: 'policy.[0].detection_profile', value: 'unused-detection'},
  ]]);
});

test('reorders and deletes stable nested content rules', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    structuralDraftsReady: true,
    structuralMutationRequests: [],
    structuralRemovalRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Profiles and routing');
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  await profiles.getByRole('button', {name: /capture content/i}).click();
  let profileEditor = page.getByRole('dialog', {name: 'Edit capture'});
  await profileEditor.getByRole('group', {name: 'Content rules'})
    .getByRole('button', {name: /Rule 1/i}).click();

  let ruleEditor = page.getByRole('dialog', {name: 'Edit Content rule 1'});
  await expect(ruleEditor.getByLabel('Draft order')).toHaveValue('first');
  await ruleEditor.getByLabel('Draft order').selectOption('last');
  await ruleEditor.getByRole('button', {name: 'Save order to draft'}).click();
  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operation: {
      op: 'move', collection: 'content_profiles.content_rules',
      entity_id: 'content-rule-0-0', position: {last: true},
    },
    csrf: '1',
  });
  expect(state.structuralMutationRequests![0]!.operation.local_id)
    .toMatch(/^move-content-rule-[0-9a-f-]{36}$/u);

  await ruleEditor.getByRole('button', {name: 'Cancel'}).click();
  const ruleRows = profileEditor.getByRole('group', {name: 'Content rules'}).locator('button.reference');
  await expect(ruleRows.nth(0)).toContainText('every 3rd match');
  await expect(ruleRows.nth(1)).toContainText('empty replacement');
  await expect(ruleRows.nth(1)).toContainText('Pending move');
  await profileEditor.getByRole('button', {name: 'Cancel'}).click();
  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const moveRow = page.getByRole('table', {name: 'Pending draft changes'})
    .getByRole('row').filter({hasText: 'content_profiles.content_rules · move'});
  await expect(moveRow).toContainText('capture · Rule 1 (content-rule-0-0)');
  await expect(moveRow).not.toContainText('secret');
  await moveRow.getByRole('button', {name: 'Edit'}).click();

  ruleEditor = page.getByRole('dialog', {name: 'Edit Content rule 1'});
  await expect(ruleEditor.getByLabel('Draft order')).toHaveValue('last');
  await ruleEditor.getByLabel('Draft order').selectOption('first');
  await ruleEditor.getByRole('button', {name: 'Update draft order'}).click();
  await expect(page.getByText('Draft: 0 changes')).toHaveCount(0);
  expect(state.structuralRemovalRequests).toHaveLength(1);
  expect(state.structuralRemovalRequests![0]).toMatchObject({expectedVersion: 1, csrf: '1'});

  await ruleEditor.getByRole('button', {name: 'Delete content rule'}).click();
  await expect(ruleEditor.getByText('Confirm deletion of this content rule.')).toBeVisible();
  await ruleEditor.getByRole('button', {name: 'Confirm delete content rule'}).click();
  await expect(ruleEditor).toBeHidden();
  expect(state.structuralMutationRequests).toHaveLength(2);
  expect(state.structuralMutationRequests![1]).toMatchObject({
    expectedVersion: 2,
    operation: {
      op: 'delete', collection: 'content_profiles.content_rules', entity_id: 'content-rule-0-0',
    },
    csrf: '1',
  });
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button', {name: /capture content/i}).click();
  profileEditor = page.getByRole('dialog', {name: 'Edit capture'});
  await expect(profileEditor.getByRole('group', {name: 'Content rules'})
    .getByRole('button').filter({hasText: 'Pending delete'})).toHaveCount(1);
});

test('creates and completely reopens a nested content rule', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    contentRuleStructuralDraftsReady: true,
    structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button', {name: /capture content/i}).click();
  const profileEditor = page.getByRole('dialog', {name: 'Edit capture'});
  await profileEditor.getByRole('button', {name: 'New content rule'}).click();

  let createEditor = page.getByRole('dialog', {name: 'Create content rule'});
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor.getByText('A match expression from 1 to 65536 characters is required.')).toBeVisible();
  await createEditor.getByLabel('Placement', {exact: true}).selectOption('before:content-rule-0-1');
  await createEditor.getByLabel('Preserve matched length').selectOption('true');
  await createEditor.getByLabel('Replace every Nth match').fill('3');
  await createEditor.getByLabel('New content match expression').fill('secret-match');
  await createEditor.getByLabel('Replacement', {exact: true}).selectOption('replace');
  await createEditor.getByLabel('New content replacement expression').fill('secret-replacement');
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operation: {
      op: 'create', collection: 'content_profiles.content_rules',
      parent_id: 'content-0', position: {before: 'content-rule-0-1'},
      fields: {
        match: 'secret-match', replace: 'secret-replacement',
        fill_length: true, replace_each_nth: 3,
      },
    },
    csrf: '1',
  });
  expect(state.structuralMutationRequests![0]!.operation.local_id)
    .toMatch(/^create-content-rule-[0-9a-f-]{36}$/u);

  const ruleRows = profileEditor.getByRole('group', {name: 'Content rules'}).locator('button.reference');
  await expect(ruleRows).toHaveCount(3);
  await expect(ruleRows.nth(0)).toContainText('empty replacement');
  await expect(ruleRows.nth(1)).toContainText('Pending rule');
  await expect(ruleRows.nth(2)).toContainText('every 3rd match');
  await profileEditor.getByRole('button', {name: 'Cancel'}).click();
  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  await expect(page.getByText('secret-match')).toHaveCount(0);
  await expect(page.getByText('secret-replacement')).toHaveCount(0);
  const createRow = page.getByRole('table', {name: 'Pending draft changes'})
    .getByRole('row').filter({hasText: 'content_profiles.content_rules · create'});
  await expect(createRow).toContainText('capture · every 3rd match · Before Rule 2');
  await createRow.getByRole('button', {name: 'Edit'}).click();

  createEditor = page.getByRole('dialog', {name: 'Create content rule'});
  await expect(createEditor.getByLabel('Placement', {exact: true})).toHaveValue('before:content-rule-0-1');
  await expect(createEditor.getByLabel('Preserve matched length')).toHaveValue('true');
  await expect(createEditor.getByLabel('Replace every Nth match')).toHaveValue('3');
  await expect(createEditor.getByLabel('New content match expression')).toHaveValue('secret-match');
  await expect(createEditor.getByLabel('Replacement', {exact: true})).toHaveValue('replace');
  await expect(createEditor.getByLabel('New content replacement expression'))
    .toHaveValue('secret-replacement');
});

test('reorders and deletes stable signature flow steps', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    structuralDraftsReady: true,
    structuralMutationRequests: [],
    structuralRemovalRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  const trustPosture = await selectSecurityCategory(page, 'STARTTLS signatures');
  await trustPosture.getByRole('button', {name: /smtp\/starttls STARTTLS signature/i}).click();
  const signatureEditor = page.getByRole('dialog', {name: 'Edit smtp/starttls'});
  await signatureEditor.getByRole('button', {name: /1\. R · regex/i}).click();

  let flowEditor = page.getByRole('dialog', {name: 'Edit Flow R'});
  await expect(flowEditor.getByLabel('Draft order')).toHaveValue('first');
  await flowEditor.getByLabel('Draft order').selectOption('last');
  await flowEditor.getByRole('button', {name: 'Save order to draft'}).click();
  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operation: {
      op: 'move', collection: 'starttls_signatures.flow',
      entity_id: 'starttls-signature-0-flow-0', position: {last: true},
    },
    csrf: '1',
  });
  expect(state.structuralMutationRequests![0]!.operation.local_id)
    .toMatch(/^move-signature-flow-[0-9a-f-]{36}$/u);

  await flowEditor.getByRole('button', {name: 'Cancel'}).click();
  const flowRows = signatureEditor.getByRole('group', {name: 'Signature flow steps'})
    .locator('button.reference');
  await expect(flowRows.nth(0)).toContainText('1. W · regex');
  await expect(flowRows.nth(0)).toContainText('bytes 0…512');
  await expect(flowRows.nth(1)).toContainText('2. R · regex');
  await expect(flowRows.nth(1)).toContainText('bytes 0…16');
  await expect(flowRows.nth(1)).toContainText('Pending move');
  await signatureEditor.getByRole('button', {name: 'Cancel'}).click();
  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const moveRow = page.getByRole('table', {name: 'Pending draft changes'})
    .getByRole('row').filter({hasText: 'starttls_signatures.flow · move'});
  await expect(moveRow).toContainText('smtp/starttls · Step 1 (starttls-signature-0-flow-0)');
  await expect(moveRow).not.toContainText('^STARTTLS');
  await moveRow.getByRole('button', {name: 'Edit'}).click();

  flowEditor = page.getByRole('dialog', {name: 'Edit Flow R'});
  await expect(flowEditor.getByLabel('Draft order')).toHaveValue('last');
  await flowEditor.getByLabel('Draft order').selectOption('first');
  await flowEditor.getByRole('button', {name: 'Update draft order'}).click();
  await expect(page.getByText('Draft: 0 changes')).toHaveCount(0);
  expect(state.structuralRemovalRequests).toHaveLength(1);
  expect(state.structuralRemovalRequests![0]).toMatchObject({expectedVersion: 1, csrf: '1'});

  await flowEditor.getByRole('button', {name: 'Delete signature flow step'}).click();
  await expect(flowEditor.getByText('Confirm deletion of this signature flow step.')).toBeVisible();
  await flowEditor.getByRole('button', {name: 'Confirm delete signature flow step'}).click();
  await expect(flowEditor).toBeHidden();
  expect(state.structuralMutationRequests).toHaveLength(2);
  expect(state.structuralMutationRequests![1]).toMatchObject({
    expectedVersion: 2,
    operation: {
      op: 'delete', collection: 'starttls_signatures.flow',
      entity_id: 'starttls-signature-0-flow-0',
    },
    csrf: '1',
  });

  const refreshedTrust = await selectSecurityCategory(page, 'STARTTLS signatures');
  await refreshedTrust.getByRole('button', {name: /smtp\/starttls STARTTLS signature/i}).click();
  const refreshedSignature = page.getByRole('dialog', {name: 'Edit smtp/starttls'});
  await expect(refreshedSignature.getByRole('group', {name: 'Signature flow steps'})
    .getByRole('button').filter({hasText: 'Pending delete'})).toHaveCount(1);
  await refreshedSignature.getByRole('button', {name: 'Cancel'}).click();

  const detections = await selectSecurityCategory(page, 'Detection signatures');
  await detections.getByRole('button', {name: /http\/request Detection signature/i}).click();
  const detectionEditor = page.getByRole('dialog', {name: 'Edit http/request'});
  await detectionEditor.getByRole('button', {name: /1\. R · regex/i}).click();
  const onlyFlowEditor = page.getByRole('dialog', {name: 'Edit Flow R'});
  const deleteOnlyFlow = onlyFlowEditor.getByRole('button', {name: 'Delete signature flow step'});
  await expect(deleteOnlyFlow).toBeDisabled();
  await expect(deleteOnlyFlow).toHaveAttribute('title', 'A signature must retain at least one flow step.');
});

test('creates and completely reopens a signature flow step', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    signatureStructuralDraftsReady: true,
    structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  const trustPosture = await selectSecurityCategory(page, 'STARTTLS signatures');
  await trustPosture.getByRole('button', {name: /smtp\/starttls STARTTLS signature/i}).click();
  const signatureEditor = page.getByRole('dialog', {name: 'Edit smtp/starttls'});
  await signatureEditor.getByRole('button', {name: 'New flow step'}).click();

  let createEditor = page.getByRole('dialog', {name: 'Create signature flow step'});
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor.getByText('A matcher expression from 1 to 65536 characters is required.')).toBeVisible();
  await createEditor.getByLabel('Placement', {exact: true}).selectOption('before:starttls-signature-0-flow-1');
  await createEditor.getByLabel('Direction').selectOption('w');
  await createEditor.getByLabel('Matcher').selectOption('simple');
  await createEditor.getByLabel('Byte offset').fill('5');
  await createEditor.getByLabel('Byte window').fill('64');
  await createEditor.getByLabel('New signature flow expression').fill('PRIVATE-FLOW');
  await createEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(createEditor).not.toBeVisible();

  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operation: {
      op: 'create', collection: 'starttls_signatures.flow', parent_id: 'starttls-signature-0',
      position: {before: 'starttls-signature-0-flow-1'},
      fields: {side: 'w', type: 'simple', bytes_start: 5, bytes_max: 64, signature: 'PRIVATE-FLOW'},
    },
    csrf: '1',
  });
  expect(state.structuralMutationRequests![0]!.operation.local_id)
    .toMatch(/^create-signature-flow-[0-9a-f-]{36}$/u);

  const flowRows = signatureEditor.getByRole('group', {name: 'Signature flow steps'})
    .locator('button.reference');
  await expect(flowRows).toHaveCount(3);
  await expect(flowRows.nth(0)).toContainText('1. R · regex');
  await expect(flowRows.nth(1)).toContainText('Pending · W · simple');
  await expect(flowRows.nth(2)).toContainText('3. W · regex');
  await signatureEditor.getByRole('button', {name: 'Cancel'}).click();
  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  await expect(page.getByText('PRIVATE-FLOW')).toHaveCount(0);
  const createRow = page.getByRole('table', {name: 'Pending draft changes'})
    .getByRole('row').filter({hasText: 'starttls_signatures.flow · create'});
  await expect(createRow).toContainText('smtp/starttls · W · simple · Before Step 2');
  await createRow.getByRole('button', {name: 'Edit'}).click();

  createEditor = page.getByRole('dialog', {name: 'Create signature flow step'});
  await expect(createEditor.getByLabel('Placement', {exact: true}))
    .toHaveValue('before:starttls-signature-0-flow-1');
  await expect(createEditor.getByLabel('Direction')).toHaveValue('w');
  await expect(createEditor.getByLabel('Matcher')).toHaveValue('simple');
  await expect(createEditor.getByLabel('Byte offset')).toHaveValue('5');
  await expect(createEditor.getByLabel('Byte window')).toHaveValue('64');
  await expect(createEditor.getByLabel('New signature flow expression')).toHaveValue('PRIVATE-FLOW');
});

test('creates and removes a signature with its first flow step atomically', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, structuralBatchMutationRequests: [], structuralRemovalRequests: [],
    structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  const trustPosture = await selectSecurityCategory(page, 'STARTTLS signatures');
  await page.getByRole('button', {name: 'New STARTTLS signature'}).click();

  let editor = page.getByRole('dialog', {name: 'Create signature'});
  await editor.getByLabel('Category').fill('mail');
  await editor.getByLabel('Name').fill('imap-starttls');
  await editor.getByLabel('Connection side').selectOption('server');
  await editor.getByLabel('Severity').fill('7');
  await editor.getByLabel('Group').fill('mail-upgrades');
  await editor.getByLabel('Enables').fill('tls');
  await editor.getByLabel('Engine').fill('builtin');
  await editor.getByLabel('On regex runtime error').selectOption('terminate');
  await editor.getByLabel('Direction').selectOption('w');
  await editor.getByLabel('Matcher').selectOption('simple');
  await editor.getByLabel('Byte offset').fill('4');
  await editor.getByLabel('Byte window').fill('256');
  await editor.getByLabel('New signature first flow expression').fill('PRIVATE-STARTTLS');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();

  expect(state.structuralBatchMutationRequests).toHaveLength(1);
  const request = state.structuralBatchMutationRequests![0]!;
  expect(request).toMatchObject({expectedVersion: 0, csrf: '1'});
  expect(request.operations).toHaveLength(2);
  expect(request.operations[0]).toMatchObject({
    op: 'create', collection: 'starttls_signatures', position: {last: true},
    fields: {
      cat: 'mail', name: 'imap-starttls', side: 'server', severity: 7,
      group: 'mail-upgrades', enables: 'tls', engine: 'builtin', on_match_error: 'terminate',
    },
  });
  expect(request.operations[1]).toMatchObject({
    op: 'create', collection: 'starttls_signatures.flow', position: {last: true},
    fields: {side: 'w', type: 'simple', bytes_start: 4, bytes_max: 256, signature: 'PRIVATE-STARTTLS'},
  });
  expect(request.operations[1]!.parent_id).toBe(request.operations[0]!.client_id);

  await page.getByRole('button', {name: 'Review draft · 2'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(table).not.toContainText('PRIVATE-STARTTLS');
  const parentRow = table.getByRole('row').filter({hasText: 'starttls_signatures · create'});
  const flowRow = table.getByRole('row').filter({hasText: 'starttls_signatures.flow · create'});
  await expect(flowRow).toContainText('imap-starttls · W · simple · Last');
  await parentRow.getByRole('button', {name: 'Edit'}).click();
  editor = page.getByRole('dialog', {name: 'Create signature'});
  await expect(editor.getByLabel('Name')).toHaveValue('imap-starttls');
  await expect(editor.getByLabel('Direction')).toHaveValue('w');
  await expect(editor.getByLabel('New signature first flow expression')).toHaveValue('PRIVATE-STARTTLS');
  await editor.getByLabel('Name').fill('imap-starttls-updated');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).not.toBeVisible();
  expect(state.structuralBatchMutationRequests).toHaveLength(2);
  await flowRow.getByRole('button', {name: /Remove .* from draft/u}).click();
  expect(state.structuralRemovalRequests).toHaveLength(1);
  await expect(page.getByRole('heading', {name: 'Workspace draft'})).toBeVisible();
  await expect(page.getByText('No pending changes', {exact: false})).toBeVisible();
  const trustAfterRemoval = await selectSecurityCategory(page, 'Detection signatures');
  await trustAfterRemoval.getByRole('button', {name: /http\/request Detection signature/i}).click();
  const existingEditor = page.getByRole('dialog', {name: 'Edit http/request'});
  await existingEditor.getByRole('button', {name: 'Delete detection signature'}).click();
  await existingEditor.getByRole('button', {name: 'Confirm delete detection signature'}).click();
  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]).toMatchObject({
    expectedVersion: 3, csrf: '1',
    operation: {op: 'delete', collection: 'detection_signatures', entity_id: 'detection-signature-0'},
  });
  await expect(trustAfterRemoval.getByRole('button', {name: /http\/request Detection signature/i}))
    .toContainText('Pending delete');
  await page.getByRole('button', {name: /Review draft ·/}).click();
  await expect(page.getByRole('button', {
    name: 'Undo deletion of http/request (detection-signature-0)',
  })).toBeVisible();
  await expectNoWcagViolations(page);
});

test('rejects a signature create that collides with a pending rename', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, structuralBatchMutationRequests: [],
    initialDraftChanges: [{path: 'starttls_signatures.[0].name', value: 'imap-starttls'}],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await selectSecurityCategory(page, 'STARTTLS signatures');
  await page.getByRole('button', {name: 'New STARTTLS signature'}).click();

  const editor = page.getByRole('dialog', {name: 'Create signature'});
  await editor.getByLabel('Name').fill('imap-starttls');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByRole('status')).toHaveText(
    'A STARTTLS signature with this name already exists.',
  );
  expect(state.structuralBatchMutationRequests).toEqual([]);
});

test('rejects validation metadata that is not bound to the complete draft', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    validationReady: true,
    commitReady: true,
    validationOperationDelta: 1,
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 1'}).click();

  const preflight = page.getByRole('region', {name: 'Draft preflight'});
  await preflight.getByRole('button', {name: 'Commit configuration'}).click();
  await expect(preflight.getByRole('alert')).toHaveText(
    'Smithproxy validation does not match the current workspace draft.',
  );
  await expect(preflight.getByText('Validated', {exact: true})).toHaveCount(0);
});

test('presents the shared draft as a top-level workspace', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'address_objects.[0].name', value: 'branch-office'},
      {path: 'address_objects.[0].value', value: '192.0.2.1/32'},
    ],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');

  const navigation = page.getByRole('navigation', {name: 'Primary navigation'});
  const draft = navigation.getByRole('button', {name: 'Draft', exact: true});
  await expect(draft).toBeVisible();
  await draft.click();
  await expect(draft).toHaveAttribute('aria-current', 'page');
  await expect(navigation.getByRole('button', {name: 'Policy', exact: true}))
    .not.toHaveAttribute('aria-current', 'page');
  await expect(page.getByRole('heading', {name: 'Workspace draft'})).toBeVisible();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const row = table.getByRole('row').filter({hasText: 'address_objects.[0].value'});
  await expect(row.getByText('branch-office', {exact: true})).toBeVisible();
  await row.getByRole('button', {name: 'Edit address_objects.[0].value'}).click();
  await expect(page.getByRole('dialog', {name: 'Edit branch-office'})).toBeVisible();
});

test('refreshes live configuration only outside an active edit transaction', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', configFetches: 0};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await expect.poll(() => state.configFetches).toBe(1);
  const refresh = page.getByRole('button', {name: 'Refresh configuration'});
  await expect(refresh).toBeEnabled();
  await refresh.click();
  await expect.poll(() => state.configFetches).toBe(2);

  const advanceRefreshWindow = async () => page.evaluate(() => {
    const advanced = Date.now() + 31_000;
    Date.now = () => advanced;
  });
  await advanceRefreshWindow();
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect.poll(() => state.configFetches).toBe(3);

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  await expect(page.getByRole('dialog', {name: 'Edit Policy 1'})).toBeVisible();
  await expect(refresh).toBeDisabled();
  await advanceRefreshWindow();
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(page.locator('.statusbar')).toContainText('Config: Ready');
  await expect(page.locator('.statusbar')).toContainText('update waiting');
  await expect.poll(() => state.configFetches).toBe(4);

  await page.getByRole('dialog', {name: 'Edit Policy 1'})
    .getByRole('button', {name: 'Cancel'}).click();
  await expect.poll(() => state.configFetches).toBe(5);
  await expect(page.locator('.statusbar')).not.toContainText('update waiting');
});

test('detects an external revision while preserving and blocking the active draft', async ({page}) => {
  const firstRevision = `sha256:${'1'.repeat(64)}`;
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, configFetches: 0,
    configRevision: firstRevision, savedConfigRevision: firstRevision,
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect.poll(() => state.configFetches).toBe(1);

  state.configRevision = `sha256:${'2'.repeat(64)}`;
  state.savedConfigRevision = firstRevision;
  state.unsavedConfig = true;
  await page.evaluate(() => {
    const changedAt = Date.now() + 6_000;
    Date.now = () => changedAt;
    window.dispatchEvent(new Event('online'));
  });

  const notice = page.getByRole('status').filter({
    hasText: 'Running configuration changed.',
  });
  await expect(notice).toBeVisible();
  await notice.getByRole('button', {name: 'Dismiss configuration change notice'}).click();
  await expect(notice).not.toBeVisible();

  // The active draft keeps the old snapshot on screen, but repeated polling of
  // the same new revision must not restart a dismissed/expired notification.
  const fetchesAfterNotice = state.configFetches ?? 0;
  await page.evaluate(() => {
    const changedAt = Date.now() + 6_000;
    Date.now = () => changedAt;
    window.dispatchEvent(new Event('online'));
  });
  await expect.poll(() => state.configFetches ?? 0).toBeGreaterThan(fetchesAfterNotice);
  await expect(notice).not.toBeVisible();

  const review = page.getByRole('button', {name: 'Resolve draft · 1', exact: true});
  await expect(review).toBeVisible();
  await review.click();
  await expect(page.getByRole('alert')).toContainText('Live configuration changed.');
  const preflight = page.getByRole('region', {name: 'Draft preflight'});
  await expect(preflight.getByRole('button', {name: 'Commit configuration'})).toBeDisabled();
  await expect(page.getByText('Draft: 1 change')).toBeVisible();
});

test('identifies the refresh action while an external configuration notice is active', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.locator('smithproxy-gui').evaluate((app: HTMLElement & {
    externalConfigNotice: boolean;
  }) => {
    app.externalConfigNotice = true;
  });
  await expect(page.getByRole('status').filter({
    hasText: 'Running configuration changed.',
  })).toBeVisible();
  await expect(page.getByRole('button', {
    name: 'Reload externally changed configuration',
  })).toBeVisible();
});

test('loads the first live snapshot when an existing draft arrives first', async ({page}) => {
  const draftRevision = `sha256:${'1'.repeat(64)}`;
  const liveRevision = `sha256:${'2'.repeat(64)}`;
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, configSnapshotDelayMs: 300,
    configRevision: liveRevision, savedConfigRevision: draftRevision, unsavedConfig: true,
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  }, true);

  await page.goto('/');

  await expect(page.getByText('Config: Ready')).toBeVisible();
  await expect(page.getByRole('button', {name: 'Resolve draft · 1', exact: true})).toBeVisible();
  await expect(page.locator('.statusbar')).not.toContainText('update waiting');
});

test('recovers live configuration automatically after a transient API failure', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', configFetches: 0, configFailuresRemaining: 1,
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');

  await expect.poll(() => state.configFetches).toBe(1);
  await expect(page.getByRole('button', {name: 'Refresh configuration'})).toBeVisible();
  await expect(page.locator('.statusbar')).toContainText('Config: Unavailable');

  await page.evaluate(() => {
    const recoveredAt = Date.now() + 6_000;
    Date.now = () => recoveredAt;
    window.dispatchEvent(new Event('online'));
  });
  await expect.poll(() => state.configFetches).toBe(2);
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await expect(page.getByRole('button', {name: 'Refresh configuration'})).toBeVisible();
});

test('recovers from a concurrent draft writer without losing either change set', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    conflictNextDraftWrite: true,
    draftMutationVersions: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();

  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await editor.getByLabel('Name').fill('Concurrent policy edit');
  await editor.getByRole('button', {name: 'Save to draft'}).click();

  await expect(editor).not.toBeVisible();
  expect(state.draftMutationVersions).toEqual([0, 1]);
  await expect(page.getByText('Draft: 2 changes')).toBeVisible();

  await page.getByRole('button', {name: 'Review draft · 2'}).click();
  const changes = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(changes).toContainText('settings.policy_fail_open');
  await expect(changes).toContainText('policy.[0].name');
  await expect(changes).toContainText('Concurrent policy edit');
});

test('wraps focus inside the nested editor and restores its opener', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true, primitiveStructuralDraftsReady: true,
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office/i}).click();
  const opener = page.getByRole('button', {name: 'office', exact: true});
  await opener.click();
  const editor = page.getByRole('dialog', {name: 'Edit office', exact: true});
  const first = editor.getByRole('button', {name: 'Cancel', exact: true});
  const last = editor.getByRole('button', {name: 'Duplicate object'});
  await expect(first).toBeVisible();
  await expect(last).toBeEnabled();
  // The input method owns Escape while composing text.
  await editor.locator('input:visible').first().dispatchEvent('keydown', {
    key: 'Escape', code: 'Escape', isComposing: true, bubbles: true, composed: true,
  });
  await expect(editor).toBeVisible();
  await last.focus();
  await page.keyboard.press('Tab');
  await expect(first).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(last).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(opener).toBeFocused();
});

test('opens a policy and its referenced address object', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    valueOrigins: [{
      path: 'policy.[0].action', persistent_value: 'reject', effective_value: 'accept',
      layers: [
        {id: 'temporary-office-access', priority: 100, value: 'reject', active: false},
        {id: 'incident-response', priority: 200, value: 'accept', active: true},
      ],
      editable: false,
    }, {
      path: 'address_objects.[0].value', persistent_value: '10.0.0.0/24',
      effective_value: '10.0.32.0/20',
      layers: [{id: 'maintenance-segment', priority: 50, value: '10.0.32.0/20', active: true}],
      editable: false,
    }],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office/i}).click();
  await expect(page.getByRole('dialog', {name: 'Edit Policy 1'})).toBeVisible();
  const overlay = page.getByRole('region', {name: 'Effective value overlays'});
  const policyChain = overlay.getByRole('list', {name: 'action overlay chain'});
  await expect(policyChain).toContainText('Persistent');
  await expect(policyChain).toContainText('reject');
  await expect(policyChain).toContainText('temporary-office-access');
  await expect(policyChain).toContainText('Priority 100');
  await expect(policyChain).toContainText('incident-response');
  await expect(policyChain).toContainText('Priority 200');
  await expect(policyChain).toContainText('Active owner');
  await expect(policyChain).toContainText('Effective');
  await expect(policyChain).toContainText('accept');
  await expect(overlay).toContainText('Owned by active layer');
  await expect(page.locator('#action-policy-0')).toBeDisabled();

  await page.getByRole('button', {name: 'office', exact: true}).click();
  const addressEditor = page.getByRole('dialog', {name: 'Edit office', exact: true, includeHidden: true});
  await expect(addressEditor).toBeVisible();
  await expect(addressEditor.locator('#address-value-address-0')).toHaveValue('10.0.0.0/24');
  await expect(addressEditor.locator('#address-value-address-0')).toHaveAttribute('readonly', '');
  const addressOverlay = addressEditor.getByRole('region', {name: 'Effective value overlays'});
  const addressChain = addressOverlay.getByRole('list', {name: 'value overlay chain'});
  await expect(addressChain).toContainText('maintenance-segment');
  await expect(addressChain).toContainText('Priority 50');
  await expect(addressChain).toContainText('10.0.32.0/20');
  await expect(page.getByText('This shared object is used by 1 configuration entry.')).toBeVisible();

  const policyEditor = page.getByRole('dialog', {name: 'Edit Policy 1', exact: true, includeHidden: true});
  await expect(policyEditor).toHaveAttribute('inert', '');
  await expect(addressEditor).not.toHaveAttribute('inert', '');

  const focusMode = addressEditor.getByRole('button', {name: 'Enter focus mode'});
  const save = addressEditor.getByRole('button', {name: 'Save to draft'});
  await focusMode.focus();
  await page.keyboard.press('Shift+Tab');
  await expect(save).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(focusMode).toBeFocused();

  await expect(addressEditor.getByRole('button', {name: 'Save to draft'})).toBeEnabled();
  await expect(addressEditor.getByRole('status')).toBeEmpty();
  await expect(page.getByText('Draft: 0 changes')).toHaveCount(0);

  await page.keyboard.press('Escape');
  await expect(addressEditor).not.toBeVisible();
  await expect(page.getByRole('dialog', {name: 'Edit Policy 1'})).toBeVisible();
});

test('keeps unsupported named-key edits read-only without blocking real object fields', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    primitiveStructuralDraftsReady: true,
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Address objects'})
    .getByRole('button', {name: /office cidr/i}).click();

  const editor = page.getByRole('dialog', {name: 'Edit office', includeHidden: true});
  await expect(editor.getByLabel('Name')).toHaveAttribute('readonly', '');
  await expect(editor.getByLabel('Type')).toBeEnabled();
  await expect(editor.getByLabel('Address')).toBeEditable();
  await expect(editor).toContainText('This Smithproxy version cannot rename an existing object safely');
});

test('starts new profiles in the selected category and keeps the type editable', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true, namedStructuralDraftsReady: true,
  }, true);
  await page.goto('/');
  await selectObjectCategory(page, 'Profiles and routing');
  const categories = page.getByRole('group', {name: 'Profile categories'});
  const create = page.getByRole('button', {name: 'New profile'});
  const editor = page.getByRole('dialog', {name: 'Create profile'});
  for (const [label, type] of [
    ['TLS', 'tls'], ['Content', 'content'], ['Detection', 'detection'], ['Routing', 'routing'],
    ['SSH', 'ssh'], ['DNS ALG', 'dns'], ['Script', 'script'],
  ] as const) {
    await categories.getByRole('button', {name: label, exact: true}).click();
    await create.click();
    const select = editor.getByLabel('Profile type');
    await expect(select).toHaveValue(type);
    await expect(select).toBeEnabled();
    await editor.getByRole('button', {name: 'Cancel'}).click();
    await expect(create).toBeFocused();
  }
});

test('follows a changed profile type only after a successful draft save', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, structuralMutationRequests: [],
  }, true);
  await page.goto('/');
  await selectObjectCategory(page, 'Profiles and routing');
  const categories = page.getByRole('group', {name: 'Profile categories'});
  const tls = categories.getByRole('button', {name: 'TLS', exact: true});
  await tls.click();
  const create = page.getByRole('button', {name: 'New profile'});
  const editor = page.getByRole('dialog', {name: 'Create profile'});
  const usage = page.getByRole('combobox', {name: 'Filter objects by usage'});
  await usage.selectOption('used');
  await create.click();
  await editor.getByLabel('Profile type').selectOption('detection');
  await editor.getByLabel('Name').fill('detect');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).toContainText('already exists');
  await editor.getByLabel('Name').fill('branch-detector');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor).toBeHidden();
  await expect(categories.getByRole('button', {name: 'Detection'})).toHaveAttribute('aria-pressed', 'true');
  await expect(create).toBeFocused();
  await expect(usage).toHaveValue('used');
  const hidden = page.getByText('1 new object hidden by filters');
  await expect(hidden).toBeVisible();
  await tls.click();
  await expect(hidden).toHaveCount(0);
  await categories.getByRole('button', {name: 'Detection'}).click();
  await page.getByRole('button', {name: 'Clear filters'}).click();
  await expect(hidden).toHaveCount(0);
  await expect(page.getByRole('button', {name: /branch-detector/})).toContainText('Pending create');
});

test('does not offer a first script profile when its config collection is absent', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    namedStructuralDraftsReady: true, scriptProfilesPresent: false,
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Profiles and routing');
  const categories = page.getByRole('group', {name: 'Profile categories'});
  await categories.getByRole('button', {name: 'Script', exact: true}).click();
  await expect(page.getByRole('button', {name: 'New profile'})).toBeDisabled();
  await categories.getByRole('button', {name: 'All profiles'}).click();
  await page.getByRole('button', {name: 'New profile'}).click();

  const editor = page.getByRole('dialog', {name: 'Create profile'});
  await expect(editor.getByLabel('Profile type').getByRole('option', {name: 'Script'})).toHaveCount(0);
  await expect(editor.getByLabel('Profile type').getByRole('option')).toHaveCount(7);
});

test('offers profile editors only for exactly advertised structural collections', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    namedStructuralDraftsReady: true,
    structuralCollections: ['auth_profiles'],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Profiles and routing');
  const categories = page.getByRole('group', {name: 'Profile categories'});
  await categories.getByRole('button', {name: 'TLS', exact: true}).click();
  await expect(page.getByRole('button', {name: 'New profile'})).toBeDisabled();
  await categories.getByRole('button', {name: 'All profiles'}).click();
  await page.getByRole('button', {name: 'New profile'}).click();

  const editor = page.getByRole('dialog', {name: 'Create profile'});
  await expect(editor.getByLabel('Profile type').getByRole('option', {name: 'Authentication'})).toHaveCount(1);
  await expect(editor.getByLabel('Profile type').getByRole('option')).toHaveCount(1);
  await expect(editor.getByLabel('Name')).toBeEditable();
});

test('does not offer first trust or signature entries when their collections are absent', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    namedStructuralDraftsReady: true, signatureStructuralDraftsReady: true,
    tlsCaPresent: false, starttlsSignaturesPresent: false, detectionSignaturesPresent: false,
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  await expect(page.getByRole('button', {name: 'New certificate authority'})).toBeDisabled();
  await expect(page.getByRole('button', {name: 'New STARTTLS signature'})).toBeDisabled();
  await expect(page.getByRole('button', {name: 'New detection signature'})).toBeDisabled();
});

test('distinguishes an empty policy inventory from a search with no matches', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', emptyPolicies: true}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(page.getByText('No policies configured.')).toBeVisible();
  await expect(page.getByRole('button', {name: 'New policy'})).toBeVisible();
});

test('opens the first authority and signature editors from empty collections', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    structuralDraftsReady: true, emptySecurityAssets: true,
  }, true);
  await page.goto('/');
  for (const [category, action, dialog] of [
    ['Trust', 'New certificate authority', 'Create certificate authority'],
    ['STARTTLS signatures', 'New STARTTLS signature', 'Create signature'],
    ['Detection signatures', 'New detection signature', 'Create signature'],
  ] as const) {
    await selectSecurityCategory(page, category);
    await expect(page.getByText('No objects in this category.')).toBeVisible();
    await page.getByRole('button', {name: action}).click();
    const editor = page.getByRole('dialog', {name: dialog});
    await expect(editor).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(editor).toBeHidden();
  }
});

test('keeps missing ordinary collections empty without offering impossible first entries', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    primitiveStructuralDraftsReady: true, namedStructuralDraftsReady: true,
    absentCollections: ['port_objects', 'routing', 'tls_profiles'],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  await selectObjectCategory(page, 'Address objects');
  await expect(page.getByRole('button', {name: 'New address'})).toBeEnabled();
  await selectObjectCategory(page, 'Port objects');
  await expect(page.getByRole('button', {name: 'New port'})).toBeDisabled();
  await selectObjectCategory(page, 'Profiles and routing');
  await page.getByRole('button', {name: 'New profile'}).click();
  const types = page.getByRole('dialog', {name: 'Create profile'}).getByLabel('Profile type');
  await expect(types.getByRole('option', {name: 'Routing'})).toHaveCount(0);
  await expect(types.getByRole('option', {name: 'TLS'})).toHaveCount(0);
  await expect(types.getByRole('option', {name: 'Detection'})).toHaveCount(1);
});

test('materializes partial capture defaults through the atomic transaction API', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', validationReady: true, commitReady: true, captureEditable: false,
    draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('group', {name: 'System categories'})
    .getByRole('button', {name: 'Captures'}).click();

  const captureHeader = page.getByRole('heading', {name: 'Capture settings'}).locator('..').locator('..');
  await captureHeader.getByRole('button', {name: 'Edit'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Capture settings'});
  await expect(editor).toContainText('creates the missing local, remote, and options groups atomically');
  await editor.getByLabel('Local capture').selectOption('true');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(1);
  expect(state.draftMutationBatches?.[0]).toContainEqual({path: 'captures.local.enabled', value: true});
  await expect(page.getByText(/pcap_single/)).toBeVisible();
});

test('does not offer a first content rule when its parent list is absent', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', validationReady: true, commitReady: true,
    contentRuleStructuralDraftsReady: true, contentRulesPresent: false,
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button', {name: /capture content/i}).click();

  const editor = page.getByRole('dialog', {name: 'Edit capture'});
  await expect(editor.getByRole('button', {name: 'New content rule'})).toBeDisabled();
  await expect(editor.getByRole('button', {name: 'New content rule'})).toHaveAttribute(
    'title', 'This profile has no content_rules collection in the live configuration.',
  );
});

test('walks reverse dependencies through nested editors', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('group', {name: 'Address objects'})
    .getByRole('button', {name: /office cidr/i}).click();

  const addressEditor = page.getByRole('dialog', {name: 'Edit office', includeHidden: true});
  await addressEditor.getByRole('button', {name: /Policy 1 policy/}).click();
  const policyEditor = page.getByRole('dialog', {name: 'Edit Policy 1', exact: true, includeHidden: true});
  await expect(policyEditor).toBeVisible();
  await expect(addressEditor).toHaveAttribute('inert', '');

  await policyEditor.getByRole('button', {name: 'inspect', exact: true}).click();
  const tlsEditor = page.getByRole('dialog', {name: 'Edit inspect'});
  await expect(tlsEditor).toBeVisible();
  await expect(policyEditor).toHaveAttribute('inert', '');
  await expect(tlsEditor.getByLabel('Inspection')).toHaveValue('true');
  await expect(tlsEditor.getByLabel('Inspection')).toBeEnabled();

  await tlsEditor.getByRole('button', {name: /Policy 1 policy/}).click();
  await expect(tlsEditor).not.toBeVisible();
  await expect(policyEditor).not.toHaveAttribute('inert', '');

  await page.keyboard.press('Escape');
  await expect(addressEditor).not.toHaveAttribute('inert', '');
});

test('rejects tampering with augment-owned persistent values', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    draftMutationVersions: [],
    valueOrigins: [{
      path: 'policy.[0].action', persistent_value: 'reject', effective_value: 'accept',
      layers: [
        {id: 'temporary-office-access', priority: 100, value: 'reject', active: false},
        {id: 'incident-response', priority: 200, value: 'accept', active: true},
      ],
      editable: false,
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const policyRow = page.getByRole('group', {name: 'Policies'}).getByRole('button', {name: /^Policy 1 /u});
  await expect(policyRow).toContainText('1 overridden');
  await policyRow.click();

  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(editor.getByRole('list', {name: 'action overlay chain'}).locator('.origin-id'))
    .toHaveText(['temporary-office-access', 'incident-response']);
  const action = editor.locator('#action-policy-0');
  await expect(action).toHaveValue('reject');
  await expect(action).toBeDisabled();
  await action.evaluate(select => {
    select.removeAttribute('disabled');
    select.value = 'deny';
    select.dispatchEvent(new Event('change', {bubbles: true}));
  });
  await editor.getByRole('button', {name: 'Save to draft'}).click();

  await expect(editor.getByRole('status')).toContainText(
    'policy.[0].action is owned by an active augment layer',
  );
  expect(state.draftMutationVersions).toEqual([]);
});

test('persists policy table density and every resizable column', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const density = page.getByLabel('Policy row density');
  await density.selectOption('dense');
  await expect(page.getByRole('group', {name: 'Policies'})).toHaveClass(/policy-density-dense/);

  const transportResize = page.getByRole('separator', {name: 'Resize Transport column'});
  await expect(transportResize).toHaveAttribute('aria-valuenow', '210');
  await transportResize.press('ArrowRight');
  await expect(transportResize).toHaveAttribute('aria-valuenow', '220');

  await page.reload();
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(page.getByLabel('Policy row density')).toHaveValue('dense');
  await expect(page.getByRole('group', {name: 'Policies'})).toHaveClass(/policy-density-dense/);
  await expect(page.getByRole('separator', {name: 'Resize Transport column'}))
    .toHaveAttribute('aria-valuenow', '220');
});

test('renders and protects augment-owned list overlay chains', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    draftMutationVersions: [],
    valueOrigins: [{
      path: 'policy.[0].src', persistent_value: ['office-net'], effective_value: ['maintenance-net'],
      layers: [
        {id: 'expanded-office', priority: 100, value: ['office-net', 'guest-net'], active: false},
        {id: 'maintenance-only', priority: 200, value: ['maintenance-net'], active: true},
      ],
      editable: false,
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('group', {name: 'Policies'}).getByRole('button', {name: /^Policy 1 /u}).click();

  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  const chain = editor.getByRole('list', {name: 'src overlay chain'});
  await expect(chain.locator('.origin-id')).toHaveText(['expanded-office', 'maintenance-only']);
  await expect(chain.locator('.origin-value')).toHaveText([
    'office-net', 'office-net, guest-net', 'maintenance-net', 'maintenance-net',
  ]);
  const sources = editor.locator('#policy-sources-policy-0');
  await expect(sources).toHaveValue('office-net');
  const sourceEditor = editor.getByRole('group', {name: 'Sources', exact: true});
  await expect(sourceEditor.getByRole('button', {name: 'Remove office-net from Sources'})).toBeDisabled();
  await expect(sourceEditor.getByLabel('Select value to add to Sources')).toBeDisabled();
  await sources.evaluate(input => {
    input.value = 'office-net, tampered-net';
    input.dispatchEvent(new Event('input', {bubbles: true}));
  });
  await editor.getByRole('button', {name: 'Save to draft'}).click();

  await expect(editor).not.toBeVisible();
  expect(state.draftMutationVersions).toEqual([]);
});

test('keeps persistent, effective, and pending values distinct in overlay chains', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    draftReconcileRequests: [],
    initialDraftChanges: [{path: 'policy.[0].action', value: 'drop'}],
    valueOrigins: [{
      path: 'policy.[0].action',
      persistent_value: 'accept',
      effective_value: 'reject',
      layers: [{id: 'emergency-policy', priority: 100, value: 'reject', active: true}],
      editable: true,
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const reviewRow = page.getByRole('table', {name: 'Pending draft changes'})
    .getByRole('row').filter({hasText: 'policy.[0].action'});
  await expect(reviewRow.locator('.draft-transition-value')).toHaveText([
    /Persistent\s*accept/u, /Pending\s*drop/u,
  ]);
  await expect(reviewRow).not.toContainText('reject');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet drop .* Pending .* overridden/i}).click();

  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(editor.getByRole('combobox', {name: 'Action', exact: true})).toHaveValue('drop');
  const chain = editor.getByRole('list', {name: 'action overlay chain'});
  await expect(chain).toContainText('Persistent');
  await expect(chain).toContainText('accept');
  await expect(chain).toContainText('Augment · Priority 100');
  await expect(chain).toContainText('emergency-policy');
  await expect(chain).toContainText('Effective');
  await expect(chain).toContainText('reject');
  await expect(chain).toContainText('Workspace draft');
  await expect(chain).toContainText('drop');
  await expect(chain).toContainText('Not active');

  await editor.getByRole('combobox', {name: 'Action', exact: true}).selectOption('accept');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftReconcileRequests).toEqual([{
    expectedVersion: 1,
    changes: [],
    removePaths: ['policy.[0].action'],
  }]);
  await expect(editor).not.toBeVisible();
  await page.getByRole('button', {name: /Policy 1 office internet accept .* overridden/i}).click();
  const reopenedEditor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(reopenedEditor.getByRole('combobox', {name: 'Action', exact: true})).toHaveValue('accept');
  await expect(reopenedEditor.getByRole('button', {name: /Remove \d+ draft change/u})).toHaveCount(0);
});

test('binds every profile editor to augment-owned persistent values', async ({page}) => {
  const origin = (
    path: string, persistent_value: MockConfigValue, effective_value: MockConfigValue,
  ): NonNullable<MockState['valueOrigins']>[number] => ({
    path, persistent_value, effective_value,
    layers: [{id: 'profile-maintenance', priority: 50, value: effective_value, active: true}],
    editable: false,
  });
  const state: MockState = {
    smithproxy: 'ready',
    valueOrigins: [
      origin('routing.[0].dnat_address', ['office-net'], ['maintenance-net']),
      origin('routing.[0].dnat_lb_method', 'sticky-l3', 'round-robin'),
      origin('tls_profiles.[0].redirect_warning_ports', [8443, 44443], [443]),
      origin('tls_profiles.[0].allow_invalid_certs', true, false),
      origin('detection_profiles.[0].mode', 2, 1),
      origin('content_profiles.[0].write_format', 'pcap', 'pcap_single'),
      origin('ssh_profiles.[0].shell', false, true),
      origin('ssh_profiles.[0].exec', 'pass', 'reject'),
      origin('alg_dns_profiles.[0].randomize_id', false, true),
      origin('script_profiles.[0].type', 1, 0),
      origin('auth_profiles.[0].authenticate', false, true),
    ],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Profiles and routing');
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  await expect(profiles.getByRole('button', {name: /^main routing /u}))
    .toContainText('2 overridden');

  const verify = async (
    buttonName: RegExp, dialogName: string, label: string, value: string,
  ): Promise<void> => {
    await profiles.getByRole('button', {name: buttonName}).click();
    const editor = page.getByRole('dialog', {name: `Edit ${dialogName}`});
    await expect(editor.getByLabel(label, {exact: true})).toHaveValue(value);
    await expect(editor.getByLabel(label, {exact: true})).toBeDisabled();
    await expect(editor.locator('.origin-id').first()).toHaveText('profile-maintenance');
    await page.keyboard.press('Escape');
  };

  await verify(/^main routing /u, 'main', 'Load balancing', 'sticky-l3');
  await profiles.getByRole('button', {name: /^main routing /u}).click();
  const routing = page.getByRole('dialog', {name: 'Edit main'});
  const lockedAddresses = routing.getByRole('group', {name: 'Destination addresses'});
  await expect(lockedAddresses.locator('.reference-advisory'))
    .toContainText('office-netLiteral or unresolved');
  await expect(lockedAddresses.getByLabel('Select value to add to Destination addresses')).toBeDisabled();
  await page.keyboard.press('Escape');
  await verify(/^inspect tls /u, 'inspect', 'Allow invalid certificates', 'true');
  await profiles.getByRole('button', {name: /^inspect tls /u}).click();
  const tls = page.getByRole('dialog', {name: 'Edit inspect'});
  const warningPorts = tls.getByRole('group', {name: 'Certificate warning ports', exact: true});
  await expect(warningPorts.getByRole('textbox')).toHaveCount(2);
  await expect(warningPorts.getByRole('textbox').nth(0)).toHaveValue('8443');
  await expect(warningPorts.getByRole('textbox').nth(1)).toHaveValue('44443');
  await expect(warningPorts.getByRole('textbox').nth(0)).toHaveAttribute('readonly', '');
  await expect(warningPorts.getByRole('textbox').nth(1)).toHaveAttribute('readonly', '');
  await page.keyboard.press('Escape');
  await verify(/^detect detection /u, 'detect', 'Detection phase', '2');
  await verify(/^capture content /u, 'capture', 'Capture format', 'pcap');
  await verify(/^default-ssh ssh /u, 'default-ssh', 'Shell', 'reject');
  await verify(/^default-ssh ssh /u, 'default-ssh', 'Exec', 'pass');
  await verify(/^resolver dns /u, 'resolver', 'Randomize upstream ID', 'false');
  await verify(/^audit script /u, 'audit', 'Runtime', 'go');
});

test('binds system, capture, and nested security editors to persistent values', async ({page}) => {
  const origin = (
    path: string, persistent_value: MockConfigValue, effective_value: MockConfigValue,
  ): NonNullable<MockState['valueOrigins']>[number] => ({
    path, persistent_value, effective_value,
    layers: [{id: 'runtime-override', priority: 90, value: effective_value, active: true}],
    editable: false,
  });
  const state: MockState = {
    smithproxy: 'ready',
    valueOrigins: [
      origin('settings.accept_tproxy', false, true),
      origin('settings.ssl_workers', 7, 4),
      origin('settings.syslog_family', 6, 4),
      origin('settings.http_api.port', 60000, 55555),
      origin('settings.nameservers', ['192.0.2.53', 'resolver.example'], ['203.0.113.53']),
      origin('settings.tuning.host_bufsz_min', 4096, 2048),
      origin('debug.log_data_crc', true, false),
      origin('debug.log.proxy', 4, 6),
      origin('captures.local.enabled', true, false),
      origin('captures.local.format', 'pcap', 'pcap_single'),
      origin('captures.remote.tun_ttl', 64, 1),
      origin('tls_ca.[0].name', 'base-ca', 'default'),
      origin('detection_signatures.[0].severity', 7, 4),
      origin('detection_signatures.[0].flow.[0].bytes_max', 512, 200),
      origin('content_profiles.[0].content_rules.[0].fill_length', false, true),
      origin('content_profiles.[0].content_rules.[0].replace_each_nth', 3, 0),
    ],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('group', {name: 'System categories'})
    .getByRole('button', {name: 'System settings'}).click();

  const trafficCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Traffic admission'}),
  });
  await trafficCard.getByRole('button', {name: 'Open traffic settings'}).click();
  const settings = page.getByRole('dialog', {name: 'Edit System settings'});
  await expect(settings.getByLabel('TPROXY listener')).toHaveValue('false');
  await expect(settings.getByLabel('TPROXY listener')).toBeDisabled();
  await expect(settings.getByLabel('TLS workers', {exact: true})).toHaveValue('7');
  await expect(settings.getByLabel('TLS workers', {exact: true})).toHaveAttribute('readonly', '');
  await expect(settings.getByLabel('Syslog address family')).toHaveValue('6');
  await expect(settings.getByLabel('Syslog address family')).toBeDisabled();
  await expect(settings.getByLabel('API port')).toHaveValue('60000');
  await expect(settings.getByLabel('API port')).toHaveAttribute('readonly', '');
  const lockedNameservers = settings.getByRole('group', {name: 'Nameservers'});
  await expect(lockedNameservers.getByLabel('Nameserver 1', {exact: true})).toHaveValue('192.0.2.53');
  await expect(lockedNameservers.getByLabel('Nameserver 2', {exact: true})).toHaveValue('resolver.example');
  await expect(lockedNameservers.getByLabel('Nameserver 1', {exact: true})).toHaveAttribute('readonly', '');
  await expect(settings.getByLabel('Initial host buffer (bytes)')).toHaveValue('4096');
  await expect(settings.getByLabel('Payload CRC logging')).toHaveValue('true');
  await expect(settings.getByLabel('proxy module override')).toHaveValue('4');
  await page.keyboard.press('Escape');

  await page.getByRole('group', {name: 'System categories'})
    .getByRole('button', {name: 'Captures'}).click();
  const captureCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Capture settings'}),
  });
  await captureCard.getByRole('button', {name: 'Edit'}).click();
  const captures = page.getByRole('dialog', {name: 'Edit Capture settings'});
  await expect(captures.getByLabel('Local capture')).toHaveValue('true');
  await expect(captures.getByLabel('Local capture')).toBeDisabled();
  await expect(captures.getByLabel('Local format')).toHaveValue('pcap');
  await expect(captures.getByLabel('Local format')).toBeDisabled();
  await expect(captures.getByLabel('Tunnel TTL')).toHaveValue('64');
  await expect(captures.getByLabel('Tunnel TTL')).toHaveAttribute('readonly', '');
  await page.keyboard.press('Escape');

  const detections = await selectSecurityCategory(page, 'Detection signatures');
  await detections.getByRole('button', {name: /http\/request Detection signature/u}).click();
  const signature = page.getByRole('dialog', {name: 'Edit http/request'});
  await expect(signature.getByRole('spinbutton', {name: 'Severity'})).toHaveValue('7');
  await expect(signature.getByRole('spinbutton', {name: 'Severity'})).toHaveAttribute('readonly', '');
  await signature.getByRole('button', {name: /1\. R · regex/u}).click();
  const flow = page.getByRole('dialog', {name: 'Edit Flow R'});
  await expect(flow.getByLabel('Byte window')).toHaveValue('512');
  await expect(flow.getByLabel('Byte window')).toHaveAttribute('readonly', '');
  await page.keyboard.press('Escape');
  await page.keyboard.press('Escape');
  const trust = await selectSecurityCategory(page, 'Trust');
  await trust.getByRole('button', {name: /default Certificate authority/u}).click();
  const authority = page.getByRole('dialog', {name: 'Edit default'});
  await expect(authority.getByRole('textbox', {name: 'Name'})).toHaveValue('base-ca');
  await expect(authority.getByRole('textbox', {name: 'Name'})).toHaveAttribute('readonly', '');
  await page.keyboard.press('Escape');

  await selectObjectCategory(page, 'Profiles and routing');
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  await profiles.getByRole('button', {name: /^capture content /u}).click();
  const content = page.getByRole('dialog', {name: 'Edit capture'});
  await content.getByRole('button', {name: /Rule 1/u}).click();
  const rule = page.getByRole('dialog', {name: 'Edit Content rule 1'});
  await expect(rule.getByLabel('Preserve matched length')).toHaveValue('false');
  await expect(rule.getByLabel('Preserve matched length')).toBeDisabled();
  await expect(rule.getByLabel('Replace every Nth match')).toHaveValue('3');
  await expect(rule.getByLabel('Replace every Nth match')).toHaveAttribute('readonly', '');
});

test('does not reopen an editor when a snapshot during drawer close precedes popstate', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const opener = page.getByRole('button', {name: /Policy 1 office/i});
  await opener.click();
  const editor = page.getByRole('dialog', {name: 'Edit Policy 1', exact: true});
  await expect(editor).toBeVisible();

  // Make a background refresh finish while history still contains the closed editor's URL.
  await page.locator('smithproxy-gui').evaluate((app: HTMLElement & {
    refreshConfiguration: (force: boolean) => Promise<void>;
    updateComplete: Promise<unknown>;
  }) => {
    const go = history.go.bind(history);
    history.go = async delta => {
      history.go = go;
      await app.refreshConfiguration(true);
      await app.updateComplete;
      go(delta);
    };
  });
  const snapshot = page.waitForResponse('**/api/v1/config/snapshot');
  await page.keyboard.press('Escape');
  await snapshot;
  await expect.poll(() => new URL(page.url()).searchParams.has('edit')).toBe(false);
  await expect(editor).toBeHidden();
  await expect(opener).toBeFocused();
  await page.goForward();
  await expect(editor).toBeVisible();
});

test('keeps global search behind nested policy editors on browser Back', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  await search.fill('default-ssh');
  const results = page.getByRole('group', {name: 'Search results'});
  const policy = results.getByRole('button').filter({hasText: 'Policy 1'});
  await policy.press('Enter');
  const reference = page.getByRole('button', {name: 'office', exact: true});
  await reference.press('Enter');
  const nested = page.getByRole('dialog', {name: 'Edit office'});
  await expect(nested).toBeVisible();
  for (const width of [620, 621, 900, 901, 1024, 1280]) {
    await page.setViewportSize({width, height: 720});
    await expect.poll(() => nested.evaluate(el => {
      const bounds = el.getBoundingClientRect();
      return bounds.left >= 0 && bounds.right <= innerWidth;
    }), String(width)).toBe(true);
    await expect(nested.getByRole('button', {name: 'Close office'})).toBeInViewport({ratio: 1});
  }
  await page.goBack();
  await expect(reference).toBeFocused();
  await page.goBack();
  await expect(results).toBeVisible();
  await expect(search).toHaveValue('default-ssh');
  await expect(policy).toBeFocused();
});

test('returns keyboard focus to each policy opener on browser Back', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const policy = page.getByRole('button', {name: /Policy 1 office/i});
  await policy.press('Enter');
  const reference = page.getByRole('button', {name: 'office', exact: true});
  await reference.press('Enter');
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toBeVisible();

  await page.goBack();
  await expect(reference).toBeFocused();
  await expect(reference).toBeInViewport();
  await page.goForward();
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toBeVisible();
  await page.goBack();
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toHaveCount(0);
  await page.goBack();
  await expect(policy).toBeFocused();
  await expect(policy).toBeInViewport();
});

test('restores drawer routes and manages focus across the chain', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office/i}).click();
  await expect(page.locator('#policy-name-policy-0')).not.toBeFocused();
  await expect.poll(() => new URL(page.url()).searchParams.get('edit')).toBe('policy:policy-0');
  const workspaceBox = await page.locator('.workspace').boundingBox();
  const policyBox = await page.locator('.drawer').first().boundingBox();
  expect(workspaceBox).not.toBeNull();
  expect(policyBox).not.toBeNull();
  expect(policyBox!.width / workspaceBox!.width).toBeGreaterThanOrEqual(.79);
  expect(policyBox!.width / workspaceBox!.width).toBeLessThanOrEqual(.81);

  const reference = page.getByRole('button', {name: 'office', exact: true});
  await reference.click();
  await expect(page.locator('#address-name-address-0')).not.toBeFocused();
  await expect(page.getByRole('dialog', {name: 'Edit office'}).getByRole('button', {name: 'Close office'}))
    .toBeFocused();
  await expect.poll(() => new URL(page.url()).searchParams.get('edit')).toBe(
    'policy:policy-0,address:address-0',
  );
  const addressBox = await page.locator('.drawer').nth(1).boundingBox();
  expect(addressBox).not.toBeNull();
  const drawerLeft = await page.locator('.drawer').evaluateAll(elements =>
    elements.map(element => Number.parseFloat(getComputedStyle(element).left)));
  expect(drawerLeft[1] - drawerLeft[0]).toBeGreaterThanOrEqual(51);
  expect(drawerLeft[1] - drawerLeft[0]).toBeLessThanOrEqual(53);

  const addressEditor = page.getByRole('dialog', {name: 'Edit office'});
  await addressEditor.getByRole('button', {name: 'Enter focus mode'}).click();
  await expect(addressEditor).toHaveCSS('left', '0px');
  await page.keyboard.press('Escape');
  await expect(addressEditor).not.toBeVisible();
  await expect(reference).toBeFocused();
  await expect.poll(() => new URL(page.url()).searchParams.get('edit')).toBe('policy:policy-0');

  await reference.click();
  await page.reload();
  await expect(page.getByRole('dialog', {name: 'Edit Policy 1', exact: true, includeHidden: true})).toBeVisible();
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toBeVisible();
  await expect(page.locator('#address-name-address-0')).not.toBeFocused();
  await page.goBack();
  await expect(page.getByRole('dialog', {name: 'Edit office'})).not.toBeVisible();
  await expect(page.getByRole('dialog', {name: 'Edit Policy 1'})).toBeVisible();
});

test('keeps the inspected system field in view after scrolling away from a shortcut', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {smithproxy: 'ready'}, true, false);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  for (const field of ['Webhook URL', 'Payload CRC logging']) {
    await page.getByRole('button', {name: 'Open traffic settings'}).click();
    await expect(editor.getByLabel('TPROXY listener')).toBeInViewport();
    const diagnostics = editor.locator('details[data-settings-group="debug"]');
    await diagnostics.locator('summary').click();
    const control = editor.getByLabel(field, {exact: true});
    await control.evaluate(node => node.scrollIntoView({block: 'center'}));
    await expect(control).toBeInViewport({ratio: 1});
    const shortcuts = editor.getByRole('navigation', {name: 'System settings sections'});
    await shortcuts.evaluate(bar => { bar.scrollLeft = bar.scrollWidth; });
    const lastShortcut = shortcuts.getByRole('button', {name: 'Diagnostics'});
    await expect(lastShortcut).toBeInViewport({ratio: 1});
    await editor.getByRole('button', {name: 'Edit', exact: true}).click();
    await expect(lastShortcut).toBeInViewport({ratio: 1});
    await expect(editor.getByRole('button', {name: 'Close System settings'})).toBeFocused();
    await expect(control).toBeInViewport({ratio: 1});
    await expect(diagnostics).toHaveAttribute('open', '');
    await page.keyboard.press('Escape');
  }
});

test('preserves the drawer position when protected configuration enters edit mode', async ({page}) => {
  await page.setViewportSize({width: 1100, height: 620});
  await mockSystemApi(page, {smithproxy: 'ready'}, true, false);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Profiles and routing');
  await page.getByRole('group', {name: 'Profiles and routing'})
    .getByRole('button', {name: /^inspect tls /u}).click();

  const editor = page.getByRole('dialog', {name: 'Edit inspect'});
  const body = editor.locator('.drawer-body');
  const targetScroll = await body.evaluate(element => {
    const maximum = element.scrollHeight - element.clientHeight;
    element.scrollTop = Math.min(320, maximum);
    return element.scrollTop;
  });
  expect(targetScroll).toBeGreaterThan(100);

  await editor.getByRole('button', {name: 'Edit'}).click();
  await expect(editor.getByRole('button', {name: 'Close inspect'})).toBeFocused();
  await expect.poll(() => body.evaluate(element => element.scrollTop))
    .toBeGreaterThanOrEqual(targetScroll - 1);
  await expect.poll(() => body.evaluate(element => element.scrollTop))
    .toBeLessThanOrEqual(targetScroll + 1);
});

function unloadPrevented(page: Page) {
  return page.evaluate(() => !window.dispatchEvent(new Event('beforeunload', {cancelable: true})));
}

test('requires an explicit decision before closing unsaved drawer changes', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const policyRow = page.getByRole('button', {name: /Policy 1 office internet accept/i});
  await policyRow.click();

  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await editor.getByLabel('Name').fill('Unsaved policy');
  const action = editor.getByLabel('Action', {exact: true});
  await action.focus();
  await expect(editor.getByRole('status')).toHaveText('Unsaved changes');
  await expect.poll(() => unloadPrevented(page)).toBe(true);
  await page.keyboard.press('Escape');

  await expect(editor).toBeVisible();
  await expect(editor.getByRole('alert')).toHaveText('Discard unsaved changes in this editor?');
  await expect(editor.getByRole('button', {name: 'Keep editing'})).toBeFocused();
  await expectNoWcagViolations(page);
  await page.keyboard.press('Escape');
  await expect(editor.getByRole('alert')).toHaveCount(0);
  await expect(editor.getByLabel('Name')).toHaveValue('Unsaved policy');
  await expect(action).toBeFocused();
  await page.keyboard.press('Escape');
  await editor.getByRole('button', {name: 'Keep editing'}).click();
  await expect(editor.getByRole('status')).toHaveText('Unsaved changes');
  await expect(action).toBeFocused();

  await page.goBack();
  await expect.poll(() => new URL(page.url()).searchParams.get('edit')).toBe('policy:policy-0');
  await expect(editor.getByRole('alert')).toHaveText('Discard unsaved changes in this editor?');
  await editor.getByRole('button', {name: 'Discard changes'}).click();
  await expect(editor).not.toBeVisible();
  await expect(policyRow).toBeFocused();

  await policyRow.click();
  const reopened = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await reopened.getByLabel('Name').fill('Saved policy');
  await reopened.getByRole('button', {name: 'Save to draft'}).click();
  await expect(reopened).not.toBeVisible();
  await expect.poll(() => unloadPrevented(page)).toBe(false);
});

test('shows live Smithproxy status transitions', async ({page}) => {
  const state: MockState = {smithproxy: 'ready'};
  await mockSystemApi(page, state);
  await page.goto('/');

  await expect(page.getByText('Management: Online')).toBeVisible();
  await expect(page.getByText('Smithproxy: Ready')).toBeVisible();
  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).not.toContainText('Alerts:');
  await expect(statusbar).toContainText('Config: Unavailable');
  await expect(statusbar).not.toContainText('Freshness:');
  await expect(statusbar).not.toContainText('Events: Live');
  await expect(statusbar).not.toContainText('API:');
  await expect(statusbar).not.toContainText('Revision ');
  await expect(statusbar).toContainText('Events: Connecting', {timeout: 4_000});
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Connectivity', exact: true}).click();
  await expect(page.getByRole('heading', {level: 2, name: 'Management connectivity'})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Connectivity'})).toHaveAttribute('aria-current', 'page');
  const connectionMetric = page.getByText('Smithproxy connection', {exact: true}).locator('..');
  await expect(connectionMetric).toContainText('Ready');
  await expect(connectionMetric).toContainText('Last successful check');
  await expect(page.getByText('Management service uptime', {exact: true})).toBeVisible();
  await expect(page.getByText('Response time').locator('..').getByText('12 ms', {exact: true})).toBeVisible();
  await expect(page.getByRole('region', {name: 'Connectivity check history'})).toBeVisible();
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  const incidentTimeline = page.getByRole('region', {name: 'Management connectivity incidents'});
  await expect(incidentTimeline).toContainText('No connectivity incident was observed');
  await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
  const activeAlerts = page.getByRole('region', {name: 'Active operational alerts'});
  await expect(activeAlerts).toHaveCount(0);
  await expect(page.getByRole('region', {name: 'Runtime metrics summary'}).getByText('4', {exact: true})).toBeVisible();
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('group', {name: 'Monitoring categories'})
    .getByRole('button', {name: 'TLS cache'}).click();
  const tlsCache = page.getByRole('region', {name: 'TLS interception cache'});
  await expect(tlsCache.locator('time')).toBeVisible();
  await expect(tlsCache).toContainText('Cached certificates');
  await expect(tlsCache.getByText('42', {exact: true})).toBeVisible();
  await expect(tlsCache).toContainText('Cache capacity');
  await expect(tlsCache).toContainText('Oldest certificates are replaced');
  await expect(tlsCache).not.toContainText('Rotation policy');
  await expect(tlsCache).not.toContainText('Current TLS cache metrics');
  await expect(tlsCache.getByRole('progressbar')).toHaveCount(0);

  await page.getByRole('group', {name: 'Monitoring categories'})
    .getByRole('button', {name: 'Traffic'}).click();
  await expect(page.getByRole('heading', {name: 'Traffic monitoring'})).toBeVisible();
  await expect(page.getByRole('cell', {name: 'tcp'}).first()).toBeVisible();
  await expect(page.getByRole('cell', {name: 'tls'}).first()).toBeVisible();
  await page.getByRole('group', {name: 'Monitoring categories'})
    .getByRole('button', {name: 'Sessions'}).click();
  const activity = page.getByRole('region', {name: 'Session activity'});
  await expect(activity.getByRole('heading', {name: 'Session activity'})).toBeVisible();
  await expect(activity.getByText('3.84 kB/s')).toBeVisible();
  await expect(activity.getByText('Retained for 5m 0s')).toBeVisible();
  const sessions = activity.getByRole('table', {name: 'Observed proxy sessions'});
  await expect(sessions.getByText('192.0.2.10:51342').first()).toBeVisible();
  await expect(sessions.getByText('198.51.100.20:443')).toBeVisible();
  await expect(sessions.getByText('[2001:db8::11]:49820')).toBeVisible();
  await expect(sessions.getByText('[2001:db8::53]:53')).toBeVisible();
  await expect(sessions.getByText('Policy 1')).toBeVisible();
  await expect(sessions.getByText('HTTPS · Web browsing')).toBeVisible();
  await expect(sessions.getByText('Closed', {exact: true})).toBeVisible();
  await expect(sessions.getByRole('cell', {name: /^Active \d+s$/})).toBeVisible();
  await expect(sessions.getByRole('cell', {name: /^Closed \d+s ago$/})).toBeVisible();
  await sessions.getByRole('button', {
    name: 'Inspect session 192.0.2.10:51342 to 198.51.100.20:443',
  }).click();
  const sessionDetails = sessions.getByRole('group', {name: 'Session details'});
  await expect(sessionDetails).toContainText('SIFT classificationsHTTPS');
  await expect(sessionDetails).toContainText('LORED classificationsWeb browsing');
  await expect(sessionDetails).toContainText('Source endpoint192.0.2.10:51342');
  await expect(sessionDetails).toContainText('Destination endpoint198.51.100.20:443');
  await expect(sessionDetails).toContainText('Upload2.05 kB · 512 B/s');
  await expect(sessionDetails).toContainText('Download1.02 kB · 256 B/s');
  await sessions.getByRole('button', {
    name: 'Hide session 192.0.2.10:51342 to 198.51.100.20:443',
  }).click();
  await activity.getByRole('searchbox', {name: 'Filter observed sessions'}).fill('DNS');
  await expect(sessions.getByText('[2001:db8::53]:53')).toBeVisible();
  await expect(sessions.getByText('192.0.2.10:51342')).toHaveCount(0);
  await activity.getByRole('searchbox', {name: 'Filter observed sessions'}).fill('');
  await activity.getByRole('combobox', {name: 'Filter sessions by state'}).selectOption('active');
  await expect(sessions.getByText('192.0.2.10:51342')).toBeVisible();
  await expect(sessions.getByText('203.0.113.53:53')).toHaveCount(0);
  await page.getByRole('group', {name: 'Monitoring categories'})
    .getByRole('button', {name: 'Traffic'}).click();
  const runtimeHistory = page.getByRole('region', {name: 'Runtime history'});
  await expect(runtimeHistory.getByRole('img', {name: /Active session trend. Peak 4 sessions/i})).toBeVisible();
  await expect(runtimeHistory.getByRole('img', {name: /Aggregate throughput trend/i})).toBeVisible();
  await expect(runtimeHistory.getByText(/Last interval/)).toBeVisible();

  state.smithproxy = 'unreachable';
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(page.getByText('Smithproxy: Unreachable')).toBeVisible();
  await expect(statusbar).toContainText('Alerts: 1 active');
  await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
  await expect(activeAlerts.getByText('Management connection is unavailable', {exact: true})).toBeVisible();
  const degradedHealth = page.getByRole('region', {name: 'Operational health matrix'});
  await expect(degradedHealth).toContainText('require attention');
  await expect(degradedHealth.getByRole('table', {name: 'Operational subsystem health'})).toBeVisible();
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('group', {name: 'System categories'})
    .getByRole('button', {name: 'Connectivity'}).click();
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await expect(incidentTimeline.getByText('Incident active', {exact: true})).toBeVisible();
  await expect(incidentTimeline.getByText('1 failed check', {exact: true})).toBeVisible();

  state.smithproxy = 'ready';
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(page.getByText('Smithproxy: Ready')).toBeVisible();
  await expect(statusbar).not.toContainText('Alerts:');
  await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
  await expect(activeAlerts).toHaveCount(0);
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('group', {name: 'System categories'})
    .getByRole('button', {name: 'Connectivity'}).click();
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await expect(incidentTimeline).toContainText('No connectivity incident was observed');
  await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
  const health = page.getByRole('region', {name: 'Operational health matrix'});
  await expect(health).toHaveCount(0);
});

test('loads diagnostics export on expansion and keeps operations usable if it fails', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  let downloads = 0;
  await page.route('**/assets/report-*.js', route => {
    downloads++;
    return route.abort();
  });
  await page.goto('/');
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await button('System').click();
  await button('Operations').click();
  const heading = page.getByRole('heading', {name: 'Management diagnostics'});
  await expect(heading).toBeVisible();
  expect(downloads).toBe(0);
  await heading.click();
  await expect(page.getByText(/Diagnostics export unavailable/)).toBeVisible();
  expect(downloads).toBe(1);
  await expect(page.getByRole('heading', {name: 'GUI core', exact: true})).toBeVisible();
  await heading.click();
  await expect(page.getByRole('heading', {name: 'Background operations'})).toBeVisible();
});

test('marks only stale counters in downloaded diagnostics', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', jobFailure: true}, true);
  await page.goto('/');
  const status = page.getByRole('contentinfo', {name: 'System status'});
  await expect(status).toContainText('Alerts: 1 active');
  await page.route('**/api/v1/alerts', route => route.fulfill({status: 503}));
  await page.route('**/api/v1/sessions', route => route.fulfill({status: 503}));
  await page.route('**/api/v1/jobs', route => route.fulfill({status: 503}));
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(status).toContainText('Alerts: Unavailable');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Operations', exact: true}).click();
  await page.getByRole('heading', {name: 'Management diagnostics'}).click();
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', {name: 'Download diagnostics'}).click(),
  ]);
  const report = JSON.parse(await readFile(await download.path(), 'utf8'));
  expect(report.sessionActivity.state).toBe('ready');
  expect(report.observedConnections).toEqual({
    state: 'unavailable', checkedAtUnixMs: expect.any(Number), lastSuccessAtUnixMs: expect.any(Number),
  });
  expect(report.operations).toMatchObject({
    activeAlertCount: 1, alertCountVerified: false, jobCountsVerified: false,
    eventCountVerified: true, auditCountVerified: true,
  });
});

test('retires stale monitoring and log counts when the status probe fails', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', jobFailure: true}, true);
  let offline = false;
  await page.route('**/api/v1/status', route => offline ? route.fulfill({status: 503}) : route.fallback());
  await page.route('**/api/v1/events', route => route.fulfill({status: 204}));
  await page.goto('/');
  const status = page.getByRole('contentinfo', {name: 'System status'});
  const badges = page.locator('.monitoring-nav-item .nav-badge, .logs-nav-item .nav-badge');
  const refresh = () => page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(badges).toHaveText(['1', '1']);

  offline = true;
  await refresh();
  await expect(status).toContainText('Management: Offline');
  await expect(status).toContainText('Alerts: Unavailable');
  await expect(status).toContainText('Events: History unavailable');
  const management = page.getByRole('row').filter({hasText: 'Management connection'});
  await expect(management).toContainText('Unknown');
  await expect(management).not.toContainText('Never sampled');
  await expect(status).not.toContainText('Freshness: No data');
  await expect(status).toContainText('Config: Cached');
  await expect(page.getByText('Cached configuration', {exact: true})).toBeVisible();
  await expect(page.getByRole('row').filter({hasText: 'Configuration'})).toContainText('Cached');
  await expect(badges).toHaveCount(0);
  await page.getByRole('button', {name: 'Open Configuration details'}).click();
  const running = page.getByRole('article').filter({has: page.getByRole('heading', {name: 'Running configuration'})});
  await expect(running).toContainText('Cached');
  await expect(running.locator('time')).toBeVisible();
  await expect(running).not.toContainText('Saved');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  const logs = page.locator('.logs-content');
  await expect(logs.locator('.metrics-message time')).toBeVisible();
  await expect(logs.getByRole('list')).toContainText('Configuration refresh did not converge');

  let releaseSnapshot!: () => void;
  const held = new Promise<void>(resolve => { releaseSnapshot = resolve; });
  await page.route('**/api/v1/config/snapshot', async route => {
    await held;
    await route.fallback();
  });
  const retry = page.waitForRequest('**/api/v1/config/snapshot');
  offline = false;
  try {
    await refresh();
    await retry;
    await expect(status).toContainText('Management: Online');
    await expect(status).toContainText('Config: Cached');
  } finally {
    releaseSnapshot();
  }
  await expect(status).toContainText('Config: Ready');
  await expect(page.getByText('Running configuration saved')).toBeVisible();
  await expect(status).toContainText('Alerts: 1 active');
  await expect(badges).toHaveText(['1', '1']);
  await expect(logs.locator('.metrics-message time')).toHaveCount(0);
});

test('retires the monitoring badge until active alerts recover', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', jobFailure: true}, true);
  let unavailable = false;
  await page.route('**/api/v1/alerts', route => unavailable ? route.fulfill({status: 503}) : route.fallback());
  await page.goto('/');
  const badge = page.locator('.monitoring-nav-item .nav-badge');
  const panel = page.getByRole('region', {name: 'Active operational alerts'});
  const refresh = () => page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(badge).toHaveText('1');
  await expect(panel).toContainText('1 active');

  unavailable = true;
  await refresh();
  await expect(page.getByRole('button', {name: /Alerts: Unavailable/})).toBeVisible();
  await expect(panel).toContainText('Unavailable');
  await expect(badge).toHaveCount(0);

  unavailable = false;
  await refresh();
  await expect(page.getByRole('button', {name: /Alerts: 1 active/})).toBeVisible();
  await expect(panel).toContainText('1 active');
  await expect(badge).toHaveText('1');
});

test('opens stale listener alerts at the live traffic view from the status bar', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.route('**/api/v1/alerts', route => route.fulfill({json: {
    source: 'gui-core', generated_at_unix_ms: Date.now(),
    alerts: [{
      id: 'listener-metrics-stale', severity: 'warning', title: 'Listener metrics are degraded',
      detail: 'The last successful sample is older than the expected collection window.',
    }],
  }}));
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Alerts: 1 active/}).click();
  const alerts = page.getByRole('region', {name: 'Active operational alerts'});
  await expect(alerts).toBeFocused();
  await expect(alerts).toBeInViewport();
  await alerts.getByRole('button', {name: 'Open details for Listener metrics are degraded'}).click();
  await expect(page.getByRole('heading', {name: 'Traffic monitoring'})).toBeInViewport();
  await expect(page.getByRole('button', {name: 'Traffic', exact: true})).toHaveAttribute('aria-current', 'page');
  await expect(page.locator('.workspace .content')).toBeFocused();
});

test('keeps the dashboard title visible beside the saved status on phones', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  for (const width of [320, 390, 600]) {
    await page.setViewportSize({width, height: 844});
    await expect(page.getByText('Saved', {exact: true})).toBeVisible();
    const title = page.getByRole('heading', {name: 'Dashboard', exact: true});
    await expect(title).toBeVisible();
    expect(await title.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
  }
});

test('prioritizes dashboard outages and keeps check times readable on phones', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {smithproxy: 'unreachable'}, true);
  await page.goto('/');
  await expect(page.getByRole('heading', {name: 'Active alerts'})).toBeInViewport();
  const health = page.getByRole('table', {name: 'Operational subsystem health'});
  const first = health.locator('tbody tr').first();
  await expect(first).toContainText('Management connection');
  await expect(first).toContainText('Unreachable');
  await expect(first).not.toContainText('Fresh');
  await first.evaluate(row => row.scrollIntoView({block: 'center'}));
  for (const label of ['Last success', 'Checked']) {
    await expect(first.locator(`[data-label="${label}"]`)).toBeInViewport({ratio: 1});
  }
});

test('opens every operational health subsystem from an actionable health matrix', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'unreachable'}, true);
  await page.goto('/');

  const routes = [
    ['Management connection', () => page.getByRole('heading', {name: 'Management connectivity'})],
    ['Traffic metrics', () => page.getByRole('region', {name: 'Runtime history'})],
    ['Session activity', () => page.getByRole('region', {name: 'Session activity'})],
    ['Observed connections', () => page.getByRole('region', {name: 'Session activity'})],
    ['TLS cache', () => page.getByRole('region', {name: 'TLS interception cache'})],
    ['Neighborhood', () => page.getByRole('region', {name: 'Neighborhood activity'})],
    ['Interfaces', () => page.getByRole('region', {name: 'Network interfaces'})],
    ['Configuration', () => page.getByRole('heading', {name: 'Startup configuration & backups'})],
  ] as const;

  for (const [name, destination] of routes) {
    await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
    const health = page.getByRole('region', {name: 'Operational health matrix'});
    const table = health.getByRole('table', {name: 'Operational subsystem health'});
    if (!await table.isVisible()) await health.locator('summary').click();
    await table.getByRole('button', {name: `Open ${name} details`}).click();
    await expect(destination()).toBeVisible();
  }
});

test('identifies standalone access in management diagnostics without a gateway', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', gatewayMode: 'standalone', gatewayAuthenticated: true,
    gatewayAdministrator: 'local-admin',
  }, true);
  await page.goto('/');
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await button('System').click();
  await button('Operations').click();
  await page.getByRole('heading', {name: 'Management diagnostics'}).click();
  const access = page.locator('#configuration-access');
  await expect(access.getByRole('heading', {name: 'Administrator session'})).toBeVisible();
  await expect(access).toContainText('Standalone administrator');
  await expect(access).toContainText('local-admin');
  await expect(access).not.toContainText(/gateway|Saslik/i);
});

test('reports a verified Saslik gateway handoff without exposing credentials', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');

  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).not.toContainText('Configuration access:');
  await expect(statusbar).not.toContainText('Gateway:');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('group', {name: 'System categories'})
    .getByRole('button', {name: 'Operations'}).click();
  await page.getByRole('heading', {name: 'Management diagnostics'}).click();
  const gatewayCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Saslik gateway'}),
  });
  await expect(gatewayCard).toContainText('Gateway configured');
  await expect(gatewayCard).toContainText('Current requestVerified');
  await expect(gatewayCard).toContainText('Configuration readAvailable');
  await expect(gatewayCard).toContainText('Shared draftAvailable');
  await expect(gatewayCard).toContainText('Atomic commitBlocked');
  await expect(gatewayCard).toContainText('Upstream transactionSchema review required');
  await expect(gatewayCard).toContainText(/verified its gateway handoff/i);
  await expect(gatewayCard).not.toContainText(/secret|credential/i);
});

test('keeps status actions reachable when multiple failures wrap on small screens', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', gatewayMode: 'gateway', gatewayAuthenticated: false,
  }, true);
  await page.setViewportSize({width: 320, height: 640});
  await page.goto('/');
  const bar = page.getByRole('contentinfo', {name: 'System status'});
  const access = bar.getByRole('button', {name: /Configuration access: Rejected/});
  await expect(access).toBeVisible();
  for (const width of [640, 320]) {
    await page.setViewportSize({width, height: 640});
    await expect.poll(() => bar.evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
    await expect.poll(() => bar.evaluate(element => element.clientHeight)).toBeLessThanOrEqual(56);
  }
  await expect.poll(() => bar.evaluate(element => element.scrollHeight > element.clientHeight)).toBe(true);
  await bar.focus();
  for (const action of await bar.getByRole('button').all()) {
    await page.keyboard.press('Tab');
    await expect(action).toBeFocused();
    await expect(action).toBeInViewport({ratio: 0.95});
  }
  await expect(access).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('details.management-diagnostics')).toHaveAttribute('open', '');
});

test('fails closed and diagnoses a rejected Saslik gateway handoff', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', gatewayMode: 'gateway', gatewayAuthenticated: false,
  };
  const protectedRequests: string[] = [];
  page.on('request', request => {
    const path = new URL(request.url()).pathname;
    if (path === '/api/v1/status' || path === '/api/v1/events' ||
        path === '/api/v1/metrics/summary') {
      protectedRequests.push(path);
    }
  });
  await mockSystemApi(page, state, true);
  await page.goto('/');

  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).toContainText('Configuration access: Rejected');
  await statusbar.getByRole('button', {name: /Configuration access: Rejected/u}).click();
  await expect(page.getByRole('group', {name: 'System categories'})
    .getByRole('button', {name: 'Operations', exact: true}))
    .toHaveAttribute('aria-current', 'page');
  await expect(page.locator('details.management-diagnostics')).toHaveAttribute('open', '');
  const gatewayCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Saslik gateway'}),
  });
  await expect(gatewayCard).toContainText('Current requestNot verified');
  await expect(gatewayCard).toContainText('Configuration readBlocked');
  await expect(gatewayCard).toContainText('Shared draftBlocked');
  await expect(gatewayCard).toContainText(/did not receive a valid trusted gateway handoff/i);
  await expect(statusbar).toContainText('Events: Unavailable');
  await expect(statusbar).toContainText('Operations: Unavailable');
  expect(protectedRequests).toEqual([]);

  state.gatewayAuthenticated = true;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect.poll(() => state.authSessionRequests).toBeGreaterThan(1);
  await expect(statusbar).not.toContainText('Configuration access:');
  await expect(gatewayCard).toContainText('Current requestVerified');
  await expect(gatewayCard).toContainText('Configuration readAvailable');
  await expect.poll(() => protectedRequests.length).toBeGreaterThan(0);

  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('group', {name: 'Network categories'})
    .getByRole('button', {name: 'Interfaces'}).click();
  const interfaceSummary = page.getByRole('region', {name: 'Network interfaces'});
  const interfaceCount = interfaceSummary.getByText(/3 interfaces · 5 addresses/);
  const inventory = interfaceSummary.getByRole('table', {name: 'Observed network interfaces'});
  await expect(interfaceCount).toBeVisible();
  await expect(inventory).toContainText('192.0.2.10/24');

  const acceptedRequestCount = protectedRequests.length;
  state.gatewayAuthenticated = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect.poll(() => state.authSessionRequests).toBeGreaterThan(2);
  await expect(statusbar).toContainText('Configuration access: Rejected');
  await expect(statusbar).toContainText('Events: Unavailable');
  await expect(interfaceSummary).toContainText('Unavailable');
  await expect(interfaceSummary).toContainText('does not provide interface monitoring');
  await expect(interfaceCount).toHaveCount(0);
  await expect(inventory).toHaveCount(0);
  await page.waitForTimeout(200);
  expect(protectedRequests).toHaveLength(acceptedRequestCount);
});

test('discards monitoring responses completed after gateway access is revoked', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    gatewayMode: 'gateway',
    gatewayAuthenticated: true,
    metricsDelayMs: 1_000,
  };
  const failedRequests: string[] = [];
  page.on('requestfailed', request => failedRequests.push(new URL(request.url()).pathname));
  await mockSystemApi(page, state, true);
  await page.goto('/');

  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).not.toContainText('Configuration access:');
  await expect.poll(() => state.metricsRequests ?? 0).toBeGreaterThan(0);

  state.gatewayAuthenticated = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(statusbar).toContainText('Configuration access: Rejected');
  await page.waitForTimeout(1_100);

  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('group', {name: 'Network categories'})
    .getByRole('button', {name: 'Interfaces'}).click();
  const interfaceSummary = page.getByRole('region', {name: 'Network interfaces'});
  await expect(interfaceSummary).toContainText('Unavailable');
  await expect(interfaceSummary).toContainText('does not provide interface monitoring');
  await expect(interfaceSummary.getByRole('article').filter({hasText: 'Interfaces'})).toHaveCount(0);
  expect(failedRequests).toContain('/api/v1/metrics/summary');
});

test('ignores late configuration and draft snapshots after gateway revocation', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    gatewayMode: 'gateway',
    gatewayAuthenticated: true,
    configSnapshotDelayMs: 800,
    draftLoadDelayMs: 800,
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  };
  const failedRequests: string[] = [];
  page.on('requestfailed', request => failedRequests.push(new URL(request.url()).pathname));
  await mockSystemApi(page, state, true);
  await page.goto('/');

  await expect.poll(() => state.configFetches ?? 0).toBeGreaterThan(0);
  await expect.poll(() => state.draftRequests ?? 0).toBeGreaterThan(0);
  state.gatewayAuthenticated = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).toContainText('Configuration access: Rejected');
  await page.waitForTimeout(900);

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(statusbar).toContainText('Config: Unavailable');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByRole('heading', {name: 'Configuration unavailable'})).toBeVisible();
  await expect(statusbar).not.toContainText('Draft: 0 changes');
  expect(failedRequests).toEqual(expect.arrayContaining([
    '/api/v1/config/snapshot', '/api/v1/config/draft',
  ]));
});

test('discards late archive, GUI, and administrator configuration after access revocation', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  const archiveHash = `sha256:${'a'.repeat(64)}`;
  const state: MockState = {
    smithproxy: 'ready', gatewayMode: 'gateway', gatewayAuthenticated: true,
    configSaveReady: true, configRevision: revision, savedConfigRevision: revision,
  };
  let archiveRequests = 0;
  let guiRequests = 0;
  let administratorRequests = 0;
  await mockSystemApi(page, state, true);
  await page.route('**/api/v1/config/archive', async route => {
    archiveRequests += 1;
    await new Promise(resolve => setTimeout(resolve, 800));
    await route.fulfill({json: {
      state: 'ready', content_hash: archiveHash,
      resources: [{path: 'late-secret.cfg', size: 64, executable: false}],
    }});
  });
  await page.route('**/api/v1/config/gui', async route => {
    guiRequests += 1;
    await new Promise(resolve => setTimeout(resolve, 800));
    await route.fulfill({json: {
      state: 'ready', schema_version: 1, restart_required: true,
      backend: {bind_address: '127.0.0.1', port: 18082, base_path: '/late-gui'},
      smithproxy: null, gateway: null,
    }});
  });
  await page.route('**/api/v1/admin/administrators', async route => {
    administratorRequests += 1;
    await new Promise(resolve => setTimeout(resolve, 800));
    await route.fulfill({json: {
      state: 'ready', revision, content_hash: archiveHash,
      restart_required: false,
      authentication: {socket_enabled: true, socket_path: '/run/smithproxy/admin-auth.sock'},
      administrators: [{name: 'late-administrator', enabled: true,
        password_authentication: true, authorized_keys: []}],
    }});
  });
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Administrators', exact: true}).click();
  await expect.poll(() => archiveRequests).toBeGreaterThan(0);
  await expect.poll(() => guiRequests).toBeGreaterThan(0);
  await expect.poll(() => administratorRequests).toBeGreaterThan(0);

  state.gatewayAuthenticated = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).toContainText('Configuration access: Rejected');
  await page.waitForTimeout(900);

  await expect(page.getByText('late-secret.cfg', {exact: true})).toHaveCount(0);
  await expect(page.getByText('/late-gui', {exact: true})).toHaveCount(0);
  await expect(page.getByText('late-administrator', {exact: true})).toHaveCount(0);
  await expect(page.getByText(
    'Administrator inventory is unavailable until configuration access is verified.',
  )).toBeVisible();
});

test('does not fabricate configuration without configuration API access', async ({page}) => {
  const state: MockState = {smithproxy: 'ready'};
  const protectedRequests: string[] = [];
  page.on('request', request => {
    const path = new URL(request.url()).pathname;
    if (path.includes('/api/v1/config/')) protectedRequests.push(path);
  });
  await mockSystemApi(page, state);
  await page.goto('/');

  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).toContainText('Config: Unavailable');
  await expect(statusbar).not.toContainText('Draft: 0 changes');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Configuration unavailable'})).toBeVisible();
  await expect(page.getByText('office-net')).toHaveCount(0);
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(protectedRequests).toEqual([]);
});

test('shows loading instead of denying access while the first snapshot is in flight', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  await page.route('**/api/v1/config/snapshot', async route => {
    await pending;
    await route.fallback();
  });
  const requested = page.waitForRequest('**/api/v1/config/snapshot');
  await page.goto('/');
  await requested;
  try {
    await page.getByRole('button', {name: 'Policy', exact: true}).click();
    await expect(page.getByRole('heading', {name: 'Loading configuration…'})).toBeVisible();
    await expect(page.getByText(/has not granted configuration read access/)).toHaveCount(0);
    await expect(page.getByRole('group', {name: 'Policies'})).toHaveCount(0);
  } finally {
    release();
  }
  await expect(page.getByRole('group', {name: 'Policies'})).toBeVisible();
});

test('does not present an unavailable snapshot as an empty live configuration', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', configSnapshotState: 'unavailable'};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  await expect(page.getByRole('heading', {name: 'Configuration unavailable'})).toBeVisible();
  await expect(page.getByText('Smithproxy configuration parser rejected an optional section')).toBeVisible();
  await expect(page.getByRole('group', {name: 'Address objects'})).toHaveCount(0);
  await expect(page.getByRole('button', {name: 'Refresh config'})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Retry access'})).toHaveCount(0);
});

test('retries capability discovery before recovering configuration access', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', gatewayMode: 'gateway', gatewayAuthenticated: false,
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Configuration unavailable'})).toBeVisible();

  state.gatewayAuthenticated = true;
  await page.getByRole('button', {name: 'Retry access'}).click();
  await expect(page.getByRole('heading', {name: 'Configuration unavailable'})).not.toBeVisible();
  await expect(page.getByRole('button', {name: /Policy 1 office/i})).toBeVisible();
  expect(state.authSessionRequests).toBeGreaterThanOrEqual(2);
});

test('keeps the healthy dashboard focused on live runtime information', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');

  await expect(page.getByRole('region', {name: 'Runtime history'})).toBeVisible();
  expect(await page.locator('.content.dashboard > section').evaluateAll(sections =>
    sections.map(section => section.getAttribute('aria-label')),
  )).toEqual(['Runtime metrics summary', 'Runtime history', 'Observed active connections']);
  await expect(page.getByRole('region', {name: 'Active operational alerts'})).toHaveCount(0);
  await expect(page.getByRole('region', {name: 'Operational health matrix'})).toHaveCount(0);
  await expect(page.getByRole('region', {name: 'Configuration workspace'})).toHaveCount(0);
  await expectNoWcagViolations(page);
});

test('keeps the first traffic chart in reach below the mobile dashboard counters', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.setViewportSize({width: 390, height: 800});
  await page.goto('/');
  const summary = page.getByRole('region', {name: 'Runtime metrics summary'});
  const metrics = summary.getByRole('button');
  await expect(metrics).toHaveCount(4);
  await expect(metrics.first()).toContainText('Top listener · tcp (3)');
  for (const width of [320, 390, 720]) {
    await page.setViewportSize({width, height: 800});
    await expect.poll(() => metrics.evaluateAll(cards => cards.every((card, index) =>
      card.scrollWidth <= card.clientWidth && card.offsetTop === cards[index - index % 2]!.offsetTop,
    ))).toBe(true);
    await expect(page.getByRole('img', {name: /Active session trend/})).toBeInViewport({ratio: 1});
  }
  await metrics.filter({hasText: 'Active sessions'}).click();
  await expect(page.getByRole('table', {name: 'Observed proxy sessions'})).toBeVisible();
});

test('opens exact active connection groups from the dashboard on a phone', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {smithproxy: 'ready', sessionMix: true}, true);
  await page.goto('/');
  const panel = page.getByRole('region', {name: 'Observed active connections'});
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  for (const [name, count] of [['192.0.2.10', 2], ['HTTPS', 2], ['DNS', 1], ['tls', 2]] as const) {
    const row = panel.getByRole('button', {name: `${name} ${count}`, exact: true});
    await expect(row).toBeVisible();
    expect(await panel.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
    await row.click();
    await expect(table.locator('tbody tr')).toHaveCount(count);
    await expect(page.getByRole('combobox', {name: 'Filter sessions by state'})).toHaveValue('active');
    await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
  }
});

test('opens active sessions without stale filters from the dashboard', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await button('Monitoring').click();
  await button('Sessions').click();
  const state = page.getByRole('combobox', {name: 'Filter sessions by state'});
  const transport = page.getByRole('combobox', {name: 'Filter sessions by transport'});
  const query = page.getByRole('searchbox', {name: 'Filter observed sessions'});
  const policy = page.getByRole('combobox', {name: 'Filter sessions by exact policy'});
  await policy.selectOption('DNS');
  await state.selectOption('closed');
  await transport.selectOption('udp');
  await query.fill('DNS');

  await button('Dashboard').click();
  await page.getByTitle('Open active sessions').click();
  await expect(state).toHaveValue('active');
  await expect(transport).toHaveValue('');
  await expect(query).toHaveValue('');
  await expect(policy).toHaveValue('');
  await expect(page.getByRole('table', {name: 'Observed proxy sessions'})).toContainText('Policy 1');
});

test('keeps active sessions read-only when only aggregate metrics are available', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', disabledMonitoringFeatures: ['session_activity']}, true);
  await page.goto('/');
  const runtime = page.getByRole('region', {name: 'Runtime metrics summary'});
  await expect(runtime.getByRole('article').filter({hasText: 'Active sessions'})).toBeVisible();
  await expect(runtime.getByRole('button', {name: /Traffic processed/u})).toBeVisible();
});

test('offers worker detail only with listener data and distinguishes idle workers', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  let includeListeners = false;
  await page.route('**/api/v1/metrics/summary', async route => {
    const sampledAt = Date.now();
    const counts = {sessions_total: 0, sessions_active: 0, bytes_up: 0, bytes_down: 0};
    await route.fulfill({json: {
      state: 'ready', detail: 'Sample', checked_at_unix_ms: sampledAt,
      last_success_at_unix_ms: sampledAt, totals: {...counts, workers: 2}, history: [],
      listeners: includeListeners ? [
        {...counts, name: 'tcp', workers: 2},
        {...counts, name: 'udp', workers: 0},
      ] : [],
    }});
  });
  await page.goto('/');
  const summary = page.getByRole('region', {name: 'Runtime metrics summary'});
  const workers = summary.getByRole('button', {name: /Workers/});
  await expect(summary.getByRole('article').filter({hasText: 'Workers'})).toContainText('No listener breakdown');
  await expect(workers).toHaveCount(0);

  includeListeners = true;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(workers).toContainText('1 listener with workers');
  await workers.click();
  const table = page.getByRole('table', {name: 'Runtime listener workload'});
  await expect(table.getByRole('row').filter({hasText: 'tcp'})).toContainText('Idle');
  await expect(table.getByRole('row').filter({hasText: 'udp'})).toContainText('No workers');
});

test('opens real operational views from dashboard runtime metrics', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');

  const runtime = page.getByRole('region', {name: 'Runtime metrics summary'});
  await runtime.getByRole('button', {name: /Active sessions/u}).click();
  await expect(page.getByRole('heading', {level: 1, name: 'Monitoring'})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Sessions', exact: true})).toHaveAttribute('aria-current', 'page');
  await expect(page.getByRole('table', {name: 'Observed proxy sessions'})).toBeVisible();

  await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
  await runtime.getByRole('button', {name: /Traffic processed/u}).click();
  await expect(page.getByRole('button', {name: 'Traffic', exact: true})).toHaveAttribute('aria-current', 'page');
  await expect(page.getByRole('region', {name: 'Runtime history'})).toBeVisible();

  await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
  await page.setViewportSize({width: 390, height: 800});
  const workers = runtime.getByRole('button', {name: /Workers/u});
  await expect(workers).toContainText('2 listeners with workers');
  await workers.click();
  const workload = page.getByRole('region', {name: 'Listener workload'});
  await expect(workload).toBeFocused();
  await expect(workload.getByRole('heading')).toBeInViewport({ratio: 1});
  await expect(workload.getByRole('row').filter({hasText: 'tcp'}).getByText('2', {exact: true})).toBeVisible();
  await page.getByRole('button', {name: 'Listeners', exact: true}).click();
  await expect(page.getByRole('table', {name: 'Configured ingress modes'})).toBeVisible();
});

test('keeps daily traffic separate from live rates across gaps and restarts', async ({page}) => {
  await page.setViewportSize({width: 360, height: 800});
  await mockSystemApi(page, {smithproxy: 'ready', dailyTraffic: true}, true);
  await page.goto('/');
  const panel = page.getByRole('region', {name: 'Runtime history'});
  const period = panel.getByLabel('Traffic history period');
  await period.selectOption('day');
  await expect(panel.getByText('1 missing sample')).toBeVisible();
  await expect(panel.locator('.trend-bar.traffic')).toHaveCount(5);
  await expect(panel.locator('.trend-bar.traffic').last()).toHaveAttribute('title', /No rate/);
  await panel.getByRole('button', {name: 'Samples'}).click();
  const rows = panel.locator('tbody tr');
  await expect(rows.first().getByRole('cell')).toHaveText(['15', '—']);
  await expect(rows.nth(2)).toContainText('Unavailable');
  await expect(rows.nth(3).getByRole('cell')).toHaveText(['10', '2']);
  await expect.poll(() => panel.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
  await period.selectOption('live');
  await expect(rows).toHaveCount(3);
  await expect(rows.first().getByRole('cell').first()).toHaveText('4');
});

test('keeps all sixty traffic samples readable and distinguishes gaps from zero', async ({page}) => {
  const now = Date.UTC(2026, 11, 20, 12);
  await page.addInitScript(timestamp => { Date.now = () => timestamp; }, now);
  await mockSystemApi(page, {smithproxy: 'ready', now}, true);
  await page.route('**/api/v1/metrics/summary', route => {
    const history = Array.from({length: 60}, (_, index) => ({
      checked_at_unix_ms: now - (59 - index) * 5000,
      state: index === 23 ? 'unavailable' : 'ready',
      sessions_active: index === 23 ? 99999 : index % 20,
      bytes_up: index * 1_000_000_000, bytes_down: index * 500_000_000,
    }));
    return route.fulfill({json: {
      state: 'ready', detail: 'Current listener metrics', checked_at_unix_ms: now,
      last_success_at_unix_ms: now, history, listeners: [],
      totals: {workers: 3, sessions_total: 25000, sessions_active: 19,
        bytes_up: 59_000_000_000, bytes_down: 29_500_000_000},
    }});
  });
  await page.setViewportSize({width: 320, height: 800});
  await page.goto('/');
  const chart = page.getByRole('img', {name: /Active session trend/});
  await expect(chart).toBeVisible();
  const gap = chart.locator('.trend-bar.unavailable');
  await expect(chart).toHaveAccessibleName(/Peak 19 sessions across 59 valid samples/);
  await expect(chart.locator('.trend-bar').first()).toHaveAttribute('title', /^0 sessions/);
  await expect(gap).toHaveAttribute('title', /Unavailable/);
  await expect(gap).not.toHaveAttribute('title', /99999/);
  const bars = page.locator('.trend-bar');
  await expect(bars).toHaveCount(120);
  await expect.poll(() => bars.evaluateAll(nodes => Math.min(...nodes.map(node =>
    node.getBoundingClientRect().width)))).toBeGreaterThanOrEqual(1);
  const historyView = page.getByRole('region', {name: 'Runtime history'});
  const toggle = historyView.getByRole('button', {name: 'Samples'});
  await toggle.focus();
  await page.keyboard.press('Enter');
  const table = historyView.getByRole('table');
  await expect(table).toBeVisible();
  const rows = table.locator('tbody tr');
  await expect(rows).toHaveCount(60);
  await expect(table.getByRole('columnheader').first()).toContainText('12/20/2026');
  await expect(rows.first().getByRole('rowheader')).toHaveText('12:00:00');
  await expect(rows.first().getByRole('cell')).toHaveText(['19', '300,000,000']);
  const direction = historyView.getByLabel('Throughput direction');
  await direction.selectOption('Upload');
  await expect(rows.first().getByRole('cell')).toHaveText(['19', '200,000,000']);
  await direction.selectOption('Download');
  await expect(rows.first().getByRole('cell')).toHaveText(['19', '100,000,000']);
  await historyView.getByRole('button', {name: 'Charts'}).focus();
  await expect(rows.nth(36)).toContainText('Unavailable');
  await expect(rows.nth(35).getByRole('cell')).toHaveText(['4', '—']);
  await expect(rows.last().getByRole('cell')).toHaveText(['0', '—']);
  const scroll = historyView.getByRole('region', {name: 'Recent traffic samples'});
  await expect.poll(() => scroll.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
  await expect(historyView.getByRole('button', {name: 'Charts'})).toBeFocused();
  await page.keyboard.press('Space');
  await expect(historyView.getByRole('img', {name: /Download throughput trend/})).toBeVisible();
  await expect(chart).toBeVisible();
});

test('anchors scrolled traffic samples while keeping the newest row live at the top', async ({page}) => {
  const now = Date.UTC(2026, 11, 20, 12);
  await page.addInitScript(timestamp => { Date.now = () => timestamp; }, now);
  await mockSystemApi(page, {smithproxy: 'ready', now}, true);
  await page.setViewportSize({width: 390, height: 800});
  await page.goto('/');
  const panel = page.getByRole('region', {name: 'Runtime history'});
  await panel.getByRole('button', {name: 'Samples'}).click();
  const scroll = panel.getByRole('region', {name: 'Recent traffic samples'});
  const showWindow = async (end: number) => {
    await page.locator('smithproxy-gui').evaluate((element, checkedAt) => {
      const app = element as HTMLElement & {runtimeMetrics: object};
      const history = Array.from({length: 60}, (_, index) => ({
        checkedAtUnixMs: checkedAt - (59 - index) * 5000,
        state: 'ready', sessionsActive: index, bytesUp: index, bytesDown: 0,
      }));
      app.runtimeMetrics = {...app.runtimeMetrics, history};
    }, end);
  };
  await showWindow(now - 60000);
  const reading = scroll.getByText('11:58:00', {exact: true});
  await reading.evaluate(node => node.scrollIntoView({block: 'center'}));
  const offset = () => reading.evaluate(node => node.getBoundingClientRect().top);
  const original = await offset();
  for (const seconds of [50, 45, 40, 35, 30, 25, 20, 15, 10, 5]) {
    await showWindow(now - seconds * 1000);
    await expect(scroll.getByRole('rowheader').first()).toHaveText(`11:59:${60 - seconds}`);
    expect(Math.abs(await offset() - original)).toBeLessThan(1);
  }
  await scroll.evaluate(node => { node.scrollTop = 0; });
  await showWindow(now);
  await expect(scroll.getByRole('rowheader').first()).toHaveText('12:00:00');
  expect(await scroll.evaluate(node => node.scrollTop)).toBe(0);
});

test('dates each traffic sample when the time window crosses midnight', async ({page}) => {
  const now = Date.UTC(2026, 11, 20, 0, 0, 5);
  await page.addInitScript(timestamp => { Date.now = () => timestamp; }, now);
  await mockSystemApi(page, {smithproxy: 'ready', now}, true);
  await page.setViewportSize({width: 320, height: 800});
  await page.goto('/');
  const historyView = page.getByRole('region', {name: 'Runtime history'});
  const charts = historyView.getByRole('img');
  await expect(charts).toHaveCount(2);
  for (const chart of await charts.all()) {
    await expect(chart).toHaveAccessibleName(/From 12\/19\/2026.*to 12\/20\/2026/);
    const ticks = chart.locator('.trend-axis-x time');
    await expect(ticks.first()).toContainText('12/19/2026');
    await expect(ticks.last()).toContainText('12/20/2026');
    expect(await ticks.evaluateAll(([start, end]) =>
      start.getBoundingClientRect().right < end.getBoundingClientRect().left)).toBe(true);
  }
  await historyView.getByRole('button', {name: 'Samples'}).click();
  const times = historyView.getByRole('rowheader');
  await expect(times.first()).toContainText('12/20/2026');
  await expect(times.last()).toContainText('12/19/2026');
  await expect(historyView.getByRole('cell', {name: '168', exact: true})).toBeVisible();
  await expectNoWcagViolations(page);
});

test('hides empty history and never substitutes an older rate for the latest sample', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Traffic', exact: true}).click();
  const history = page.getByRole('region', {name: 'Runtime history'});
  await expect(history.getByText('Last interval · 168 B/s')).toBeVisible();
  const app = page.locator('smithproxy-gui');
  await app.evaluate((element: HTMLElement & {runtimeMetrics: {history: {bytesUp: number}[]}}) => {
    const metrics = element.runtimeMetrics;
    const samples = [...metrics.history];
    samples[2] = {...samples[2], bytesUp: 1199};
    element.runtimeMetrics = {...metrics, history: samples};
  });
  await expect(history.getByText(/Last interval/u)).toHaveCount(0);
  await app.evaluate((element: HTMLElement & {runtimeMetrics: {history: {state: string}[]}}) => {
    const metrics = element.runtimeMetrics;
    const samples = [...metrics.history];
    samples[2] = {...samples[2], state: 'unavailable'};
    element.runtimeMetrics = {...metrics, history: samples};
  });
  await expect(history.getByText('1 missing sample')).toBeVisible();
  await expect(history.getByText(/Last interval/u)).toHaveCount(0);
  await expect(history).toBeVisible();
  await app.evaluate((element: HTMLElement & {runtimeMetrics: {history: unknown[]}}) => {
    element.runtimeMetrics = {...element.runtimeMetrics, history: []};
  });
  await expect(history).toHaveCount(0);
});

test('opens focused profile, trust, and signature views without nested sidebar navigation', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('button', {name: 'Profiles and routing', exact: true}).click();

  const profiles = page.getByRole('group', {name: 'Profile categories'});
  await profiles.getByRole('button', {name: 'TLS', exact: true}).click();
  await expect(page.getByRole('heading', {level: 1, name: 'TLS profiles'})).toBeVisible();
  await expect(page.getByRole('group', {name: 'TLS profiles'})).toContainText('inspect');
  await expect(page.getByRole('group', {name: 'TLS profiles'})).not.toContainText('capture');

  await profiles.getByRole('button', {name: 'Content', exact: true}).click();
  await expect(page.getByRole('group', {name: 'Content profiles'})).toContainText('capture');
  await expect(page.getByRole('group', {name: 'Content profiles'})).not.toContainText('inspect');

  await page.getByRole('button', {name: 'Trust', exact: true}).click();
  await expect(page.getByRole('group', {name: 'Trust', exact: true})).toContainText('default');
  await expect(page.getByRole('group', {name: 'Trust', exact: true})).not.toContainText('smtp/starttls');

  await page.getByRole('button', {name: 'Signatures', exact: true}).click();
  const security = page.getByRole('group', {name: 'Security categories'});
  await expect(page.getByRole('group', {name: 'All signatures'})).toContainText('smtp/starttls');
  await expect(page.getByRole('group', {name: 'All signatures'}))
    .not.toContainText('Certificate authority');
  await security.getByRole('button', {name: 'STARTTLS signatures', exact: true}).click();
  await expect(page.getByRole('group', {name: 'STARTTLS signatures', exact: true}))
    .toContainText('smtp/starttls');
  await expect(page.getByRole('group', {name: 'STARTTLS signatures', exact: true}))
    .not.toContainText('http/request');
  await expectNoWcagViolations(page);
});

test('keeps profile and signature filters in the content view on a narrow viewport', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');

  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const categories = page.getByRole('group', {name: 'Object categories'});
  await categories.getByRole('button', {name: 'Profiles and routing'}).click();

  const profiles = page.getByRole('group', {name: 'Profile categories'});
  await expect(profiles).toBeVisible();
  await expect(categories.getByRole('group', {name: 'Profile categories'})).toHaveCount(0);
  await profiles.getByRole('button', {name: 'TLS', exact: true}).click();
  await expect(page.getByRole('heading', {level: 1, name: 'TLS profiles'})).toBeVisible();

  const create = page.getByRole('button', {name: 'New profile'});
  const search = page.getByRole('searchbox', {name: 'Filter object list'});
  const profile = page.getByRole('group', {name: 'TLS profiles'}).getByRole('button', {name: /inspect tls/i});
  for (const width of [320, 390, 600]) {
    await page.setViewportSize({width, height: 800});
    await expect(profile).toBeInViewport({ratio: 0.9});
    await expect(profile.getByText('Uses:', {exact: true})).toBeVisible();
    await expect(profile).toHaveAccessibleName(/Uses: 1/);
    const addBox = (await create.boundingBox())!;
    const inputBox = (await search.boundingBox())!;
    expect(addBox.x + addBox.width).toBeLessThan(inputBox.x);
    expect(Math.abs(addBox.y - inputBox.y)).toBeLessThan(5);
    for (const button of await profiles.getByRole('button').all()) {
      await expect(button).toBeInViewport({ratio: 1});
    }
  }
  await page.setViewportSize({width: 390, height: 844});

  await categories.getByRole('button', {name: 'Signatures', exact: true}).click();
  const signatures = page.getByRole('group', {name: 'Security categories'});
  await expect(categories.getByRole('group', {name: 'Security categories'})).toHaveCount(0);
  await signatures.getByRole('button', {name: 'STARTTLS signatures'}).click();
  await expect(page.getByRole('heading', {level: 1, name: 'STARTTLS signatures'})).toBeVisible();
  await expectNoWcagViolations(page);
});

test('keeps navigation groups open while the sidebar has vertical room', async ({page}) => {
  await page.setViewportSize({width: 1280, height: 1000});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');

  const network = page.getByRole('button', {name: 'Network', exact: true});
  const objects = page.getByRole('button', {name: 'Objects', exact: true});
  await network.click();
  await objects.click();

  await expect(network).toHaveAttribute('aria-expanded', 'true');
  await expect(objects).toHaveAttribute('aria-expanded', 'true');
  await expect(page.getByRole('group', {name: 'Network categories'})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Object categories', exact: true})).toBeVisible();
});

test('keeps the policy decision inside the mobile table', async ({page}) => {
  await page.setViewportSize({width: 360, height: 740});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const table = page.getByRole('group', {name: 'Policies'});
  const decision = table.getByText('accept', {exact: true});
  await expect(decision).toBeInViewport();
  const bounds = await table.boundingBox();
  const badge = await decision.boundingBox();
  expect(badge!.x + badge!.width).toBeLessThanOrEqual(bounds!.x + bounds!.width);
  await expect.poll(() => table.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
});

test('keeps session totals available if the connection table fails to load', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  let downloads = 0;
  await page.route('**/assets/session-view-*.js', route => {
    downloads++;
    return route.abort();
  });
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  const sessions = page.getByRole('button', {name: 'Sessions', exact: true});
  await expect(sessions).toBeVisible();
  expect(downloads).toBe(0);
  await sessions.click();
  const activity = page.getByRole('region', {name: 'Session activity'});
  await expect(activity.getByRole('alert')).toContainText('Could not load connections');
  await expect(activity.getByRole('table', {name: 'Session traffic by transport'})).toContainText('tls');
  await expect(activity.getByRole('button', {name: /Filter connections by/})).toHaveCount(0);
});

for (const [title, action] of [
  ['reveals the requested policy after a slow connection view download', 'wait'],
  ['respects a new focus and scroll position during a slow connection view download', 'focus'],
  ['respects manual scrolling during a slow connection view download', 'scroll'],
] as const) {
  test(title, async ({page}) => {
    await page.setViewportSize({width: 390, height: action === 'wait' ? 640 : 460});
    await mockSystemApi(page, {smithproxy: 'ready'}, true);
    let release!: () => void;
    const pending = new Promise<void>(resolve => { release = resolve; });
    await page.route('**/assets/session-view-*.js', async route => {
      await pending;
      await route.continue();
    });
    await page.goto('/');
    await page.getByRole('button', {name: 'Policy', exact: true}).click();
    await page.getByRole('button', {name: /^Policy 1 office/i}).click();
    const panel = page.getByRole('group', {name: 'Connection inventory'});
    const search = page.getByPlaceholder('Search configuration');
    const content = page.locator('.workspace .content');
    try {
      await page.getByRole('button', {name: 'Show observed connections'}).click();
      await expect(panel).toBeFocused();
      await expect(panel.getByRole('status')).toContainText('Loading connections');
      if (action === 'focus') await search.focus();
      if (action !== 'wait') {
        expect(await content.evaluate(node => node.scrollTop)).toBeGreaterThan(0);
        await content.evaluate(node => { node.scrollTop = 0; });
      }
    } finally {
      release();
    }
    const policy = panel.getByRole('combobox', {name: 'Filter sessions by exact policy'});
    await expect(policy).toHaveValue('Policy 1');
    if (action !== 'wait') {
      await expect(action === 'focus' ? search : panel).toBeFocused();
      expect(await content.evaluate(node => node.scrollTop)).toBe(0);
    } else {
      await expect(policy).toBeInViewport({ratio: 1});
      await expect(panel).toBeFocused();
    }
  });
}

test('identifies the requested policy before the first connection sample arrives', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', emptySessions: true};
  await mockSystemApi(page, state, true);
  let unavailable = true;
  await page.route('**/api/v1/sessions', route => unavailable ? route.fulfill({status: 503}) : route.fallback());
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  await page.getByRole('button', {name: 'Show observed connections'}).click();
  const missing = page.getByRole('region', {name: 'Observed connections'});
  await expect(missing.getByRole('heading')).toContainText('Policy 1');
  await expect(missing.getByRole('status')).toContainText('No successful sample');
  unavailable = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  const filter = page.getByRole('combobox', {name: 'Filter sessions by exact policy'});
  await expect(filter).toHaveValue('Policy 1');
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  await expect(table).toContainText('No active or recently closed sessions');
  state.emptySessions = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(table).toContainText('192.0.2.10');
  await expect(table.locator('tbody tr')).toHaveCount(1);
});

test('shows observed connections for the exact policy without carrying unrelated filters', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', dnsPolicy: 'Policy 10'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const search = page.getByRole('searchbox', {name: 'Filter observed sessions'});
  await search.fill('DNS');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await editor.getByRole('button', {name: 'Show observed connections'}).click();
  await expect(editor).toHaveCount(0);
  await expect(search).toHaveValue('');
  await expect(page.getByRole('combobox', {name: 'Filter sessions by exact policy'})).toHaveValue('Policy 1');
  const rows = page.getByRole('table', {name: 'Observed proxy sessions'}).locator('tbody tr');
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText('192.0.2.10');
  await expect(page.getByRole('group', {name: 'Connection inventory'})).toBeFocused();
});

test('avoids linking an inspected connection to an ambiguous policy name', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', secondPolicy: true, secondPolicyName: 'Policy 1'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  await table.getByRole('button', {name: /^Inspect session 192/}).click();
  await expect(table.getByRole('group', {name: 'Session details'})).toBeVisible();
  await expect(table.getByRole('button', {name: /^Open current policy/})).toHaveCount(0);
});

test('returns to the session table when a connection expires behind a policy editor', async ({page}) => {
  const state: MockState = {smithproxy: 'ready'};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const table = page.getByRole('table', {name: 'Observed proxy sessions', includeHidden: true});
  await table.getByRole('button', {name: /^Inspect session 192/}).click();
  await table.getByRole('button', {name: 'Open current policy Policy 1'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(editor).toBeVisible();

  state.emptySessions = true;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(table).toContainText('No active or recently closed sessions');
  await expect(editor).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(editor).toHaveCount(0);
  await expect(table).toBeFocused();
});

test('opens the current policy from an inspected connection and keeps its filters', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  const open = table.getByRole('button', {name: 'Open current policy Policy 1'});
  await table.getByRole('button', {name: /^Inspect session 192/}).click();
  await expect(open).toBeVisible();
  const filter = page.getByRole('combobox', {name: 'Filter sessions by exact policy'});
  await filter.selectOption('Policy 1');
  await page.setViewportSize({width: 390, height: 740});
  await open.click();
  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(editor).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(editor).toHaveCount(0);
  await expect(filter).toHaveValue('Policy 1');
  await expect(open).toBeFocused();
  await filter.selectOption('');
  await table.getByRole('button', {name: /^Inspect session .*2001/}).click();
  await expect(table.getByRole('group', {name: 'Session details'})).toBeVisible();
  await expect(table.getByRole('button', {name: /^Open current policy/})).toHaveCount(0);
});

test('filters observed sessions by exact policy across changing samples', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', dnsPolicy: 'Policy 10'};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const filters = page.getByRole('search', {name: 'Filter observed sessions'});
  const policy = filters.getByRole('combobox', {name: 'Filter sessions by exact policy'});
  const rows = page.getByRole('table', {name: 'Observed proxy sessions'}).locator('tbody tr');
  await filters.getByRole('searchbox').fill('Policy 1');
  await expect(rows).toHaveCount(2);
  await policy.selectOption('Policy 1');
  await expect(rows).toHaveCount(1);
  await expect(rows).toContainText('192.0.2.10');
  await policy.selectOption('Policy 10');
  await expect(rows).toContainText('2001:db8::11');
  state.dnsPolicy = 'Policy 2';
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(policy.locator('option')).toHaveText(['All policies', 'Policy 1', 'Policy 2', 'Policy 10']);
  await expect(policy).toHaveValue('Policy 10');
  state.dnsPolicy = 'Long policy '.repeat(10).trim();
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(policy.locator('option')).toContainText(['All policies', 'Long policy', 'Policy 1', 'Policy 10']);
  await expect(rows).toContainText('No sessions match');
  await expect(policy).toHaveValue('Policy 10');
  await page.setViewportSize({width: 320, height: 800});
  expect(await filters.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await filters.getByRole('button', {name: 'Clear filters'}).click();
  await expect(rows).toHaveCount(2);
  await expect(policy).toHaveValue('');
  await expect(policy.locator('option')).toHaveCount(3);

  await policy.focus();
  state.dnsPolicy = 'Policy 1';
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(policy).toHaveCount(0);
  await expect(filters.getByRole('combobox', {name: 'Filter sessions by transport'})).toBeFocused();
  await expect(rows).toHaveCount(2);
});

test('narrows observed connections from a transport summary without losing local filters', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  const transport = page.getByRole('combobox', {name: 'Filter sessions by transport'});
  const search = page.getByRole('searchbox', {name: 'Filter observed sessions'});
  await search.fill('DNS');
  await page.getByRole('button', {name: 'Filter connections by tls'}).click();
  await expect(transport).toBeFocused();
  await expect(transport).toHaveValue('tls');
  await expect(search).toHaveValue('DNS');
  await expect(table).toContainText('No sessions match');
  await search.fill('');
  await expect(table).toContainText('Policy 1');
  await expect(table).not.toContainText('DNS');
  for (const protocol of ['udp', 'tls']) {
    await transport.selectOption(protocol);
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table).toContainText(protocol === 'udp' ? 'DNS' : 'Policy 1');
    await page.getByRole('button', {name: 'Clear filters'}).click();
    await expect(search).not.toBeFocused();
    await expect(transport).toHaveValue('');
    await expect(table.locator('tbody tr')).toHaveCount(2);
  }
});

test('reports an isolated connection list outage in health and clears it on recovery', async ({page}) => {
  await page.setViewportSize({width: 844, height: 390});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  let unavailable = true;
  await page.route('**/api/v1/sessions', route => unavailable ? route.fulfill({status: 503}) : route.fallback());
  await page.goto('/');
  const health = page.getByRole('region', {name: 'Operational health matrix'});
  const connection = health.getByRole('row').filter({hasText: 'Observed connections'});
  await expect(connection).toContainText('Unavailable');
  await expect(health.getByRole('row').filter({hasText: 'Session activity'})).toContainText('Ready');
  await connection.getByRole('button').click();
  await expect(page.getByRole('table', {name: 'Session traffic by transport'})).toBeVisible();
  await expect(page.getByRole('table', {name: 'Observed proxy sessions'})).toHaveCount(0);

  const missing = page.getByRole('region', {name: 'Observed connections'});
  await expect(missing.getByRole('status')).toBeInViewport({ratio: 1});
  await expect(page.getByRole('group', {name: 'Connection inventory'})).toBeFocused();

  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  const diagnostics = page.getByRole('group', {name: 'Data collection diagnostics'});
  await expect(diagnostics).toContainText('5/6 current');
  await expect(diagnostics.locator('tbody tr').first()).toContainText('Observed connections');
  await expect(diagnostics.getByRole('row').filter({hasText: 'Observed connections'})).toContainText('Unavailable');
  unavailable = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(diagnostics).toContainText('6/6 current');
  await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
  await expect(health).toHaveCount(0);
});

test('labels stale transport rates independently of observed connections', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', staleActivity: true};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const summary = page.getByRole('table', {name: 'Session traffic by transport'});
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  const samples = page.getByRole('region', {name: 'Session activity'}).locator('time');
  await expect(page.getByText(/1 active in sample · 1 recently closed/)).toBeVisible();
  await expect(samples).toHaveCount(1);
  await expect(page.getByLabel('Observed connections status').locator('time')).toBeVisible();
  await expect(summary.getByRole('columnheader', {name: 'Last up'})).toBeVisible();
  await expect(summary.getByRole('columnheader', {name: 'Last down'})).toBeVisible();
  await expect(page.getByText('Last sample · 4 sessions', {exact: true})).toBeVisible();
  await expect(table.getByRole('button', {name: 'Rate', exact: true})).toBeVisible();
  state.staleActivity = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(summary.getByRole('columnheader', {name: 'Current up'})).toBeVisible();
  await expect(page.getByText('Last sample · 4 sessions', {exact: true})).toHaveCount(0);
  await expect(samples).toHaveCount(2);
  for (const sample of await samples.all()) {
    await expect(sample).toHaveAttribute('datetime', /^\d{4}-\d{2}-\d{2}T/);
    await expect(sample).toHaveText(/^\d{2}:\d{2}:\d{2}$/);
  }
});

test('keeps session details during an outage and forgets a removed connection', async ({page}) => {
  const state: MockState = {smithproxy: 'ready'};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const refresh = () => page.evaluate(() => window.dispatchEvent(new Event('online')));
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  const inspect = table.getByRole('button', {name: /^Inspect session 192/});
  const details = table.getByRole('group', {name: 'Session details'});
  await inspect.click();
  await expect(details).toContainText('Upload2.05 kB · 512 B/s');

  state.smithproxy = 'unreachable';
  await refresh();
  await expect(table.getByText('Last active', {exact: true})).toBeVisible();
  await expect(table).toContainText('Last seen');
  await expect(table.getByRole('button', {name: 'Last rate'})).toBeVisible();
  await expect(details).toContainText('Upload2.05 kB · Last rate 512 B/s');
  await expect(details).toContainText('Download1.02 kB · Last rate 256 B/s');

  const search = page.getByRole('searchbox', {name: 'Filter observed sessions'});
  await search.fill('missing.example');
  await expect(table).toContainText('No sessions matched the filters in the last successful sample.');
  await search.clear();

  state.smithproxy = 'ready';
  await refresh();
  await expect(details).toContainText('Download1.02 kB · 256 B/s');
  await table.getByRole('button', {name: /^Hide session 192/}).focus();
  state.emptySessions = true;
  await refresh();
  await expect(table.getByText('192.0.2.10:51342')).toHaveCount(0);
  await expect(table).toBeFocused();
  state.smithproxy = 'unreachable';
  await refresh();
  await expect(table).toContainText('The last successful sample contained no sessions.');
  state.smithproxy = 'ready';
  state.emptySessions = false;
  await refresh();
  await expect(inspect).toHaveAttribute('aria-expanded', 'false');
  await expect(table).toBeFocused();
});

test('keeps keyboard inspection on the same connection when refreshed totals reorder rows', async ({page}) => {
  const state: MockState = {smithproxy: 'ready'};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  await table.getByRole('button', {name: 'Transferred', exact: true}).click();
  const first = table.locator('tbody tr').first();
  await expect(first).toContainText('Policy 1');
  const inspect = table.getByRole('button', {name: /^Inspect session 192/});
  await inspect.focus();
  state.dnsBytes = 8192;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(first).toContainText('DNS');
  await expect(inspect).toBeFocused();
  await page.keyboard.press('Enter');
  const details = table.getByRole('group', {name: 'Session details'});
  await expect(details).toContainText('192.0.2.10');
  state.dnsBytes = 128;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(first).toContainText('Policy 1');
  await expect(table.getByRole('button', {name: /^Hide session 192/})).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(details).toHaveCount(0);
});

test('sorts session totals and keeps the inspected connection across reordering', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  const first = table.locator('tbody tr').first();
  const rate = table.getByRole('button', {name: 'Rate', exact: true});
  const bytes = table.getByRole('button', {name: 'Transferred', exact: true});
  await table.getByRole('button', {name: /^Inspect session 192/}).click();
  await rate.click();
  await expect(first).toContainText('Policy 1');
  await rate.click();
  await expect(first).toContainText('DNS');
  await expect(table.getByRole('group', {name: 'Session details'})).toContainText('192.0.2.10');
  await bytes.click();
  await expect(table.locator('th[aria-sort]')).toHaveAttribute('aria-sort', 'descending');
  await expect(first).toContainText('Policy 1');
  await bytes.click();
  await expect(first).toContainText('DNS');
  await bytes.click();
  await expect(table.locator('th[aria-sort]')).toHaveCount(0);
  await expect(first).toContainText('Policy 1');
});

test('keeps visible search text within the query limit across local lists', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const check = async (label: string, length = 128) => {
    const limit = 'a'.repeat(length);
    const field = page.getByRole('searchbox', {name: label});
    await field.fill(limit);
    await field.press('b');
    await expect(field).toHaveValue(limit);
    await field.press('Backspace');
    await field.press('c');
    await expect(field).toHaveValue(limit.slice(1) + 'c');
  };
  const click = (name: string) => page.getByRole('button', {name, exact: true}).click();
  await click('Policy');
  await check('Filter policy list');
  await click('Objects');
  await click('Address objects');
  await check('Filter object list');
  await click('Monitoring');
  await click('Sessions');
  await check('Filter observed sessions', 274);
});

test('clears local filters without leaving the selected category', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const click = (name: string) => page.getByRole('button', {name, exact: true}).click();
  const clear = page.getByRole('button', {name: 'Clear filters'});
  const reset = async (label: string, filter: string, value: string) => {
    const query = page.getByRole('searchbox', {name: label});
    const select = page.getByLabel(filter, {exact: true});
    await query.fill('missing-entry');
    await select.selectOption(value);
    await clear.press('Enter');
    await expect(query).toBeFocused();
    await expect(query).toHaveValue('');
    await expect(select).toHaveValue('all');
    await expect(clear).toHaveCount(0);
  };
  await click('Policy');
  await reset('Filter policy list', 'Filter policies by status', 'disabled');
  await click('Objects');
  await click('Address objects');
  await reset('Filter object list', 'Filter objects by usage', 'unused');
  await expect(page.getByRole('group', {name: 'Configuration object categories'})
    .getByRole('button', {name: /^Addresses \d+$/u})).toHaveAttribute('aria-pressed', 'true');
  await click('Monitoring');
  await click('Sessions');
  await reset('Filter observed sessions', 'Filter sessions by state', 'closed');
});

test.describe('touch reset', () => {
  test.use({hasTouch: true, viewport: {width: 390, height: 844}});

  test('clears a policy selection without focusing the search field', async ({page}) => {
    await mockSystemApi(page, {smithproxy: 'ready'}, true);
    await page.goto('/');
    await page.getByRole('button', {name: 'Policy', exact: true}).tap();
    const status = page.getByLabel('Filter policies by status', {exact: true});
    await status.selectOption('disabled');
    await page.getByRole('button', {name: 'Clear filters'}).tap();
    await expect(status).toHaveValue('all');
    const search = page.getByRole('searchbox', {name: 'Filter policy list'});
    await expect(search).toBeVisible();
    await expect(search).not.toBeFocused();
  });
});

test('opens the single policy surface without a placeholder submenu', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');

  const policy = page.getByRole('button', {name: 'Policy', exact: true});
  await policy.click();

  await expect(policy).toHaveAttribute('aria-current', 'page');
  await expect(policy).not.toHaveAttribute('aria-expanded');
  await expect(page.getByRole('group', {name: 'Policy categories'})).toHaveCount(0);
  await expect(page.getByRole('heading', {name: 'Policies', exact: true})).toBeVisible();
});

test('reveals the selected sidebar category on short landscape screens', async ({page}) => {
  await page.setViewportSize({width: 640, height: 360});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const nav = page.getByRole('navigation', {name: 'Primary navigation'});
  const logs = nav.getByRole('button', {name: 'Logs', exact: true});
  await logs.click();
  const group = nav.getByRole('group', {name: 'Log categories'});
  await expect(group.locator('[aria-current="page"]')).toBeInViewport({ratio: 1});
  await expect(group.getByRole('button', {name: 'Management audit'})).toBeInViewport({ratio: 1});
  await expect(logs).toBeInViewport({ratio: 1});

  await nav.getByRole('button', {name: 'System', exact: true}).click();
  const system = nav.getByRole('group', {name: 'System categories'});
  await expect(system.locator('[aria-current="page"]')).toBeInViewport({ratio: 1});
});

test('folds an older navigation group when the sidebar runs out of height', async ({page}) => {
  await page.setViewportSize({width: 1280, height: 520});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');

  const network = page.getByRole('button', {name: 'Network', exact: true});
  const objects = page.getByRole('button', {name: 'Objects', exact: true});
  await network.click();
  await objects.click();

  await expect(objects).toHaveAttribute('aria-expanded', 'true');
  await expect(network).toHaveAttribute('aria-expanded', 'false');
  await expect(page.getByRole('group', {name: 'Object categories', exact: true})).toBeVisible();
});

test('filters real and pending policies by text, status, and action', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', secondPolicy: true,
    initialDraftChanges: [{path: 'policy.[1].disabled', value: true}],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const policies = page.getByRole('group', {name: 'Policies'});
  await expect(policies.getByRole('button')).toHaveCount(2);
  await expect(page.getByText('Showing 2 of 2', {exact: true})).toBeVisible();

  const query = page.getByRole('searchbox', {name: 'Filter policy list'});
  await query.fill('Policy 2');
  await expect(policies.getByRole('button')).toHaveCount(1);
  await expect(policies).toContainText('Policy 2');
  await query.clear();

  await page.getByRole('combobox', {name: 'Filter policies by status'}).selectOption('disabled');
  await expect(policies.getByRole('button')).toHaveCount(1);
  await expect(policies).toContainText('Policy 2');
  await page.getByRole('combobox', {name: 'Filter policies by action'}).selectOption('accept');
  await expect(policies.getByText('No policies match the current filters.')).toBeVisible();
  await page.getByRole('combobox', {name: 'Filter policies by action'}).selectOption('reject');
  await expect(policies.getByRole('button')).toHaveCount(1);
  await expect(page.getByText('Showing 1 of 2', {exact: true})).toBeVisible();
});

test('stages real policy state changes in one workspace draft operation', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', secondPolicy: true, draftMutationBatches: [], draftReconcileRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const actions = page.getByRole('group', {name: 'Policy bulk actions'});
  await actions.getByRole('button', {name: 'Select visible'}).click();
  await expect(actions.getByText('2 selected')).toBeVisible();
  await actions.getByRole('button', {name: 'Disable selected'}).click();

  await expect(actions.getByText('2 policies disabled in the workspace draft.')).toBeVisible();
  await expect(page.getByRole('button', {name: 'Review draft · 2'})).toBeVisible();
  expect(state.draftMutationBatches).toEqual([[
    {path: 'policy.[0].disabled', value: true},
    {path: 'policy.[1].disabled', value: true},
  ]]);

  await actions.getByRole('button', {name: 'Select visible'}).click();
  await actions.getByRole('button', {name: 'Enable selected'}).click();
  await expect(actions.getByText('2 policies enabled in the workspace draft.')).toBeVisible();
  await expect(page.getByRole('button', {name: /Review draft/})).toHaveCount(0);
  expect(state.draftReconcileRequests).toEqual([{
    expectedVersion: 1,
    changes: [],
    removePaths: ['policy.[0].disabled', 'policy.[1].disabled'],
  }]);
});

test('requires a visible policy selection before staging bulk changes', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', secondPolicy: true, commitReady: true, structuralDraftsReady: true,
    structuralBatchMutationRequests: [], draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const actions = page.getByRole('group', {name: 'Policy bulk actions'});
  const click = (name: string) => actions.getByRole('button', {name, exact: true}).click();
  const query = page.getByRole('searchbox', {name: 'Filter policy list'});
  await click('Select visible');
  await click('Delete selected');
  await query.fill('Policy 1');
  await expect(actions).toContainText('2 selected · 1 hidden by filters');
  await expect(actions.getByRole('button', {name: /delete|disable|apply/i})).toHaveCount(0);
  await page.getByRole('button', {name: 'Clear filters'}).click();
  await expect(actions.getByRole('button', {name: 'Delete selected'})).toBeVisible();
  await expect(actions).not.toContainText('Confirm deletion');
  await query.fill('missing');
  await expect(actions).toContainText('2 hidden by filters');
  await expect(actions.getByRole('button', {name: 'Clear selection'})).toBeVisible();
  await query.fill('Policy 2');
  await click('Keep visible selection');
  await expect(actions).toContainText('1 selected');
  await click('Disable selected');
  await expect.poll(() => state.draftMutationBatches).toEqual([[{path: 'policy.[1].disabled', value: true}]]);
  expect(state.structuralBatchMutationRequests).toEqual([]);
});

test('marks selected live policies for deletion in one confirmed atomic batch', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', secondPolicy: true, commitReady: true, structuralDraftsReady: true,
    structuralBatchMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const actions = page.getByRole('group', {name: 'Policy bulk actions'});
  await actions.getByRole('button', {name: 'Select visible'}).click();
  await actions.getByRole('button', {name: 'Delete selected'}).click();

  expect(state.structuralBatchMutationRequests).toEqual([]);
  await expect(actions.getByText('Confirm deletion of 2 policies from the workspace draft.')).toBeVisible();
  const preview = actions.getByRole('list', {name: 'Items to delete'});
  await expect(preview.getByRole('listitem')).toHaveText(['#1 Policy 1', '#2 Policy 2']);
  await actions.getByRole('button', {name: 'Cancel deletion'}).click();
  await expect(preview).toHaveCount(0);
  expect(state.structuralBatchMutationRequests).toEqual([]);
  await actions.getByRole('button', {name: 'Delete selected'}).click();
  await actions.getByRole('button', {name: 'Confirm delete 2'}).click();

  await expect(actions.getByText('2 policies marked for deletion in the workspace draft.')).toBeVisible();
  await expect(actions.getByText('0 selected')).toBeVisible();
  await expect(page.getByRole('button', {name: 'Review draft · 2'})).toBeVisible();
  expect(state.structuralBatchMutationRequests).toHaveLength(1);
  const request = state.structuralBatchMutationRequests![0]!;
  expect(request).toMatchObject({expectedVersion: 0, csrf: '1'});
  expect(request.operations).toHaveLength(2);
  expect(request.operations[0]).toMatchObject({
    op: 'delete', collection: 'policy', entity_id: 'policy-0',
  });
  expect(request.operations[1]).toMatchObject({
    op: 'delete', collection: 'policy', entity_id: 'policy-1',
  });
  expect(request.operations.every(operation => typeof operation.local_id === 'string')).toBe(true);
});

test('blocks bulk policy deletion when a selected policy has a pending field edit', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', secondPolicy: true, commitReady: true, structuralDraftsReady: true,
    structuralBatchMutationRequests: [],
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const actions = page.getByRole('group', {name: 'Policy bulk actions'});
  await actions.getByRole('button', {name: 'Select visible'}).click();
  const remove = actions.getByRole('button', {name: 'Delete selected'});
  await expect(remove).toBeDisabled();
  await expect(remove).toHaveAttribute(
    'title', 'Remove pending field edits from selected policies before deleting them.',
  );
});

test('moves selected live policies last in one atomic batch while preserving their order', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', secondPolicy: true, commitReady: true, structuralDraftsReady: true,
    structuralBatchMutationRequests: [],
    initialStructuralOperations: [{
      op: 'create', local_id: 'pending-policy', client_id: 'pending-policy',
      collection: 'policy', position: {last: true},
      fields: {
        name: 'Pending policy', disabled: false, proto: 'tcp', src: ['office'], sport: [],
        dst: ['internet'], dport: [], features: [], action: 'accept', nat: 'auto', routing: '',
        tls_profile: '', ssh_profile: '', detection_profile: '', content_profile: '',
        alg_dns_profile: '', script_profile: '',
      },
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const actions = page.getByRole('group', {name: 'Policy bulk actions'});
  await actions.getByRole('button', {name: 'Select visible'}).click();
  await page.setViewportSize({width: 375, height: 812});
  const features = actions.getByRole('group', {name: 'Features', exact: true});
  const profiles = actions.getByRole('group', {name: 'Profiles', exact: true});
  await expect(features.getByRole('button', {name: 'Remove feature'})).toBeVisible();
  await expect(profiles.getByRole('button', {name: 'Apply profile'})).toBeVisible();
  expect(await actions.evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
  await page.setViewportSize({width: 1280, height: 720});
  await actions.getByRole('button', {name: 'Move to bottom'}).click();

  await expect(actions.getByText('2 policies moved last in the workspace draft.')).toBeVisible();
  await expect(page.getByRole('button', {name: 'Review draft · 3'})).toBeVisible();
  expect(state.structuralBatchMutationRequests).toHaveLength(1);
  const request = state.structuralBatchMutationRequests![0]!;
  expect(request).toMatchObject({expectedVersion: 1, csrf: '1'});
  expect(request.operations).toHaveLength(2);
  expect(request.operations[0]).toMatchObject({
    op: 'move', collection: 'policy', entity_id: 'policy-0', position: {last: true},
  });
  expect(request.operations[1]).toMatchObject({
    op: 'move', collection: 'policy', entity_id: 'policy-1', position: {last: true},
  });
  const rows = page.getByRole('group', {name: 'Policies'}).getByRole('button');
  await expect(rows.nth(0)).toContainText('Pending policy');
  await expect(rows.nth(1)).toContainText('Policy 1');
  await expect(rows.nth(2)).toContainText('Policy 2');
});

test('does not retain a bulk policy move when the selection is already at the edge', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', secondPolicy: true, commitReady: true, structuralDraftsReady: true,
    structuralBatchMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  await page.getByRole('checkbox', {name: 'Select policy Policy 1'}).check();
  const actions = page.getByRole('group', {name: 'Policy bulk actions'});
  await actions.getByRole('button', {name: 'Move to top'}).click();

  await expect(actions.getByText('Selected policies are already first.')).toBeVisible();
  await expect(actions.getByText('0 selected')).toBeVisible();
  expect(state.structuralBatchMutationRequests).toEqual([]);
});

test('excludes augment-owned policy fields from their bulk operation', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', secondPolicy: true, draftMutationBatches: [],
    valueOrigins: [{
      path: 'policy.[0].disabled', persistent_value: false, effective_value: true,
      layers: [{id: 'temporary-policy-state', priority: 100, value: true, active: true}],
      editable: false,
    }, {
      path: 'policy.[0].features', persistent_value: ['sinkhole'], effective_value: ['sinkhole', 'sink-all'],
      layers: [{
        id: 'temporary-policy-features', priority: 100, value: ['sinkhole', 'sink-all'], active: true,
      }],
      editable: false,
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  await expect(page.getByRole('checkbox', {name: 'Select policy Policy 1'})).toBeEnabled();
  await expect(page.getByRole('checkbox', {name: 'Select policy Policy 2'})).toBeEnabled();
  const actions = page.getByRole('group', {name: 'Policy bulk actions'});
  await actions.getByRole('button', {name: 'Select visible'}).click();
  await expect(actions.getByText('2 selected')).toBeVisible();
  await actions.getByRole('button', {name: 'Disable selected'}).click();
  await expect(actions.getByText('1 policy disabled in the workspace draft.')).toBeVisible();
  expect(state.draftMutationBatches).toEqual([[
    {path: 'policy.[1].disabled', value: true},
  ]]);

  await actions.getByRole('button', {name: 'Select visible'}).click();
  await actions.getByRole('button', {name: 'Add feature'}).click();
  await expect(actions.getByText('1 policy updated with feature statistics in the workspace draft.')).toBeVisible();
  expect(state.draftMutationBatches).toEqual([
    [{path: 'policy.[1].disabled', value: true}],
    [{path: 'policy.[1].features', value: ['statistics']}],
  ]);
});

test('stages a real action change for selected policies in one batch', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', secondPolicy: true, draftMutationBatches: []};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const actions = page.getByRole('group', {name: 'Policy bulk actions'});
  await actions.getByRole('button', {name: 'Select visible'}).click();
  await actions.getByRole('combobox', {name: 'Set selected policy action'}).selectOption('deny');
  await actions.getByRole('button', {name: 'Apply action'}).click();

  await expect(actions.getByText('2 policies changed to Deny in the workspace draft.')).toBeVisible();
  expect(state.draftMutationBatches).toEqual([[
    {path: 'policy.[0].action', value: 'deny'},
    {path: 'policy.[1].action', value: 'deny'},
  ]]);
});

test('updates policy NAT and feature lists without dropping legacy values or retaining no-op overrides', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', secondPolicy: true, draftMutationBatches: [], draftReconcileRequests: [],
    draftMutationVersions: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const actions = page.getByRole('group', {name: 'Policy bulk actions'});
  await actions.getByRole('button', {name: 'Select visible'}).click();
  await actions.getByRole('combobox', {name: 'Set selected policy NAT'}).selectOption('none');
  await actions.getByRole('button', {name: 'Apply NAT'}).click();
  await expect(actions.getByText('2 policies changed to NAT None in the workspace draft.')).toBeVisible();

  await actions.getByRole('button', {name: 'Select visible'}).click();
  await actions.getByRole('combobox', {name: 'Selected policy feature'}).selectOption('statistics');
  await expectNoWcagViolations(page);
  await actions.getByRole('button', {name: 'Add feature'}).click();
  await expect(actions.getByText(
    '2 policies updated with feature statistics in the workspace draft.',
  )).toBeVisible();

  expect(state.draftMutationVersions).toEqual([0, 1]);
  expect(state.draftMutationBatches).toEqual([
    [
      {path: 'policy.[0].nat', value: 'none'},
      {path: 'policy.[1].nat', value: 'none'},
    ],
    [
      {path: 'policy.[0].features', value: ['sinkhole', 'statistics']},
      {path: 'policy.[1].features', value: ['statistics']},
    ],
  ]);

  await actions.getByRole('button', {name: 'Select visible'}).click();
  await actions.getByRole('button', {name: 'Remove feature'}).click();
  await expect(actions.getByText(
    '2 policies updated without feature statistics in the workspace draft.',
  )).toBeVisible();
  expect(state.draftReconcileRequests).toEqual([{
    expectedVersion: 2,
    changes: [],
    removePaths: ['policy.[0].features', 'policy.[1].features'],
  }]);

  await actions.getByRole('button', {name: 'Select visible'}).click();
  await actions.getByRole('button', {name: 'Apply NAT'}).click();
  await expect(actions.getByText('Selected policies already use NAT None.')).toBeVisible();
  expect(state.draftMutationBatches).toHaveLength(3);
  expect(state.draftReconcileRequests).toHaveLength(1);
});

test('assigns live policies to a pending profile and restores mixed persistent references', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', secondPolicy: true, commitReady: true, structuralDraftsReady: true,
    draftMutationBatches: [], draftReconcileRequests: [],
    initialStructuralOperations: [{
      op: 'create', local_id: 'create-tls-future', collection: 'tls_profiles',
      client_id: 'tls-future', position: {last: true},
      fields: {name: 'future-tls', inspect: true},
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await expect(page.getByRole('button', {name: 'Review draft · 1'})).toBeVisible();
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const actions = page.getByRole('group', {name: 'Policy bulk actions'});
  await actions.getByRole('button', {name: 'Select visible'}).click();
  await actions.getByRole('combobox', {name: 'Selected policy profile', exact: true}).selectOption('future-tls');
  await expectNoWcagViolations(page);
  await actions.getByRole('button', {name: 'Apply profile'}).click();
  await expect(actions.getByText(
    '2 policies assigned TLS profile future-tls in the workspace draft.',
  )).toBeVisible();
  expect(state.draftMutationBatches).toEqual([[
    {path: 'policy.[0].tls_profile', value: 'future-tls'},
    {path: 'policy.[1].tls_profile', value: 'future-tls'},
  ]]);

  await actions.getByRole('button', {name: 'Select visible'}).click();
  await actions.getByRole('combobox', {name: 'Selected policy profile', exact: true}).selectOption('');
  await actions.getByRole('button', {name: 'Apply profile'}).click();
  expect(state.draftReconcileRequests).toEqual([{
    expectedVersion: 2,
    changes: [{path: 'policy.[0].tls_profile', value: ''}],
    removePaths: ['policy.[1].tls_profile'],
  }]);
});

test('keeps bulk policy mutations disabled until the workspace draft is loaded', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', secondPolicy: true, draftLoadDelayMs: 750}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  const selectVisible = page.getByRole('group', {name: 'Policy bulk actions'})
    .getByRole('button', {name: 'Select visible'});
  await expect(selectVisible).toBeDisabled();
  await expect(selectVisible).toBeEnabled();
});

test('marks visible unused primitive objects for deletion in one confirmed atomic batch', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', unusedPrimitives: true, commitReady: true, structuralDraftsReady: true,
    structuralBatchMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  const cleanup = page.getByRole('group', {name: 'Object cleanup actions'});
  await expect(cleanup.getByText('3 visible unused configuration objects deletable')).toBeVisible();
  await cleanup.getByRole('button', {name: 'Delete visible unused'}).click();

  expect(state.structuralBatchMutationRequests).toEqual([]);
  await expect(cleanup.getByText(
    'Confirm deletion of 3 visible unused objects from the workspace draft.',
  )).toBeVisible();
  const preview = cleanup.getByRole('list', {name: 'Items to delete'});
  await expect(preview.getByRole('listitem')).toHaveText([
    'Address unused-branch', 'Port unused-admin', 'Protocol unused-udp',
  ]);
  await cleanup.getByRole('button', {name: 'Cancel deletion'}).click();
  await expect(preview).toHaveCount(0);
  expect(state.structuralBatchMutationRequests).toEqual([]);
  await cleanup.getByRole('button', {name: 'Delete visible unused'}).click();
  await cleanup.getByRole('button', {name: 'Confirm delete 3'}).click();

  await expect(cleanup.getByText('3 objects marked for deletion in the workspace draft.')).toBeVisible();
  await expect(page.getByRole('button', {name: 'Review draft · 3'})).toBeVisible();
  expect(state.structuralBatchMutationRequests).toHaveLength(1);
  const request = state.structuralBatchMutationRequests![0]!;
  expect(request).toMatchObject({expectedVersion: 0, csrf: '1'});
  expect(request.operations).toHaveLength(3);
  expect(request.operations[0]).toMatchObject({
    op: 'delete', collection: 'address_objects', entity_id: 'address-2',
  });
  expect(request.operations[1]).toMatchObject({
    op: 'delete', collection: 'port_objects', entity_id: 'port-1',
  });
  expect(request.operations[2]).toMatchObject({
    op: 'delete', collection: 'proto_objects', entity_id: 'protocol-1',
  });

  await page.getByRole('button', {name: 'Review draft · 3'}).click();
  const changes = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(changes).toContainText('unused-branch (address-2)');
  await expect(changes).toContainText('unused-admin (port-1)');
  await expect(changes.getByRole('button', {name: 'Undo deletion of unused-admin (port-1)'}))
    .toHaveText('Undo deletion');
  await expect(changes).toContainText('unused-udp (protocol-1)');
});

test('excludes collapsed groups from cleanup with and without object filters', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', unusedPrimitives: true, commitReady: true, structuralDraftsReady: true,
    structuralBatchMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const cleanup = page.getByRole('group', {name: 'Object cleanup actions'});
  const addresses = page.locator('details.object-section > summary').filter({hasText: 'Address objects'});
  const remove = cleanup.getByRole('button', {name: 'Delete visible unused'});
  await remove.click();
  await addresses.click();
  await expect(cleanup).toContainText('2 visible unused configuration objects deletable');
  await expect(cleanup.getByRole('list')).toHaveCount(0);
  await addresses.click();
  await expect(remove).toBeEnabled();
  await page.getByRole('searchbox', {name: 'Filter object list'}).fill('unused');
  await addresses.click();
  await expect(cleanup).toContainText('2 visible unused configuration objects deletable');
  await remove.click();
  await expect(cleanup.getByRole('listitem')).toHaveText(['Port unused-admin', 'Protocol unused-udp']);
  await cleanup.getByRole('button', {name: 'Confirm delete 2'}).click();
  await expect.poll(() => state.structuralBatchMutationRequests?.length).toBe(1);
  expect(state.structuralBatchMutationRequests![0]!.operations).toMatchObject([
    {entity_id: 'port-1'}, {entity_id: 'protocol-1'},
  ]);
});

test('requires fresh object cleanup confirmation after the visible scope changes', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', unusedPrimitives: true, commitReady: true, structuralDraftsReady: true,
    structuralBatchMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  const cleanup = page.getByRole('group', {name: 'Object cleanup actions'});
  await cleanup.getByRole('button', {name: 'Delete visible unused'}).click();
  await expect(cleanup.getByRole('button', {name: 'Confirm delete 3'})).toBeVisible();
  await page.getByRole('group', {name: 'Configuration object categories'})
    .getByRole('button', {name: /^Addresses \d+$/u}).click();

  await expect(cleanup.getByText('1 visible unused configuration object deletable')).toBeVisible();
  await expect(cleanup.getByRole('button', {name: 'Delete visible unused'})).toBeVisible();
  expect(state.structuralBatchMutationRequests).toEqual([]);
  await cleanup.getByRole('button', {name: 'Delete visible unused'}).click();
  await expect(cleanup.getByRole('button', {name: 'Confirm delete 1'})).toBeVisible();
  expect(state.structuralBatchMutationRequests).toEqual([]);
});

test('includes an unused typed profile in atomic object cleanup', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', unusedProfile: true, commitReady: true, structuralDraftsReady: true,
    structuralBatchMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  const cleanup = page.getByRole('group', {name: 'Object cleanup actions'});
  await expect(cleanup.getByText('1 visible unused configuration object deletable')).toBeVisible();
  await cleanup.getByRole('button', {name: 'Delete visible unused'}).click();
  await cleanup.getByRole('button', {name: 'Confirm delete 1'}).click();

  await expect(cleanup.getByText('1 object marked for deletion in the workspace draft.')).toBeVisible();
  expect(state.structuralBatchMutationRequests).toHaveLength(1);
  expect(state.structuralBatchMutationRequests![0]).toMatchObject({
    expectedVersion: 0,
    operations: [{op: 'delete', collection: 'detection_profiles', entity_id: 'detection-1'}],
    csrf: '1',
  });
});

test('excludes profiles with redacted authentication references from object cleanup', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', unusedProfile: true, privateProfileReferences: 1,
    commitReady: true, structuralDraftsReady: true, structuralBatchMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  await expect(page.getByRole('group', {name: 'Profiles and routing'})).toContainText('unused-detection');
  await expect(page.getByRole('button', {name: 'Delete visible unused'})).toHaveCount(0);
  expect(state.structuralBatchMutationRequests).toEqual([]);
});

test('filters real configuration objects by value, kind, and effective usage', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', unusedProfile: true}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();

  const filters = page.getByRole('search', {name: 'Filter configuration objects'});
  await expect(filters.getByRole('status')).toHaveCount(0);
  await expect(page.getByRole('button', {name: 'All 16', exact: true})).toBeVisible();
  const query = page.getByRole('searchbox', {name: 'Filter object list'});
  await query.fill('example.test');
  await expect(page.getByRole('group', {name: 'Address objects'}).getByRole('button')).toHaveCount(1);
  await expect(page.getByRole('group', {name: 'Address objects'})).toContainText('internet');

  await query.clear();
  await page.getByRole('group', {name: 'Configuration object categories'})
    .getByRole('button', {name: /^Profiles \d+$/u}).click();
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  await expect(profiles.getByRole('button', {name: /inspect tls inspection on · PFS on · alerts unusual/i}))
    .toBeVisible();
  await expect(profiles.getByRole('button', {name: /capture content 2 rules · PCAP_SINGLE capture off · webhook on/i}))
    .toBeVisible();
  await query.fill('routing');
  await expect(profiles.getByRole('button')).toHaveCount(1);
  await expect(profiles).toContainText('main');
  await query.fill('pcap_single');
  await expect(profiles.getByRole('button')).toHaveCount(1);
  await expect(profiles).toContainText('capture');

  await query.clear();
  await page.getByRole('combobox', {name: 'Filter objects by usage'}).selectOption('unused');
  await expect(profiles.getByRole('button')).toHaveCount(1);
  await expect(profiles).toContainText('unused-detection');
  await expect(filters.getByRole('status')).toHaveText('1 match');

  await page.getByRole('group', {name: 'Configuration object categories'})
    .getByRole('button', {name: /^Ports \d+$/u}).click();
  await expect(page.getByText('No configuration objects match the current filters.')).toBeVisible();
  await page.getByRole('combobox', {name: 'Filter objects by usage'}).selectOption('used');
  await expect(page.getByRole('group', {name: 'Port objects'})).toContainText('https');

  const categories = page.getByRole('group', {name: 'Configuration object categories'});
  await categories.getByRole('button', {name: /^Trust and signatures \d+$/u}).click();
  const usage = page.getByRole('combobox', {name: 'Filter objects by usage'});
  await expect(usage).toHaveCount(0);
  await query.fill('missing-object');
  await expect(page.getByText('No configuration objects match the current filters.')).toBeVisible();
  await expect(page.getByRole('button', {name: 'New certificate authority'})).toBeVisible();
  await query.fill('http1');
  const trust = page.getByRole('group', {name: 'Trust and signatures'});
  await expect(trust.getByRole('button')).toHaveCount(1);
  await expect(trust).toContainText('http/request');
  await page.getByRole('button', {name: 'Clear filters'}).click();
  await categories.getByRole('button', {name: /^Ports \d+$/u}).click();
  await expect(usage).toHaveValue('used');
});

test('removes an open live editor when gateway configuration access is revoked', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', gatewayMode: 'gateway', gatewayAuthenticated: true,
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');

  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).toContainText('Config: Ready');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const policy = page.getByRole('button', {name: /Policy 1 office internet accept/i});
  await expect(policy).toBeVisible();
  await policy.click();
  await expect(page.getByRole('dialog', {name: 'Edit Policy 1'})).toBeVisible();

  state.gatewayAuthenticated = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(statusbar).toContainText('Configuration access: Rejected');
  await expect(statusbar).toContainText('Config: Unavailable');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(policy).toHaveCount(0);
  await expect(statusbar).not.toContainText('Draft: 0 changes');
});

test('clears draft state without discarding live config when draft capability is revoked', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    gatewayMode: 'gateway',
    gatewayAuthenticated: true,
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');

  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).toContainText('Config: Ready');
  await expect(statusbar).toContainText('Draft: 1 change');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const pendingPolicy = page.getByRole('button', {name: /Policy 1 office internet reject/i});
  await pendingPolicy.click();
  await expect(page.getByRole('dialog', {name: 'Edit Policy 1'})).toBeVisible();

  state.disabledConfigurationFeatures = ['drafts', 'draft_preflight'];
  await page.evaluate(() => window.dispatchEvent(new Event('online')));

  await expect(statusbar).toContainText('Config: Ready');
  await expect(statusbar).not.toContainText('Draft: 0 changes');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByRole('button', {name: /Policy 1 office internet accept/i})).toBeVisible();
});

test('rejects management capabilities that contradict the gateway session', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    gatewayMode: 'gateway',
    gatewayAuthenticated: false,
    forceManagementCapabilities: true,
  };
  const protectedRequests: string[] = [];
  page.on('request', request => {
    const path = new URL(request.url()).pathname;
    if (path === '/api/v1/status' || path === '/api/v1/events' ||
        path === '/api/v1/metrics/summary') {
      protectedRequests.push(path);
    }
  });
  await mockSystemApi(page, state, true);
  await page.goto('/');

  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).toContainText('Management: Offline');
  await expect(statusbar).toContainText('Configuration access: Rejected');
  await expect(statusbar).toContainText('Events: Unavailable');
  expect(protectedRequests).toEqual([]);
});

test('rejects an incoherent privileged capability graph before protected requests', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    gatewayMode: 'gateway',
    gatewayAuthenticated: true,
    inconsistentPrivilegedCapabilities: true,
  };
  const protectedRequests: string[] = [];
  page.on('request', request => {
    const path = new URL(request.url()).pathname;
    if (path.includes('/api/v1/') &&
        !path.endsWith('/capabilities') && !path.endsWith('/auth/session')) {
      protectedRequests.push(path);
    }
  });
  await mockSystemApi(page, state, true);
  await page.goto('/');

  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).toContainText('Management: Offline');
  await expect(statusbar).toContainText('Config: Unavailable');
  await expect(statusbar).toContainText('Events: Unavailable');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('group', {name: 'System categories'})
    .getByRole('button', {name: 'Operations'}).click();
  await page.getByRole('heading', {name: 'Management diagnostics'}).click();
  const capabilityCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Capability bootstrap'}),
  });
  await expect(capabilityCard).toContainText('Unavailable');
  await expect(capabilityCard).toContainText('Enabled surfaces0 / 15');
  await expect(capabilityCard).toContainText('Inconsistent privileged capabilities.');
  expect(protectedRequests).toEqual([]);
});

test('polls only monitoring surfaces advertised for the current session', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    disabledMonitoringFeatures: ['events', 'alerts', 'audit', 'interface_monitoring'],
  };
  const requests: string[] = [];
  page.on('request', request => requests.push(new URL(request.url()).pathname));
  await mockSystemApi(page, state);
  await page.goto('/');

  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).toContainText('Smithproxy: Ready');
  await expect(statusbar).toContainText('Alerts: Unavailable');
  await expect(statusbar).toContainText('Events: Unavailable');
  expect(requests).toContain('/api/v1/status');
  expect(requests).toContain('/api/v1/metrics/summary');
  expect(requests).not.toContain('/api/v1/events');
  expect(requests).not.toContain('/api/v1/events/recent');
  expect(requests).not.toContain('/api/v1/alerts');
  expect(requests).not.toContain('/api/v1/audit/recent');
  expect(requests).not.toContain('/api/v1/network/interfaces/summary');

  await expect(page.getByRole('region', {name: 'Operational health matrix'})).toHaveCount(0);

  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('group', {name: 'System categories'})
    .getByRole('button', {name: 'Operations'}).click();
  await page.getByRole('heading', {name: 'Management diagnostics'}).click();
  const eventTransport = page.getByRole('region', {name: 'Operational event delivery'});
  await expect(eventTransport).toContainText('Unavailable');
  await expect(eventTransport.getByText('Recent history', {exact: true}).locator('..'))
    .toContainText('Unavailable');

  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('group', {name: 'Network categories'})
    .getByRole('button', {name: 'Interfaces'}).click();
  await expect(page.getByRole('region', {name: 'Network interfaces'}))
    .toContainText('does not provide interface monitoring');
});

test('does not present initialized monitoring counters as live zeroes', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    disabledMonitoringFeatures: [
      'metrics', 'session_activity', 'tls_monitoring', 'neighbor_monitoring', 'interface_monitoring',
    ],
  });
  await page.goto('/');

  const runtime = page.getByRole('region', {name: 'Runtime metrics summary'});
  await expect(runtime).toContainText('Unavailable');
  await expect(runtime).toContainText('does not provide runtime traffic metrics');
  await expect(runtime.getByRole('article')).toHaveCount(0);

  await page.getByRole('button', {name: 'Network', exact: true}).click();
  const neighborhood = page.getByRole('region', {name: 'Neighborhood activity'});
  await expect(neighborhood).toContainText('does not provide neighborhood monitoring');
  await expect(neighborhood.getByRole('article')).toHaveCount(0);
  await expect(page.getByRole('region', {name: 'Listener workload'})).toHaveCount(0);
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  const interfaces = page.getByRole('region', {name: 'Network interfaces'});
  await expect(interfaces).toContainText('does not provide interface monitoring');
  await expect(interfaces.getByRole('article')).toHaveCount(0);

  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await expect(page.getByRole('group', {name: 'Data collection diagnostics'})).toHaveCount(0);
  await page.getByRole('button', {name: 'Traffic', exact: true}).click();
  await expect(page.getByRole('region', {name: 'Runtime history'})).toHaveCount(0);
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  await expect(page.getByRole('region', {name: 'Session activity'}))
    .toContainText('does not provide session monitoring');
  await page.getByRole('button', {name: 'TLS cache', exact: true}).click();
  await expect(page.getByRole('region', {name: 'TLS interception cache'}))
    .toContainText('does not provide TLS cache monitoring');
});

test('loads independent monitoring surfaces concurrently', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'});
  const endpoints = [
    '/api/v1/metrics/summary',
    '/api/v1/sessions/activity',
    '/api/v1/sessions',
    '/api/v1/tls/cache/summary',
    '/api/v1/network/neighbors/summary',
    '/api/v1/network/interfaces/summary',
    '/api/v1/events/recent',
    '/api/v1/alerts',
  ];
  const pending = new Set(endpoints);
  let release: () => void = () => undefined;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  for (const endpoint of endpoints) {
    await page.route(`**${endpoint}`, async route => {
      pending.delete(endpoint);
      if (pending.size === 0) release();
      await barrier;
      await route.fallback();
    });
  }

  await page.goto('/');
  await expect(page.getByRole('region', {name: 'Runtime metrics summary'})).toContainText('19');
  await expect(page.getByRole('region', {name: 'Active operational alerts'})).toHaveCount(0);
  expect(pending.size).toBe(0);

  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  const collectionDiagnostics = page.getByRole('group', {name: 'Data collection diagnostics'});
  await expect(collectionDiagnostics).toContainText('6/6 current');
  const collectorHealth = page.getByRole('table', {name: 'Data freshness'});
  await expect(collectorHealth).not.toBeVisible();
  await collectionDiagnostics.locator('summary').click();
  await expect(collectorHealth.getByRole('row')).toHaveCount(7);
  await expect(collectorHealth.getByRole('row').filter({hasText: 'Runtime metrics'}))
    .toContainText('Ready');
  await expect(collectorHealth.getByRole('row').filter({hasText: 'Runtime metrics'}))
    .toContainText('Fresh');
  await expect(collectorHealth.getByRole('row').filter({hasText: 'Network interfaces'}))
    .toContainText('Fresh');

  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Operations', exact: true}).click();
  await page.getByRole('heading', {name: 'Management diagnostics'}).click();
  const eventTransport = page.getByRole('region', {name: 'Operational event delivery'});
  await expect(eventTransport).toContainText('Live');
  await expect(eventTransport).toContainText('Recent history');
  await expect(eventTransport.getByRole('article').filter({hasText: 'Last update'}))
    .not.toContainText('Never');
});

test('distinguishes the first traffic sample from zero measured sessions', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'});
  const metrics = {
    state: 'starting', detail: 'Waiting for first sample', checked_at_unix_ms: Date.now(),
    last_success_at_unix_ms: null as number | null,
    totals: {workers: 0, sessions_total: 0, sessions_active: 0, bytes_up: 0, bytes_down: 0},
    listeners: [], history: [],
  };
  await page.route('**/api/v1/metrics/summary', route => route.fulfill({json: metrics}));
  await page.goto('/');
  const summary = page.getByRole('region', {name: 'Runtime metrics summary'});
  await expect(summary).toContainText('Waiting for the first sample');
  await expect(summary.locator('.metric-value')).toHaveCount(0);
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await expect(page.getByRole('region', {name: 'Listener workload'})).toHaveCount(0);
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Traffic', exact: true}).click();
  await expect(summary).toContainText('Waiting for the first sample');
  await expect(page.getByRole('table', {name: 'Traffic by listener'})).toHaveCount(0);

  metrics.state = 'ready';
  metrics.last_success_at_unix_ms = metrics.checked_at_unix_ms = Date.now();
  await page.reload();
  await expect(summary).toContainText('Fresh data');
  await expect(summary.locator('.metric-value').first()).toHaveText('0');
});

test('labels retained traffic before showing counters on mobile', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {smithproxy: 'ready', collectorLastSuccessAgeMs: 200_000});
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Traffic', exact: true}).click();
  const summary = page.getByRole('region', {name: 'Runtime metrics summary'});
  await expect(summary.getByRole('status')).toBeInViewport({ratio: 1});
  await expect(summary).not.toContainText('Top listener');
  await expect(summary).toContainText('At last successful sample');
  const table = page.getByRole('table', {name: 'Traffic by listener'});
  await table.evaluate(node => node.scrollIntoView({block: 'end'}));
  await expect(table.locator('th[aria-sort]')).toHaveCount(0);
  await expect(table.getByRole('cell', {name: 'tls'})).toBeInViewport({ratio: 1});
  expect(await table.evaluate(node => node.scrollHeight <= node.parentElement!.clientHeight)).toBe(true);
  await expect(table.getByRole('cell', {name: 'tcp'})).toBeVisible();
  expect(await table.evaluate(node => node.scrollWidth <= node.parentElement!.clientWidth)).toBe(true);
});

test('keeps network listener state and byte totals readable on phones and tablets', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {smithproxy: 'ready', collectorLastSuccessAgeMs: 200_000});
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  const workload = page.getByRole('table', {name: 'Runtime listener workload'});
  await expect(workload.getByRole('columnheader', {name: /Active sessions/})).toHaveAttribute('aria-sort', 'descending');
  for (const width of [390, 768, 1024]) {
    await page.setViewportSize({width, height: 844});
    await workload.evaluate(node => node.scrollIntoView({block: 'center'}));
    const tls = workload.getByRole('row').filter({hasText: 'tls'});
    await expect(tls.getByText('Last known')).toBeInViewport({ratio: 0.99});
    await expect(tls.getByText('512 B')).toBeInViewport({ratio: 0.99});
    await expect(tls.getByText('256 B')).toBeInViewport({ratio: 0.99});
    expect(await workload.evaluate(node => node.scrollWidth <= node.parentElement!.clientWidth)).toBe(true);
  }
});

test('opens each delayed data source from mobile collection diagnostics', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {smithproxy: 'ready', collectorLastSuccessAgeMs: 200_000});
  await page.goto('/');
  const table = page.getByRole('table', {name: 'Data freshness'});
  const destinations = [
    ['Runtime metrics', 'Runtime metrics summary'],
    ['Session activity', 'Session activity'],
    ['Observed connections', 'Session activity'],
    ['TLS cache', 'TLS interception cache'],
    ['Network neighbors', 'Neighborhood activity'],
    ['Network interfaces', 'Network interfaces'],
  ] as const;
  for (const [source, destination] of destinations) {
    await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
    const link = table.getByRole('button', {name: `Open ${source} details`});
    await expect(link).toBeVisible();
    const row = table.getByRole('row').filter({hasText: source});
    await row.evaluate(element => element.scrollIntoView({block: 'center'}));
    await expect(row.getByRole('cell').last()).toBeInViewport({ratio: 0.99});
    await expect(row.getByText('Ready', {exact: true})).toBeVisible();
    await expect(row).toContainText('Stale');
    expect(await table.evaluate(node => node.scrollWidth <= node.parentElement!.clientWidth)).toBe(true);
    await link.click();
    await expect(page.getByRole('region', {name: destination, exact: true})).toBeVisible();
    if (source === 'Observed connections') {
      await expect(page.getByRole('group', {name: 'Connection inventory'})).toBeFocused();
      await expect(page.getByRole('heading', {name: 'Observed connections'})).toBeInViewport({ratio: 1});
    } else {
      await expect(page.locator('.workspace .content')).toBeFocused();
    }
  }
});

test('marks delayed aggregate collectors and retained values as stale', async ({page}) => {
  const now = Date.now();
  await mockSystemApi(page, {
    smithproxy: 'ready',
    now,
    collectorLastSuccessAgeMs: 200_000,
  });
  await page.goto('/');

  const runtime = page.getByRole('region', {name: 'Runtime metrics summary'});
  await expect(runtime).toContainText('Stale data');
  await expect(runtime).toContainText('values are not current');
  await expect(runtime).not.toContainText('Current listener metrics');

  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'TLS cache', exact: true}).click();
  const cache = page.getByRole('region', {name: 'TLS interception cache'});
  await expect(cache).toContainText('Stale data');
  await expect(cache.locator('time')).toHaveCount(0);
  await expect(cache).toContainText(/values are not current.*Cached certificates.*42/s);

  await page.getByRole('button', {name: 'Network', exact: true}).click();
  const neighborhood = page.getByRole('region', {name: 'Neighborhood activity'});
  await expect(neighborhood).toContainText(/Stale data.*values are not current.*active on sample day/s);
  await expect(neighborhood.getByLabel('Endpoint activity')).toContainText('7 days ending on sample day');
  await expect(page.getByRole('region', {name: 'Listener workload'}).getByText('Last known')).toHaveCount(2);
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  await expect(page.getByRole('region', {name: 'Network interfaces'})).toContainText('Stale data');

  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const sessionActivity = page.getByRole('region', {name: 'Session activity'});
  await expect(sessionActivity).toContainText('Stale data');
  await expect(sessionActivity.getByLabel('Observed connections status')).toContainText('Stale data');
  await expect(sessionActivity.locator('.metrics-message')).toHaveCount(2);
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  const collectionDiagnostics = page.getByRole('group', {name: 'Data collection diagnostics'});
  await expect(collectionDiagnostics).toContainText('0/6 current');
  const collectorHealth = page.getByRole('table', {name: 'Data freshness'});
  await expect(collectorHealth).toBeVisible();
  await expect(collectorHealth.getByRole('row').filter({hasText: 'Stale'})).toHaveCount(6);
  await expect(collectorHealth.getByRole('row').filter({hasText: 'Runtime metrics'}))
    .toContainText('Current listener metrics');
});

test('keeps event details open when the live snapshot follows recent history', async ({page}) => {
  const state: MockState = {smithproxy: 'ready'};
  await mockSystemApi(page, state);
  let release!: () => void;
  const delayed = new Promise<void>(resolve => { release = resolve; });
  await page.route('**/api/v1/events', async route => {
    await delayed;
    await route.fallback();
  });
  const events = page.getByRole('list', {name: 'Operational events'});
  const ready = events.getByRole('listitem').filter({hasText: 'Smithproxy management connection is available'});
  try {
    await page.goto('/', {waitUntil: 'domcontentloaded'});
    await page.getByRole('button', {name: 'Logs', exact: true}).click();
    await ready.getByText('Technical details').click();
    await expect(ready.getByText('control-plane.ready')).toBeVisible();
    state.jobFailure = true;
  } finally {
    release();
  }
  await expect(events.getByText('Configuration refresh did not converge')).toBeVisible();
  await expect(ready.getByText('control-plane.ready')).toBeVisible();
  await expect(ready.getByText('gui-core')).toBeVisible();
});

test('diagnoses an invalid event stream and recovers only after an explicit retry', async ({page}) => {
  const state: MockState = {smithproxy: 'ready', invalidEventStream: true};
  await mockSystemApi(page, state);
  await page.goto('/');

  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).toContainText('Events: Invalid');
  await statusbar.getByRole('button', {name: /Events: Invalid/}).click();
  const transport = page.getByRole('region', {name: 'Operational event delivery'});
  await expect(transport).toBeFocused();
  await expect(transport).toBeInViewport();
  await expect(transport).toContainText('Invalid');
  await expect(transport.getByRole('article').filter({hasText: 'Last update'}))
    .toContainText('Never');
  await expect(transport.getByRole('button', {name: 'Reconnect'})).toBeVisible();
  await expect(page.getByText('private upstream event text')).toHaveCount(0);

  const streamRequestsAfterFailure = state.eventStreamRequests ?? 0;
  const sessionRequestsBeforeRefresh = state.authSessionRequests ?? 0;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect.poll(() => state.authSessionRequests ?? 0).toBeGreaterThan(sessionRequestsBeforeRefresh);
  expect(state.eventStreamRequests).toBe(streamRequestsAfterFailure);
  await expect(statusbar).toContainText('Events: Invalid');

  state.invalidEventStream = false;
  await transport.getByRole('button', {name: 'Reconnect'}).click();
  await expect(statusbar).not.toContainText('Events: Live');
  await expect.poll(() => state.eventStreamRequests ?? 0).toBeGreaterThanOrEqual(2);
  await expect(transport.getByRole('article').filter({hasText: 'Last update'}))
    .not.toContainText('Never');
});

test('surfaces active backend work in the status bar and System view', async ({page}) => {
  const now = Date.now();
  await mockSystemApi(page, {
    smithproxy: 'ready',
    now,
    backendJobs: [{
      id: 'job-01234567-89ab-4def-8123-456789abcdef', type: 'config-refresh',
      state: 'running', phase: 'waiting-for-revision', progress_percent: 75,
      cancelable: false, created_at_unix_ms: now - 5_000, updated_at_unix_ms: now - 1_000,
      deadline_at_unix_ms: now + 25_000, owner: null, result: null,
    }],
  });
  await page.goto('/');

  const jobsStatus = page.locator('.statusbar button').filter({hasText: 'Operations: 1 active'});
  await expect(jobsStatus).toHaveCount(1);
  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  for (const width of [320, 390, 640, 1280]) {
    await page.setViewportSize({width, height: 800});
    await expect(jobsStatus).toBeInViewport({ratio: 1});
    await expect(statusbar.getByText('Config: Unavailable')).toBeInViewport({ratio: 1});
    await expect.poll(() => statusbar.evaluate(bar => bar.scrollWidth <= bar.clientWidth)).toBe(true);
  }
  await jobsStatus.click();
  const jobsCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Background operations'}),
  });
  await expect(jobsCard).toContainText('Configuration refresh');
  await expect(jobsCard).toContainText('Confirming new revision');
  await expect(jobsCard).toContainText('75%');
  await expect(jobsCard).not.toContainText('waiting-for-revision');
  await expect(jobsCard.locator('.job-row')).not.toHaveAttribute('title');
  await expect(jobsCard).not.toContainText('sha256:');
});

test('retires stale operation counts and restores live progress after recovery', async ({page}) => {
  const now = Date.now();
  await mockSystemApi(page, {smithproxy: 'ready', now, backendJobs: [{
    id: 'job-01234567-89ab-4def-8123-456789abcdef', type: 'config-refresh',
    state: 'running', phase: 'refreshing', progress_percent: 50, cancelable: false,
    created_at_unix_ms: now - 1000, updated_at_unix_ms: now, deadline_at_unix_ms: now + 30000,
    owner: null, result: null,
  }]});
  let unavailable = false;
  await page.route('**/api/v1/jobs', route => unavailable ? route.fulfill({status: 503}) : route.fallback());
  await page.goto('/');
  const active = page.getByRole('button', {name: /Operations: 1 active/});
  await active.click();
  const badge = page.locator('.system-nav-item .nav-badge');
  const progress = page.getByRole('progressbar', {name: 'Configuration refresh'});
  await expect(badge).toHaveText('1');
  await expect(progress).toBeVisible();

  const refresh = () => page.evaluate(() => window.dispatchEvent(new Event('online')));
  unavailable = true;
  await refresh();
  await expect(page.getByRole('button', {name: /Operations: Unavailable/})).toBeVisible();
  await expect(badge).toHaveCount(0);
  await expect(progress).toHaveCount(0);
  await expect(page.getByText('Last seen at 50%')).toBeVisible();

  unavailable = false;
  await refresh();
  await expect(active).toBeVisible();
  await expect(badge).toHaveText('1');
  await expect(progress).toBeVisible();
  await expect(page.getByText('Last seen at 50%')).toHaveCount(0);
});

test('keeps older failures visible ahead of completed work in Operations', async ({page}) => {
  const now = Date.now();
  const backendJobs = Array.from({length: 8}, (_, index) => ({
    id: `job-01234567-89ab-4def-8123-456789abcde${index}`, type: 'config-refresh',
    state: index ? 'succeeded' : 'failed', phase: index ? 'synchronized' : 'timed-out',
    progress_percent: 100, cancelable: false, owner: null,
    created_at_unix_ms: now - 60_000 + index * 1000, updated_at_unix_ms: now - 30_000 + index * 1000,
    deadline_at_unix_ms: now - 30_000 + index * 1000,
    result: index ? 'Configuration snapshot synchronized' : 'Configuration refresh deadline exceeded',
  }));
  await mockSystemApi(page, {smithproxy: 'ready', now, backendJobs});
  await page.goto('/');
  await page.getByRole('button', {name: /Operations: 1 failed/}).click();
  const rows = page.locator('.job-row:visible');
  await expect(rows).toHaveCount(5);
  await expect(rows.first()).toContainText('Configuration refresh deadline exceeded');
  await expect(rows.first().locator('time')).toHaveAttribute('datetime', new Date(now - 30_000).toISOString());
  await expect(page.getByRole('progressbar')).toHaveCount(0);
  await page.getByText('More successful operations (3)').click();
  await expect(rows).toHaveCount(8);
  for (const width of [320, 390, 768, 1280]) {
    await page.setViewportSize({width, height: 800});
    await expect.poll(() => rows.evaluateAll(items => items.every(row =>
      row.scrollWidth <= row.clientWidth && row.getBoundingClientRect().right <= window.innerWidth,
    ))).toBe(true);
  }
  await expectNoWcagViolations(page);
});

test('distinguishes unsupported operation history from a successful empty read', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', disabledMonitoringFeatures: ['jobs']});
  await page.goto('/');
  await page.getByRole('button', {name: /Operations: Unavailable/}).click();
  await expect(page.getByText('Operation history is unavailable.')).toBeVisible();
  await expect(page.getByText('No recent operations.')).toHaveCount(0);
});

test('rejects unreviewed backend job text before rendering it', async ({page}) => {
  const now = Date.now();
  await mockSystemApi(page, {
    smithproxy: 'ready',
    now,
    backendJobs: [{
      id: 'job-01234567-89ab-4def-8123-456789abcdef', type: 'config-refresh',
      state: 'failed', phase: 'timed-out', progress_percent: 100,
      cancelable: false, created_at_unix_ms: now - 30_000, updated_at_unix_ms: now,
      deadline_at_unix_ms: now, owner: null, result: 'private upstream failure',
    }],
  });
  await page.goto('/');

  await expect(page.locator('.statusbar')).toContainText('Operations: Unavailable', {timeout: 10_000});
  await page.getByRole('button', {name: /Operations: Unavailable/}).click();
  await expect(page.getByText('Inconsistent backend job state.')).toBeVisible();
  await expect(page.getByText('No recent operations.')).toHaveCount(0);
  await expect(page.getByText('private upstream failure')).toHaveCount(0);
});

test('filters structured job failures without exposing job identifiers', async ({page}) => {
  const now = Date.now();
  await mockSystemApi(page, {
    smithproxy: 'ready',
    now,
    jobFailure: true,
    backendJobs: [{
      id: 'job-01234567-89ab-4def-8123-456789abcdef', type: 'config-refresh',
      state: 'failed', phase: 'timed-out', progress_percent: 100,
      cancelable: false, created_at_unix_ms: now - 30_000, updated_at_unix_ms: now,
      deadline_at_unix_ms: now, owner: null,
      result: 'Configuration refresh deadline exceeded',
    }],
  });
  await page.goto('/');
  await expect(page.getByRole('region', {name: 'Active operational alerts'}))
    .toContainText('Configuration refresh did not converge');
  await expect(page.locator('.statusbar')).toContainText('Operations: 1 failed');
  await expect(page.locator('.system-nav-item .nav-badge')).toHaveText('1');
  await page.getByRole('button', {name: 'Open details for Configuration refresh did not converge'}).click();
  await expect(page.getByRole('heading', {level: 2, name: 'Operations', exact: true})).toBeVisible();

  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  const events = page.getByRole('list', {name: 'Operational events'});
  await expect(events.getByText('Configuration refresh did not converge')).toBeVisible();
  await page.getByRole('button', {name: 'Connectivity · 1'}).click();
  await expect(events.getByText('Smithproxy management connection is available')).toBeVisible();
  await expect(events.getByText('Configuration refresh did not converge')).toBeHidden();
  await page.getByRole('button', {name: 'Background work · 1'}).click();
  await expect(events.getByText('Configuration refresh did not converge')).toBeVisible();
  await expect(events.getByText('Smithproxy management connection is available')).toBeHidden();
  await expect(page.getByText('job-01234567-89ab-4def-8123-456789abcdef')).toHaveCount(0);
  await expect(page.getByText('sha256:', {exact: false})).toHaveCount(0);
});

for (const status of [200, 503]) {
  test(`keeps live events when an earlier history request returns HTTP ${status} late`, async ({page}) => {
    await mockSystemApi(page, {smithproxy: 'ready', jobFailure: true});
    let startStream!: () => void;
    let finishHistory!: () => void;
    const reading = new Promise<void>(resolve => { startStream = resolve; });
    const held = new Promise<void>(resolve => { finishHistory = resolve; });
    await page.route('**/api/v1/events', async route => {
      await reading;
      await route.fallback();
    });
    await page.route('**/api/v1/events/recent', async route => {
      startStream();
      await held;
      if (status === 503) {
        await route.fulfill({status});
        return;
      }
      await route.fulfill({json: {source: 'gui-core', smithproxy_events_available: false, events: []}});
    });

    await page.goto('/', {waitUntil: 'domcontentloaded'});
    const click = (name: string) => page.getByRole('button', {name, exact: true}).click();
    const logs = page.locator('.logs-content');
    const message = 'Configuration refresh did not converge';
    try {
      await click('Logs');
      await expect(logs).toContainText(message);
      await logs.getByRole('searchbox').fill('config-refresh.failed');
    } finally {
      finishHistory();
    }

    // Audit results appear after the same monitoring batch has settled.
    await click('Management audit');
    await expect(logs).toContainText('Draft change recorded');
    await click('Operational events');
    await expect(logs).toContainText(message);
    await expect(logs).not.toContainText('Unavailable');
    await expect(logs.getByRole('searchbox')).toHaveValue('config-refresh.failed');
    await expect(logs.getByText('config-refresh.failed', {exact: true})).toBeVisible();
  });
}

test('combines operational severity with search and category counts', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', jobFailure: true}, true);
  await page.goto('/');
  const click = (name: string) => page.getByRole('button', {name, exact: true}).click();
  await click('Logs');
  const logs = page.locator('.logs-content');
  const severity = logs.getByRole('combobox', {name: 'Severity'});
  const search = logs.getByRole('searchbox');
  await severity.selectOption('attention');
  await expect(logs.getByRole('listitem')).toHaveCount(1);
  await expect(logs).toContainText('Configuration refresh did not converge');
  await expect(logs).toContainText('Connectivity · 0');
  await click('Background work · 1');
  await search.fill('refresh');
  await click('Management audit');
  await click('Operational events');
  await expect(severity).toHaveValue('attention');
  await expect(search).toHaveValue('refresh');
  const code = logs.getByText('config-refresh.failed', {exact: true});
  for (const width of [1280, 900, 768, 640, 360]) {
    await page.setViewportSize({width, height: 740});
    await expect.poll(() => logs.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
    await expect(code).toBeInViewport({ratio: 1});
    await expect.poll(() => code.evaluate(el => el.getClientRects().length)).toBe(1);
  }
  await severity.selectOption('error');
  await expect(logs).toContainText('No events match');
  await expect(logs).toContainText('Background work · 0');
  await severity.selectOption('warning');
  await expect(logs.getByRole('listitem')).toHaveCount(1);
  await page.getByRole('button', {name: 'Clear filters'}).press('Enter');
  await expect(search).toBeFocused();
  await expect(severity).toHaveValue('all');
  await expect(search).toHaveValue('');
  await expect(logs.getByRole('listitem')).toHaveCount(2);
});

test('filters logs by technical code, request ID, path and outcome independently', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', jobFailure: true}, true);
  await page.goto('/');
  const click = (name: string) => page.getByRole('button', {name, exact: true}).click();
  await click('Logs');
  const search = page.getByRole('searchbox', {name: /Message, code/});
  await search.fill('CONTROL-PLANE.READY');
  const events = page.getByRole('list', {name: 'Operational events'});
  await expect(events.getByRole('listitem')).toHaveCount(1);
  await expect(events).toContainText('management connection is available');
  await expect(events.getByText('control-plane.ready')).toBeVisible();
  await events.getByText('Technical details').click();
  await expect(events.getByText('control-plane.ready')).toBeHidden();
  await expect(page.getByRole('button', {name: 'All · 1', exact: true})).toBeVisible();
  await click('Background work · 0');
  await expect(page.getByText('No events match the current filters.')).toBeVisible();
  await click('Connectivity · 1');
  await expect(events.getByRole('listitem')).toHaveCount(1);
  await click('Clear filters');
  await expect(page.getByRole('button', {name: 'All · 2', exact: true})).toHaveAttribute('aria-pressed', 'true');
  await expect(events.getByRole('listitem')).toHaveCount(2);
  await search.fill('warning');
  await click('Management audit');
  const audit = page.getByRole('list', {name: 'Management audit'});
  const request = page.getByRole('searchbox', {name: /Request ID/});
  await expect(request).toHaveValue('');
  for (const value of ['ABC123-7', 'policy.[0]', 'draft.upsert', 'Draft change recorded']) {
    await request.fill(value);
    await expect(audit).toContainText('Draft change recorded');
  }
  await expect(audit.getByText('abc123-7')).toBeHidden();
  await request.fill('ABC123-7');
  await expect(audit.getByText('abc123-7')).toBeVisible();
  await request.fill('draft.upsert');
  await expect(audit.getByText('config.draft.upsert')).toBeVisible();
  await request.fill('unknown-request');
  await expect(audit).toHaveCount(0);
  await request.fill('abc123-7');
  await page.getByRole('combobox', {name: 'Outcome', exact: true}).selectOption('conflict');
  await expect(page.getByText('No audit records match the current filters.')).toBeVisible();
  await page.getByRole('button', {name: 'Clear filters'}).press('Enter');
  await expect(request).toBeFocused();
  await expect(audit).toBeVisible();
  await click('Operational events');
  await expect(search).toHaveValue('warning');
});

test('keeps a dated timestamp visible on every mobile log row', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'});
  await page.goto('/');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();

  for (const listName of ['Operational events', 'Management audit']) {
    await page.setViewportSize({width: 1280, height: 800});
    await page.getByRole('button', {name: listName, exact: true}).click();
    await page.setViewportSize({width: 360, height: 740});
    const rows = page.getByRole('list', {name: listName}).getByRole('listitem');
    await expect(rows).not.toHaveCount(0);
    for (let index = 0; index < await rows.count(); index += 1) {
      const timestamp = rows.nth(index).locator('time');
      await expect(timestamp).toBeVisible();
      await expect(timestamp).not.toHaveText('');
      await expect(timestamp).toHaveAttribute(
        'datetime', /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u,
      );
    }
  }
});

test('loads startup resources directly from the status bar and reuses them on menu navigation', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', unsavedConfig: true}, true);
  let reads = 0;
  await page.route('**/api/v1/config/archive', route => {
    reads += 1;
    return route.fulfill({json: {
      state: 'ready', content_hash: `sha256:${'3'.repeat(64)}`,
      resources: [{path: 'templates/notice.html', size: 32, executable: false}],
    }});
  });
  await page.route('**/api/v1/config/archive/validate', route => route.fulfill({json: {
    state: 'valid', content_hash: `sha256:${'4'.repeat(64)}`, archive_size: 128, payload_size: 64,
    format_version: 1, entries: [{path: 'templates/restored.html', size: 64, executable: false}],
  }}));
  await page.goto('/');
  const unsaved = page.getByRole('button', {name: '● Running config: Unsaved'});
  await expect(unsaved).toBeVisible();
  expect(reads).toBe(0);
  await unsaved.click();
  const download = page.getByRole('link', {name: 'Download templates/notice.html'});
  await expect(download).toBeVisible();
  await page.getByRole('button', {name: 'Operations', exact: true}).click();
  await page.getByRole('button', {name: 'Startup & backups', exact: true}).click();
  await expect(download).toBeVisible();
  await expect(page.getByText('Read only. Saving startup configuration is unavailable.', {exact: false})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Use path templates/notice.html'})).toHaveCount(0);
  await expect(page.getByRole('button', {name: 'Remove templates/notice.html'})).toHaveCount(0);
  await expect(page.getByText('Add or replace resource')).toHaveCount(0);
  await page.getByLabel('Select backup to validate').setInputFiles({
    name: 'startup.cftar', mimeType: 'application/x-tar', buffer: Buffer.alloc(128, 42),
  });
  await expect(page.getByText('Restore unavailable. Saving startup configuration is unavailable.', {exact: false})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Restore validated archive'})).toHaveCount(0);
  await page.getByRole('button', {name: 'Clear selection'}).click();
  expect(reads).toBe(1);
});

test('keeps an unsaved running configuration visible on mobile', async ({page}) => {
  await page.setViewportSize({width: 360, height: 740});
  await mockSystemApi(page, {smithproxy: 'ready', unsavedConfig: true}, true);
  const archiveHash = `sha256:${'3'.repeat(64)}`;
  await page.route('**/api/v1/config/archive', route => route.fulfill({json: {
    state: 'ready', content_hash: archiveHash, resources: [],
  }}));
  await page.goto('/');

  const unsaved = page.getByRole('button', {name: '● Running config: Unsaved'});
  await expect(unsaved).toBeVisible();
  await expect(page.locator('.statusbar')).not.toContainText('Running config: unsaved');
  await expect(page.getByRole('region', {name: 'Configuration workspace'})).toHaveCount(0);
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Operations', exact: true}).click();
  await expect(page.getByRole('heading', {level: 2, name: 'Operations'})).toBeVisible();
  await unsaved.click();

  await expect(page.getByRole('heading', {level: 2, name: 'Startup configuration & backups'})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Startup & backups'})).toHaveAttribute('aria-current', 'page');
  const card = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Running configuration'}),
  });
  await expect(card).toContainText('Unsaved');
  await expect(card).toContainText('Unsaved changes will be lost on restart.');
  await expect(card).toContainText('Saving the running configuration is currently unavailable.');
  await card.locator('summary').filter({hasText: 'Running revision'}).click();
  await expect(card.locator('code:visible')).toHaveText(`sha256:${'2'.repeat(64)}`);
  await expect.poll(() => card.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  await expect(page.getByText('No managed resources are stored', {exact: false})).toBeVisible();
  await expect(card).not.toContainText(archiveHash);
  await expect(card.getByTitle(`sha256:${'2'.repeat(64)}`)).toHaveText('sha256:22222222…');
  await expect(card.getByTitle(`sha256:${'1'.repeat(64)}`)).toHaveText('sha256:11111111…');

  await page.route('**/api/v1/config/snapshot', route => route.fulfill({status: 503}));
  await page.getByRole('button', {name: 'Refresh configuration'}).click();
  await expect(card).toContainText('The last snapshot had unsaved changes.');
  await expect(card.locator('.runtime-state')).toContainText('Cached');
  await expect(card.locator('code:visible')).toHaveText(`sha256:${'2'.repeat(64)}`);
  await expect.poll(() => card.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
});

test('surfaces unmapped configuration sections without exposing their values', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', unmappedConfigSections: ['future_access_policy'],
    unmappedConfigPaths: ['settings.future_control'],
  }, true);
  await page.goto('/');

  const coverage = page.getByRole('button', {name: 'Configuration coverage: 2 unsupported'});
  await expect(coverage).toBeVisible();
  await coverage.click();
  await expect(page.getByRole('button', {name: 'Startup & backups', exact: true}))
    .toHaveAttribute('aria-current', 'page');

  const warning = page.getByRole('article', {name: 'Some configuration is not supported'});
  await expect(warning.getByRole('alert')).toBeVisible();
  await expect(warning.getByRole('searchbox')).toHaveCount(0);
  await expect(warning).toBeVisible();
  const running = page.getByRole('article').filter({has: page.getByRole('heading', {name: 'Running configuration'})});
  await expect(running).toContainText('Saved');
  await expect(running).not.toContainText('Unavailable');
  await expect(running.locator('details')).toHaveCount(0);
  await expect(warning).toBeFocused();
  await expect(warning).toBeInViewport();
  await expect(warning).toContainText('future_access_policy');
  await expect(warning).toContainText('settings.future_control');
  await expect(warning.getByText('Section', {exact: true})).toBeVisible();
  await expect(warning.getByText('Field', {exact: true})).toBeVisible();
});

test('filters configuration coverage without hiding results on status reentry', async ({page}) => {
  await page.setViewportSize({width: 320, height: 800});
  await mockSystemApi(page, {
    smithproxy: 'ready', unmappedConfigSections: ['future_access_policy'],
    unmappedConfigPaths: Array.from({length: 36}, (_, i) => `settings.forwarding.future_parameter_${i}`),
  }, true);
  await page.goto('/');
  const coverage = page.getByRole('button', {name: 'Configuration coverage: 37 unsupported'});
  await coverage.click();
  const card = page.getByRole('article', {name: 'Some configuration is not supported'});
  const list = card.getByRole('region', {name: 'Unmapped configuration settings'});
  await expect(list.locator('code')).toHaveCount(25);
  await card.getByRole('button', {name: 'Next'}).click();
  await expect(list.locator('code')).toHaveCount(12);
  await expect(list).toContainText('future_parameter_35');
  const filter = card.getByRole('searchbox', {name: 'Filter by path'});
  await filter.fill('ACCESS');
  await expect(list.locator('code')).toHaveText('future_access_policy');
  await expect(card.getByRole('button', {name: 'Next'})).toHaveCount(0);
  await filter.fill('missing');
  await expect(card.getByText('No settings match this path.')).toBeVisible();
  await coverage.click();
  await expect(filter).toHaveValue('');
  await expect(list.locator('code')).toHaveCount(25);
  await expect.poll(() => card.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
});

test('keeps mobile draft and startup actions visible without overflowing the topbar', async ({page}) => {
  await page.setViewportSize({width: 360, height: 740});
  await mockSystemApi(page, {
    smithproxy: 'ready', unsavedConfig: true, configSaveReady: true,
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  }, true);
  await page.goto('/');

  const topbar = page.locator('.topbar');
  await expect(topbar.getByRole('button', {name: /Review draft · 1/u})).toBeVisible();
  await expect(topbar.getByRole('button', {name: 'Save startup'})).toBeVisible();
  await expect(topbar.getByText('Running configuration unsaved', {exact: false})).toBeHidden();
  await expect(topbar.getByText('1 draft change', {exact: true})).toBeHidden();
  await expect.poll(() => topbar.evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
});

test('persists the exact running revision with one explicit save action', async ({page}) => {
  const runningRevision = `sha256:${'2'.repeat(64)}`;
  const state: MockState = {
    smithproxy: 'ready', configSaveReady: true, unsavedConfig: true,
    configRevision: runningRevision, savedConfigRevision: `sha256:${'1'.repeat(64)}`,
    configSaveRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: '● Running config: Unsaved'}).click();
  const running = page.getByRole('article').filter({has: page.getByRole('heading', {name: 'Running configuration'})});
  await expect(running).toContainText('Use Save startup');
  await expect(running.locator('details')).toHaveCount(2);
  await page.getByRole('button', {name: 'Save startup'}).click();
  await expect(page.locator('.topbar')).not.toContainText('No draft changes');
  await expect(page.getByText('Running configuration saved')).toBeVisible();
  await expect(running.locator('details')).toHaveCount(1);
  await running.getByText('Running and saved revision').click();
  await expect(running.locator('code:visible')).toHaveText(runningRevision);
  expect(state.configSaveRequests).toEqual([{
    expectedRevision: runningRevision, csrf: '1',
  }]);
});

test('reloads the running revision after a concurrent startup save conflict', async ({page}) => {
  const initialRevision = `sha256:${'2'.repeat(64)}`;
  const currentRevision = `sha256:${'3'.repeat(64)}`;
  let saveRequests = 0;
  const state: MockState = {
    smithproxy: 'ready', configSaveReady: true, unsavedConfig: true,
    configRevision: initialRevision, savedConfigRevision: `sha256:${'1'.repeat(64)}`,
  };
  await mockSystemApi(page, state, true);
  await page.route('**/api/v1/config/save', async route => {
    saveRequests += 1;
    expect(route.request().postDataJSON()).toEqual({expected_revision: initialRevision});
    state.configRevision = currentRevision;
    state.savedConfigRevision = `sha256:${'1'.repeat(64)}`;
    await route.fulfill({status: 409, json: {error: {code: 'revision_conflict'}}});
  });

  await page.goto('/');
  const configFetchesBeforeSave = state.configFetches ?? 0;
  await page.getByRole('button', {name: 'Save startup'}).click();
  const details = page.getByRole('button', {name: /Startup save: Review details/});
  await expect(details).toHaveAttribute('title', /Running configuration changed concurrently/u);
  await expect.poll(() => state.configFetches ?? 0).toBeGreaterThan(configFetchesBeforeSave);
  await page.setViewportSize({width: 320, height: 740});
  await expect(details).toBeInViewport({ratio: 1});
  await details.click();
  expect(saveRequests).toBe(1);
  const running = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Running configuration'}),
  });
  await expect(running.getByRole('alert')).toContainText(
    'Current state was reloaded; review it before saving startup configuration',
  );
  await expect(running.getByTitle(currentRevision)).toHaveText('sha256:33333333…');
  state.savedConfigRevision = currentRevision;
  state.unsavedConfig = false;
  await page.getByRole('button', {name: 'Refresh configuration', exact: true}).click();
  await expect(details).toHaveCount(0);
  await expect(running.getByRole('alert')).toHaveCount(0);
  expect(saveRequests).toBe(1);
});

test('loads startup tools once and ignores late arrivals on another system page', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  let downloads = 0;
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  await page.route('**/assets/startup-configuration-*.js', async route => {
    downloads++;
    await pending;
    await route.continue();
  });
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  expect(downloads).toBe(0);
  await button('System').click();
  try {
    await expect(page.getByText('Loading startup tools…')).toBeVisible();
    await expect(page.getByRole('heading', {name: 'Running configuration'})).toBeVisible();
    await button('Operations').click();
  } finally {
    release();
  }
  await expect(page.getByRole('heading', {level: 2, name: 'Operations'})).toBeVisible();
  await expect(page.locator('#backup-picker')).toHaveCount(0);
  await button('Startup & backups').click();
  await expect(page.getByRole('heading', {name: 'Configuration backups'})).toBeVisible();
  await button('Operations').click();
  await expect(page.locator('#backup-picker')).toHaveCount(0);
  await button('Startup & backups').click();
  await expect(page.getByRole('heading', {name: 'Configuration backups'})).toBeVisible();
  expect(downloads).toBe(1);
});

test('keeps unsaved state and coverage available when startup tools fail', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', unsavedConfig: true, unmappedConfigSections: ['future_access_policy'],
  }, true);
  await page.route('**/assets/startup-configuration-*.js', route => route.abort());
  await page.goto('/');
  await page.getByRole('button', {name: /Configuration coverage:/}).click();
  await expect(page.getByText('Could not load startup tools.', {exact: false})).toBeVisible();
  await expect(page.getByText('Unsaved changes will be lost on restart.', {exact: false})).toBeVisible();
  await expect(page.getByRole('article', {name: 'Some configuration is not supported'})).toBeFocused();
  await page.getByRole('button', {name: 'GUI service', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Startup settings'})).toBeVisible();
  await expect(page.getByText('Could not load startup tools.', {exact: false})).toHaveCount(0);
});

test('loads management editors once and only on their own pages', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  let downloads = 0;
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  await page.route('**/assets/management-views-*.js', async route => {
    downloads++;
    await pending;
    await route.continue();
  });
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await page.goto('/');
  await button('System').click();
  await expect(page.getByRole('heading', {name: 'Configuration backups'})).toBeVisible();
  expect(downloads).toBe(0);
  await button('GUI service').click();
  try {
    await expect(page.getByText('Loading management tools…')).toBeVisible();
    await expect.poll(() => downloads).toBe(1);
    await button('Administrators').click();
    await expect(page.getByText('Loading management tools…')).toBeVisible();
  } finally {
    release();
  }
  await expect(page.getByRole('heading', {name: 'Configured accounts'})).toBeVisible();
  await button('GUI service').click();
  await expect(page.getByRole('heading', {name: 'Startup settings'})).toBeVisible();
  expect(downloads).toBe(1);
  await button('Administrators').click();
  await expect(page.getByRole('heading', {name: 'Configured accounts'})).toBeVisible();
  expect(downloads).toBe(1);
});

test('keeps startup backups usable when management tools fail to load', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.route('**/assets/management-views-*.js', route => route.abort());
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await page.goto('/');
  await button('System').click();
  await button('GUI service').click();
  const failure = page.getByText('Could not load management tools.', {exact: false});
  await expect(failure).toBeVisible();
  await button('Startup & backups').click();
  await expect(failure).toHaveCount(0);
  await expect(page.getByRole('heading', {name: 'Configuration backups'})).toBeVisible();
});

test('retries missing archive metadata from GUI service after a failed read', async ({page}) => {
  const revision = 'sha256:' + '2'.repeat(64);
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  let available = false;
  let reads = 0;
  await page.route('**/api/v1/config/archive', route => {
    reads += 1;
    return route.fulfill(available
      ? {json: {state: 'ready', content_hash: revision, resources: []}}
      : {status: 503, json: {error: 'Unavailable'}});
  });
  await page.route('**/api/v1/config/gui', route => route.fulfill({json: {
    state: 'absent', restart_required: false,
  }}));
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'GUI service', exact: true}).click();
  const gui = page.locator('[data-system-section="gui-service"]');
  const configure = gui.getByRole('button', {name: 'Configure GUI service'});
  await expect(configure).toBeDisabled();
  await expect(gui.getByRole('alert')).toContainText('Startup archive unavailable');
  const failedReads = reads;
  available = true;
  await gui.getByRole('button', {name: 'Refresh'}).click();
  await expect(configure).toBeEnabled();
  await expect(gui.getByRole('alert')).toHaveCount(0);
  expect(reads).toBe(failedReads + 1);
});

test('distinguishes an unavailable GUI service configuration from an absent file', async ({page}) => {
  const revision = 'sha256:' + '2'.repeat(64);
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  await page.route('**/api/v1/config/archive', route => route.fulfill({json: {
    state: 'ready', content_hash: revision, resources: [],
  }}));
  let available = false;
  await page.route('**/api/v1/config/gui', route => route.fulfill(available
    ? {json: {state: 'absent', restart_required: false}}
    : {status: 503, json: {error: 'Unavailable'}}));
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'GUI service', exact: true}).click();
  const gui = page.locator('[data-system-section="gui-service"]');
  await expect(gui.getByRole('alert')).toBeVisible();
  await expect(gui.locator('header')).toContainText('Unavailable');
  await expect(gui.getByRole('button', {name: 'Configure GUI service'})).toHaveCount(0);
  await expect(gui).not.toContainText('Running listener');

  available = true;
  await gui.getByRole('button', {name: 'Refresh'}).click();
  await expect(gui.locator('header')).toContainText('Not configured');
  await expect(gui.getByRole('alert')).toHaveCount(0);
  await expect(gui.getByRole('button', {name: 'Configure GUI service'})).toBeEnabled();
  await expect(gui.locator('dl, details')).toHaveCount(0);

  await gui.getByRole('button', {name: 'Configure GUI service'}).click();
  await expect(gui.getByRole('button', {name: 'Create GUI startup settings'})).toBeEnabled();
  expect(await unloadPrevented(page)).toBe(false);
  await gui.getByLabel('Backend port').fill('19099');
  expect(await unloadPrevented(page)).toBe(true);
  await gui.getByRole('button', {name: 'Cancel'}).click();

  await page.route('**/api/v1/config/gui', route => route.fulfill({json: {
    state: 'absent', restart_required: true,
    active_backend: {bind_address: '127.0.0.1', port: 18082, base_path: '/gui'},
  }}));
  await gui.getByRole('button', {name: 'Refresh'}).click();
  await expect(gui).toContainText('Removal pending restart');
  await expect(gui).toContainText('127.0.0.1:18082/gui');
  await expect(gui).not.toContainText('Not reported');
  await expect(gui.locator('details')).toHaveCount(0);
});

test('searches backup and managed file pages independently', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  const files = (prefix: string) => Array.from({length: 52}, (_, index) => ({
    path: `templates/${prefix}-${index}.html`, size: 1024, executable: false,
  }));
  await page.route('**/api/v1/config/archive', route => route.fulfill({json: {
    state: 'ready', content_hash: revision, resources: files('notice'),
  }}));
  await page.route('**/api/v1/config/archive/validate', route => route.fulfill({json: {
    state: 'valid', content_hash: revision, archive_size: 65536, payload_size: 53248,
    format_version: 1, entries: files('backup'),
  }}));
  await page.setViewportSize({width: 320, height: 800});
  await page.goto('/');
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await button('System').click();
  await button('Startup & backups').click();
  const live = page.getByRole('group', {name: 'Managed startup resources'});
  const selected = page.getByRole('group', {name: 'Selected backup contents'});
  const search = live.getByRole('searchbox');
  await expect(live.getByRole('link')).toHaveCount(25);
  await live.getByRole('button', {name: 'Next'}).click();
  await expect(live.getByRole('status')).toContainText('26–50 of 52');
  await button('Remove templates/notice-25.html').click();
  await search.fill('NOTICE-51');
  await expect(button('Confirm removal of templates/notice-25.html')).toHaveCount(0);
  await expect(live.getByRole('link')).toHaveCount(1);
  await expect(live).toContainText('templates/notice-51.html');
  await page.getByLabel('Select backup to validate').setInputFiles({
    name: 'startup.cftar', mimeType: 'application/x-tar', buffer: Buffer.alloc(128),
  });
  await selected.getByRole('searchbox').fill('backup-49');
  await expect(selected).toContainText('templates/backup-49.html');
  await expect(page.getByRole('checkbox', {name: /Restore includes all 52 entries/})).not.toBeChecked();
  await expect(selected.getByRole('link')).toHaveCount(0);
  await expect(search).toHaveValue('NOTICE-51');
  await search.fill('absent');
  await expect(live).toContainText('No files match this path.');
  await page.getByText('Add or replace resource', {exact: true}).click();
  await page.getByLabel('Managed resource path').fill('templates/notice-0.html');
  await expect(button('Replace resource')).toBeVisible();
  await button('Clear selection').click();
  await expect(selected).toHaveCount(0);
  await expect(search).toHaveValue('absent');
  await search.fill('');
  await expect(live.getByRole('status')).toContainText('1–25 of 52');
});

test('limits startup resource removal to the reviewed file and inventory', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  const updated = `sha256:${'b'.repeat(64)}`;
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  const target = 'templates/maintenance.html';
  const other = 'templates/notice.html';
  let hash = revision;
  let removed = false;
  const attempts: string[] = [];
  await page.route('**/api/v1/config/archive', route => route.fulfill({json: {
    state: 'ready', content_hash: hash,
    resources: (removed ? [other] : [target, other]).map(path => ({path, size: 15, executable: false})),
  }}));
  await page.route('**/api/v1/config/archive/resource/delete?*', route => {
    const request = route.request();
    expect(request.headers()['x-smithproxy-archive-sha256']).toBe(updated);
    attempts.push(new URL(request.url()).searchParams.get('path')!);
    if (attempts.length === 1) return route.fulfill({status: 503, json: {error: 'Unavailable'}});
    removed = true;
    return route.fulfill({json: {state: 'written', restart_required: true, content_hash: revision}});
  });
  await page.setViewportSize({width: 320, height: 800});
  await page.goto('/');
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await button('System').click();
  await button('Startup & backups').click();
  const remove = button('Remove ' + target);
  const confirm = button('Confirm removal of ' + target);
  await remove.click();
  await expect(confirm).toBeVisible();
  await expect(button('Cancel removal of ' + target)).toBeFocused();
  await expect(remove).toBeDisabled();
  await button('Cancel removal of ' + target).press('Enter');
  await expect(remove).toBeFocused();
  await expect(confirm).toHaveCount(0);
  await remove.click();
  await button('Remove ' + other).click();
  await expect(confirm).toHaveCount(0);
  await button('GUI service').click();
  await button('Startup & backups').click();
  await expect(button('Remove ' + other)).toBeEnabled();
  await remove.click();
  await button('Refresh resources').click();
  await expect(page.getByText(/Resource list refreshed. Removal canceled/)).toBeVisible();
  await expect(confirm).toHaveCount(0);
  await remove.click();
  await expect(page.getByText(/Removal canceled/)).toHaveCount(0);
  hash = updated;
  await button('Refresh resources').click();
  await expect(remove).toBeEnabled();
  await expect(confirm).toHaveCount(0);
  await expect(page.getByText(/Startup archive changed. Removal canceled/)).toBeVisible();
  expect(attempts).toEqual([]);
  await remove.click();
  await confirm.click();
  await expect(page.getByRole('alert').filter({hasText: '503'})).toBeVisible();
  await expect(confirm).toHaveCount(0);
  await remove.click();
  await confirm.click();
  await expect(page.getByText(target + ' removed from the startup archive.')).toBeVisible();
  await expect(remove).toHaveCount(0);
  await expect(button('Remove ' + other)).toBeEnabled();
  expect(attempts).toEqual([target, target]);
});

test('writes the selected startup resource and clears the file only after success', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  const target = 'templates/maintenance.html';
  const writes: string[] = [];
  await page.route('**/api/v1/config/archive', route => route.fulfill({json: {
    state: 'ready', content_hash: revision,
    resources: [{path: target, size: 15, executable: false}],
  }}));
  await page.route('**/api/v1/config/archive/resource/write?*', route => {
    const request = route.request();
    expect(new URL(request.url()).searchParams.get('path')).toBe(target);
    expect(request.headers()['x-smithproxy-executable']).toBe('false');
    writes.push(request.postDataBuffer()!.toString());
    if (writes.length === 1) return route.fulfill({status: 503, json: {error: 'Unavailable'}});
    return route.fulfill({json: {state: 'written', restart_required: true, content_hash: revision}});
  });
  await page.setViewportSize({width: 390, height: 800});
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Startup & backups'}).click();
  const card = page.getByRole('article').filter({has: page.getByRole('heading', {name: 'Managed resources'})});
  await card.getByText('Add or replace resource', {exact: true}).click();
  await expect(card).toContainText('Managed paths are gui.cfg or begin with pki/, templates/, or commands/.');
  await expect(card).not.toContainText('messages/');
  await expect(card).not.toContainText('ssh/');
  await expect(card.getByLabel('Managed resource path')).toHaveAttribute('maxlength', '1024');
  const path = card.getByLabel('Managed resource path');
  const picker = card.getByLabel('Managed resource file');
  const file = (name: string) => ({name, mimeType: 'text/html', buffer: Buffer.from(name)});
  await picker.setInputFiles(file('first.html'));
  await path.fill('other/notice.html');
  await expect(path).toHaveAttribute('aria-invalid', 'true');
  await expect(card.getByRole('button', {name: 'Add resource'})).toBeDisabled();
  await path.fill('templates/new.html');
  await expect(card.getByRole('button', {name: 'Add resource'})).toBeEnabled();
  await path.fill(target);
  const replace = card.getByRole('button', {name: 'Replace resource', exact: true});
  await picker.evaluate(element => {
    const selected = (element as HTMLInputElement).files!.item(0)!;
    selected.arrayBuffer = async () => { throw new Error('Local file unavailable'); };
  });
  await replace.click();
  await expect(card.getByRole('alert')).toContainText('Local file unavailable');
  expect(writes).toEqual([]);

  await picker.setInputFiles(file('second.html'));
  await expect(card.getByRole('alert')).toHaveCount(0);
  await replace.click();
  await expect(card.getByRole('alert')).toContainText('503');
  await expect(picker).toHaveValue(/second.html$/);
  await expect(path).toHaveValue(target);
  await replace.click();
  await expect(card.getByRole('status')).toContainText(target + ' saved');
  await expect(picker).toHaveValue('');
  await expect(path).toHaveValue('');
  expect(writes).toEqual(['second.html', 'second.html']);
});

test('requires fresh restore consent after navigation, archive changes and failed submissions', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  const selected = `sha256:${'a'.repeat(64)}`;
  let saved = revision;
  let attempts = 0;
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  await page.route('**/api/v1/config/archive', route => route.fulfill({json: {
    state: 'ready', content_hash: saved, resources: [],
  }}));
  await page.route('**/api/v1/config/archive/validate', route => route.fulfill({json: {
    state: 'valid', content_hash: selected, archive_size: 128, payload_size: 64,
    format_version: 1, entries: [{path: 'templates/restored.html', size: 64, executable: false}],
  }}));
  await page.route('**/api/v1/config/archive/restore', route => {
    attempts += 1;
    const request = route.request();
    expect(request.headers()['x-smithproxy-expected-revision']).toBe(revision);
    expect(request.headers()['x-smithproxy-archive-sha256']).toBe(selected);
    expect(request.postDataBuffer()).toEqual(Buffer.alloc(128, 42));
    if (attempts === 1) return route.fulfill({status: 503, json: {error: 'Unavailable'}});
    saved = selected;
    return route.fulfill({json: {
      state: 'restored', revision, content_hash: selected, restart_required: true,
    }});
  });
  await page.goto('/');
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await button('System').click();
  await button('Startup & backups').click();
  const card = page.getByRole('article').filter({has: page.getByRole('heading', {name: 'Configuration backups'})});
  const consent = card.getByRole('checkbox');
  const restore = button('Restore validated archive');
  await card.getByLabel('Select backup to validate').setInputFiles({
    name: 'startup.cftar', mimeType: 'application/x-tar', buffer: Buffer.alloc(128, 42),
  });
  await consent.check();
  await button('GUI service').click();
  await button('Startup & backups').click();
  await expect(consent).not.toBeChecked();
  await expect(restore).toBeDisabled();
  await consent.check();
  saved = `sha256:${'b'.repeat(64)}`;
  await button('Refresh resources').click();
  await expect(card).toContainText(saved);
  await expect(consent).not.toBeChecked();
  await expect(restore).toBeDisabled();
  expect(attempts).toBe(0);
  await consent.check();
  await restore.click();
  await expect(card.getByRole('alert')).toContainText('503');
  await expect(consent).not.toBeChecked();
  await expect(restore).toBeDisabled();
  await consent.check();
  await restore.click();
  await expect(card).toContainText('Archive restored at revision');
  await expect(card).toContainText('Matches the saved startup archive.');
  await expect(restore).toHaveCount(0);
  await expect(consent).toHaveCount(0);
  await page.setViewportSize({width: 320, height: 800});
  const result = card.getByRole('status').filter({hasText: 'Archive restored at revision'});
  await expect(result).toContainText('Restart Smithproxy to activate it.');
  expect(await result.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  expect(attempts).toBe(2);
});

test('clears and revalidates the same startup backup without retaining consent', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  await page.route('**/api/v1/config/archive', route => route.fulfill({json: {
    state: 'ready', content_hash: revision, resources: [],
  }}));
  const otherHash = revision.slice(0, -1) + 'a';
  let attempts = 0;
  await page.route('**/api/v1/config/archive/validate', route => {
    attempts += 1;
    if (attempts === 2) return route.fulfill({status: 422, json: {error: 'Invalid archive'}});
    return route.fulfill({json: {
      state: 'valid', content_hash: attempts === 1 ? otherHash : revision,
      archive_size: 128, payload_size: 64, format_version: 1,
      entries: [{path: 'templates/restored.html', size: 64, executable: false}],
    }});
  });
  await page.setViewportSize({width: 320, height: 800});
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Startup & backups'}).click();
  const card = page.getByRole('article').filter({has: page.getByRole('heading', {name: 'Configuration backups'})});
  const picker = card.getByLabel('Select backup to validate');
  const file = {name: 'production-before-upgrade-2026-12-20.cftar', mimeType: 'application/x-tar', buffer: Buffer.alloc(128)};
  const consent = card.getByRole('checkbox');
  const clear = card.getByRole('button', {name: 'Clear selection'});
  const restore = card.getByRole('button', {name: 'Restore validated archive'});
  await expect(picker).toBeEnabled();
  await picker.setInputFiles(file);
  await expect(card.getByText('Differs from the saved startup archive.')).toBeVisible();
  await card.getByText('SHA-256 checksums').click();
  await expect(card.getByText(otherHash, {exact: true})).toBeVisible();
  await expect(card.getByText(revision, {exact: true})).toBeVisible();
  await consent.check();
  await expect(restore).toBeEnabled();
  await clear.click();
  await expect(picker).toHaveValue('');
  await expect(card).not.toContainText(file.name);
  await expect(card).not.toContainText(otherHash);
  await expect(consent).toHaveCount(0);

  await picker.setInputFiles(file);
  await expect(card.getByRole('alert')).toBeVisible();
  await expect(restore).toHaveCount(0);
  await expect(card.getByRole('status')).toContainText('Validation failed');
  await clear.click();
  await expect(card.getByRole('alert')).toHaveCount(0);
  await expect(picker).toBeFocused();
  await picker.setInputFiles(file);
  await expect(consent).not.toBeChecked();
  await expect(card.getByText('Matches the saved startup archive.')).toBeVisible();
  await expect(card.locator('header')).toContainText('Validated');
  await expect(restore).toBeDisabled();
  await expect(card).toContainText('templates/restored.html');
  expect(attempts).toBe(3);
  await page.getByText('Add or replace resource', {exact: true}).first().click();
  const resourceFile = page.getByLabel('Managed resource file');
  await expect(resourceFile).toBeVisible();
  for (const element of [picker, restore, resourceFile, page.getByLabel('Managed resource path')]) {
    const bounds = await element.boundingBox();
    expect(bounds!.x).toBeGreaterThanOrEqual(0);
    expect(bounds!.x + bounds!.width).toBeLessThanOrEqual(320);
  }
});

test('edits gui.cfg through the core archive API without exposing boot credentials', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  const archiveHash = `sha256:${'a'.repeat(64)}`;
  let published = '';
  let guiConfigurationReads = 0;
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  await page.route('**/api/v1/config/archive', async route => route.fulfill({json: {
    state: 'ready', content_hash: archiveHash,
    resources: [{path: 'gui.cfg', size: 512, executable: false}],
  }}));
  await page.route('**/api/v1/config/gui', async route => {
    guiConfigurationReads += 1;
    const confirmed = guiConfigurationReads > 1;
    await route.fulfill({json: {
      state: 'ready', schema_version: confirmed ? 3 : 1,
      restart_required: confirmed,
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
      backend: {
        bind_address: '127.0.0.1', port: confirmed ? 19083 : 18082,
        base_path: '/smithproxy-gui',
      },
      frontend: confirmed ? {asset_root: '/srv/smithproxy-gui/canonical-assets'} : null,
      smithproxy: {
        api_url: 'https://127.0.0.1:55555', ca_cert: '/run/gui/api-ca.pem',
        api_token_file: '/run/credentials/gui.api-token', cli_socket: '/run/smithproxy-cli.sock',
      },
      gateway: {secret_file: '/run/credentials/gui.gateway', previous_secret_file: ''},
    }});
  });
  let finishPublish!: () => void;
  const publishing = new Promise<void>(resolve => { finishPublish = resolve; });
  await page.route('**/api/v1/config/gui/publish', async route => {
    published = route.request().postData() ?? '';
    expect(route.request().headers()['x-smithproxy-expected-revision']).toBe(revision);
    expect(route.request().headers()['x-smithproxy-archive-sha256']).toBe(archiveHash);
    await publishing;
    await route.fulfill({json: {
      state: 'written', content_hash: `sha256:${'b'.repeat(64)}`, restart_required: true,
    }});
  });
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'GUI service', exact: true}).click();
  const gui = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Startup settings'}),
  });
  await expect(gui.getByRole('heading', {name: 'Startup settings'})).toBeVisible();
  await expect(gui).toContainText('/run/credentials/gui.api-token');
  await expect(gui).toContainText('/run/gui/api-ca.pem');
  await expect(gui.getByText('Saved previous gateway credential', {exact: true})
    .locator('xpath=following-sibling::dd[1]')).toHaveText('Not configured');
  await expect(gui.getByText('Management credential', {exact: true})
    .locator('xpath=following-sibling::dd[1]')).toContainText('Loaded');
  await expect(gui.getByText('Previous API credential', {exact: true})
    .locator('xpath=following-sibling::dd[1]')).toContainText('Loaded for rotation overlap');
  await expect(gui.getByText('Browser gateway', {exact: true})
    .locator('xpath=following-sibling::dd[1]')).toContainText('Loaded');
  await expect(gui).toContainText('Running and saved listener');
  await expect(gui.getByText('127.0.0.1:18082/smithproxy-gui', {exact: true})).toHaveCount(1);
  await expect(gui).not.toContainText('Saved startup listener');
  await expect(gui).toContainText('Saved Smithproxy API');
  await expect(gui).toContainText('Configuration schema');
  await expect(gui).toContainText('Active');
  await expect(gui).not.toContainText('boot-token-value');
  await gui.getByRole('button', {name: 'Edit GUI startup settings'}).click();
  await expect(gui).toContainText('Smithproxy Core owns credential generation and rotation.');
  await expect(gui.locator('header')).toContainText('controlled restart');
  await expect(gui.locator('header')).not.toContainText('Active');
  const assets = gui.getByLabel('Override the packaged frontend asset directory');
  const publish = gui.getByRole('button', {name: 'Publish GUI startup settings'});
  await expect(publish).toBeDisabled();
  await expect(gui.getByRole('status')).toHaveText('No changes to publish.');
  await gui.getByLabel('Backend port').fill('18083');
  expect(await unloadPrevented(page)).toBe(true);
  await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
  const workflow = page.getByRole('group', {name: 'Configuration changes'});
  const resume = workflow.getByRole('button', {name: 'Unsaved GUI edits'});
  await expect(resume).toBeVisible();
  await expect(workflow).not.toContainText('Running configuration saved');
  await resume.click();
  await expect(gui.getByLabel('Backend port')).toHaveValue('18083');
  await expect(publish).toBeEnabled();
  await expect(gui.getByRole('status')).toHaveText('Changed sections: Listener');
  const review = gui.locator('.gui-changes');
  await expect(review).not.toHaveAttribute('open', '');
  await review.locator(':scope > summary').click();
  await expect(review.locator('code')).toHaveText(['18082', '18083']);
  await expect(review).not.toContainText('/run/credentials');
  await review.getByRole('button', {name: 'Backend port', exact: true}).press('Enter');
  await expect(gui.getByLabel('Backend port')).toBeFocused();
  await gui.getByLabel('Backend port').fill('18082');
  expect(await unloadPrevented(page)).toBe(false);
  await expect(resume).toHaveCount(0);
  await expect(publish).toBeDisabled();
  await assets.check();
  await gui.getByLabel('Frontend asset root').fill('/srv/discard');
  await assets.uncheck();
  await expect(publish).toBeDisabled();
  await expect(gui.getByRole('status')).toHaveText('No changes to publish.');
  expect(published).toBe('');
  await gui.getByRole('button', {name: 'Cancel'}).click();
  await gui.getByRole('button', {name: 'Edit GUI startup settings'}).click();
  await assets.check();
  await expect(gui.getByLabel('Frontend asset root')).toHaveValue('/usr/share/smithproxy-gui');
  await gui.getByLabel('Backend port').clear();
  await expect(gui.getByLabel('Backend port')).toHaveValue('');
  await expect(gui.getByRole('button', {name: 'Publish GUI startup settings'})).toBeDisabled();
  const goToField = gui.getByRole('button', {name: 'Go to field'});
  const port = gui.getByRole('spinbutton', {name: 'Backend port', exact: true});
  await expect(port).toHaveAccessibleDescription(/Backend port must/);
  await goToField.click();
  await expect(port).toBeFocused();
  await expect(port).toBeInViewport();
  await expect(gui.locator('.gui-field-error')).toBeInViewport();
  await port.fill('18082');
  await expect(goToField).toHaveCount(0);
  await gui.getByLabel('Frontend asset root').fill('/srv/smithproxy-gui/assets');
  await gui.getByLabel('Require a trusted frontend gateway for browser access').uncheck();
  await expect(gui.getByText('Direct standalone browser authentication requires')).toBeVisible();
  await review.locator(':scope > summary').click();
  const removed = review.getByRole('region', {name: 'Browser gateway'});
  await expect(removed.getByRole('button')).toHaveCount(1);
  await expect(removed.locator('code').first()).toBeHidden();
  await removed.getByText('Saved settings').click();
  await expect(removed.locator('code').first()).toHaveText('/run/credentials/gui.gateway');
  await removed.getByRole('button', {name: 'Browser gateway — removed from draft'}).click();
  const gatewayToggle = gui.getByLabel('Require a trusted frontend gateway for browser access');
  await expect(gatewayToggle).toBeFocused();
  await expect(gatewayToggle).not.toBeChecked();
  await gui.getByLabel('Bind address').fill('0.0.0.0');
  const gateway = gui.getByLabel('Require a trusted frontend gateway for browser access');
  await expect(gateway).toHaveAttribute('aria-invalid', 'true');
  await expect(gateway).toHaveAccessibleDescription(/non-loopback bind/);
  await expect(gui.getByLabel('Override the packaged frontend asset directory'))
    .not.toHaveAttribute('aria-invalid', 'true');
  await goToField.click();
  await expect(gateway).toBeFocused();
  await expect(gui.locator('.gui-field-error')).toHaveCount(1);
  const editBind = gui.getByRole('button', {name: 'Edit bind address (0.0.0.0)'});
  await editBind.click();
  const bind = gui.getByLabel('Bind address');
  await expect(bind).toBeFocused();
  await expect(bind).toBeInViewport();
  await bind.fill('127.0.0.1');
  await expect(editBind).toHaveCount(0);
  await expect(goToField).toHaveCount(0);
  await bind.fill('0.0.0.0');
  await gateway.check();
  const credential = gui.getByLabel('Expose the rotating browser gateway credential');
  await credential.uncheck();
  await expect(credential).toHaveAccessibleDescription(/non-loopback bind/);
  await expect(gateway).not.toHaveAttribute('aria-invalid', 'true');
  await goToField.click();
  await expect(credential).toBeFocused();
  await expect(gui.locator('.gui-field-error')).toHaveCount(1);
  await credential.check();
  await gui.getByLabel('Gateway credential file', {exact: true})
    .fill('/run/credentials/gui.gateway.next');
  await gui.getByLabel('Previous gateway credential file', {exact: true})
    .fill('/run/credentials/gui.gateway.current');
  await gui.getByLabel('Bind address').fill('999.1.1.1');
  await expect(gui.getByRole('alert')).toContainText('valid IPv4 literal');
  await expect(gui.getByLabel('Bind address')).toHaveAttribute('aria-invalid', 'true');
  await expect(gui.getByLabel('Bind address')).toHaveAttribute(
    'aria-describedby', 'gui-configuration-error',
  );
  await expect(gui.getByRole('button', {name: 'Publish GUI startup settings'})).toBeDisabled();
  const viewport = page.viewportSize();
  await page.setViewportSize({width: 320, height: 740});
  const toggles = gui.getByRole('checkbox');
  await expect(toggles.first()).toBeVisible();
  expect(await toggles.evaluateAll(inputs => inputs.every(input => {
    const {width, height} = input.getBoundingClientRect();
    return width >= height && height > 0;
  }))).toBe(true);
  await goToField.focus();
  await page.keyboard.press('Enter');
  await expect(gui.getByLabel('Bind address')).toBeFocused();
  await expect(gui.locator('.gui-field-error')).toBeInViewport();
  if (viewport) await page.setViewportSize(viewport);
  await gui.getByLabel('Bind address').fill('0.0.0.0');
  await expect(gui.getByLabel('Bind address')).toHaveAttribute('aria-invalid', 'false');
  await gui.getByLabel('Backend port').fill('19082');
  await gui.getByLabel('Public frontend base path').fill('/security');
  await gui.getByLabel('Smithproxy API URL').fill('https://127.0.0.1:56555');
  await gui.getByLabel('Smithproxy API CA certificate').fill('/run/gui/next-api-ca.pem');
  await gui.getByLabel('Current GUI API credential file')
    .fill('/run/credentials/gui.next-api-token');
  await gui.getByLabel('CLI broker Unix socket').fill('/run/smithproxy-cli-next.sock');
  for (const toggle of [assets, gateway, gui.getByLabel('Enable authenticated Smithproxy management')]) {
    await toggle.uncheck();
    await toggle.check();
  }
  await expect(gui.getByRole('status')).toHaveText(
    'Changed sections: Listener, Frontend assets, Smithproxy core connection, Browser gateway',
  );
  await gui.getByRole('button', {name: 'Publish GUI startup settings'}).click();
  try {
    await expect.poll(() => published).toContain('"port":19082');
    await expect(gui.getByRole('button', {name: 'Publishing…'})).toBeDisabled();
    await expect(gui.getByLabel('Frontend asset root')).toBeDisabled();
    await expect(gui.locator('input:enabled')).toHaveCount(0);
  } finally {
    finishPublish();
  }
  expect(published).toContain('"bind_address":"0.0.0.0"');
  expect(published).toContain('"base_path":"/security"');
  expect(published).toContain('"api_url":"https://127.0.0.1:56555"');
  expect(published).toContain('"ca_cert":"/run/gui/next-api-ca.pem"');
  expect(published).toContain('"api_token_file":"/run/credentials/gui.next-api-token"');
  expect(published).toContain('"cli_socket":"/run/smithproxy-cli-next.sock"');
  expect(published).toContain('"frontend":{"asset_root":"/srv/smithproxy-gui/assets"}');
  expect(published).toContain('"gateway":{"secret_file":"/run/credentials/gui.gateway.next",' +
    '"previous_secret_file":"/run/credentials/gui.gateway.current"');
  expect(published).not.toContain('boot-token-value');
  await expect.poll(() => guiConfigurationReads).toBeGreaterThanOrEqual(2);
  await expect(gui).toContainText('127.0.0.1:19083/smithproxy-gui');
  await expect(gui).toContainText('/srv/smithproxy-gui/canonical-assets');
  await expect(gui).toContainText('Restart pending');
  await expect(gui.locator('header .runtime-state')).toBeFocused();
  expect(await unloadPrevented(page)).toBe(false);
  await expect(gui.getByText(/Restart the GUI service/)).toBeInViewport();
  await expect(gui).toContainText('Running listener');
  await expect(gui).toContainText('Saved startup listener');
  await expect(gui).toContainText('127.0.0.1:18082/smithproxy-gui');
  await expect(gui).toContainText('Restart the GUI service');
  await expect(gui).toContainText('differs from running');
});

for (const requestedPort of ['20000', '19083']) {
  test(`reloads authoritative GUI configuration after a concurrent publication conflict (port ${requestedPort})`, async ({page}) => {
    await page.setViewportSize({width: 390, height: 640});
    const initialRevision = `sha256:${'2'.repeat(64)}`;
    const currentRevision = `sha256:${'3'.repeat(64)}`;
    const initialArchiveHash = `sha256:${'a'.repeat(64)}`;
    const currentArchiveHash = `sha256:${'b'.repeat(64)}`;
    let concurrent = false;
    let archiveReads = 0;
    let guiConfigurationReads = 0;
    let publicationRequests = 0;
    const state: MockState = {
      smithproxy: 'ready', configSaveReady: true,
      configRevision: initialRevision, savedConfigRevision: initialRevision,
    };
    await mockSystemApi(page, state, true);
    await page.route('**/api/v1/config/archive', async route => {
      archiveReads += 1;
      await route.fulfill({json: {
        state: 'ready', content_hash: concurrent ? currentArchiveHash : initialArchiveHash,
        resources: [{path: 'gui.cfg', size: 512, executable: false}],
      }});
    });
    await page.route('**/api/v1/config/gui', async route => {
      guiConfigurationReads += 1;
      await route.fulfill({json: {
        state: 'ready', schema_version: 3, restart_required: concurrent,
        active_backend: {bind_address: '127.0.0.1', port: 18082, base_path: '/smithproxy-gui'},
        backend: {
          bind_address: '127.0.0.1', port: concurrent ? 19083 : 18082,
          base_path: '/smithproxy-gui',
        },
        frontend: null,
        smithproxy: {
          api_url: 'https://127.0.0.1:55555', ca_cert: '/run/gui/api-ca.pem',
          api_token_file: '/run/credentials/gui.api-token', cli_socket: '/run/smithproxy-cli.sock',
        },
        gateway: null,
      }});
    });
    let release!: () => void;
    const pending = new Promise<void>(resolve => { release = resolve; });
    await page.route('**/api/v1/config/gui/publish', async route => {
      publicationRequests += 1;
      expect(route.request().headers()['x-smithproxy-expected-revision']).toBe(initialRevision);
      expect(route.request().headers()['x-smithproxy-archive-sha256']).toBe(initialArchiveHash);
      await pending;
      concurrent = true;
      state.configRevision = currentRevision;
      state.savedConfigRevision = currentRevision;
      await route.fulfill({status: 409, json: {error: {code: 'revision_conflict'}}});
    });

    await page.goto('/');
    await page.getByRole('button', {name: 'System', exact: true}).click();
    await page.getByRole('button', {name: 'GUI service', exact: true}).click();
    const gui = page.getByRole('article').filter({
      has: page.getByRole('heading', {name: 'Startup settings'}),
    });
    await gui.getByRole('button', {name: 'Edit GUI startup settings'}).click();
    await gui.getByLabel('Backend port').fill(requestedPort);
    const configFetchesBeforePublication = state.configFetches ?? 0;
    await gui.getByRole('button', {name: 'Publish GUI startup settings'}).click();

    try {
      await expect.poll(() => publicationRequests).toBe(1);
      await expect(gui.getByLabel('Backend port')).toBeDisabled();
      await expect(gui.locator('input:enabled')).toHaveCount(0);
      await expect(gui.getByRole('button', {name: 'Cancel'})).toBeDisabled();
      await expect(gui.getByRole('button', {name: 'Publishing…'})).toBeDisabled();
    } finally {
      release();
    }
    await expect(gui.getByLabel('Backend port')).toBeEnabled();
    await expect(gui.getByRole('alert')).toContainText(
      'GUI startup configuration changed concurrently. Current state was reloaded',
    );
    await expect(gui.getByLabel('Backend port')).toHaveValue(requestedPort);
    await expect(gui.getByRole('alert')).toBeInViewport({ratio: 0.99, timeout: 2000});
    const matchesSaved = requestedPort === '19083';
    expect(await unloadPrevented(page)).toBe(!matchesSaved);
    const status = matchesSaved ? 'GUI restart pending' : 'GUI edits · restart pending';
    await expect(page.getByRole('button', {name: status})).toBeInViewport({ratio: 1});
    const publish = gui.getByRole('button', {name: 'Publish GUI startup settings'});
    if (matchesSaved) {
      await expect(publish).toBeDisabled();
      await expect(gui.getByRole('alert')).toContainText('already match');
      await expect(gui.locator('.gui-changes')).toHaveCount(0);
    } else {
      await expect(publish).toBeEnabled();
      await expect(gui.getByRole('alert')).toContainText('review your pending values');
      const comparison = gui.locator('.gui-changes');
      await expect(comparison.locator('code').first()).toBeVisible();
      await expect(comparison.locator('code')).toHaveText(['19083', requestedPort]);
      await expect(comparison).not.toContainText('18082');
    }
    await expect(gui.getByRole('status')).toHaveText(matchesSaved ? 'No changes to publish.' : 'Changed sections: Listener');
    await expect.poll(() => archiveReads).toBeGreaterThanOrEqual(2);
    await expect.poll(() => guiConfigurationReads).toBeGreaterThanOrEqual(2);
    await expect.poll(() => state.configFetches ?? 0).toBeGreaterThan(configFetchesBeforePublication);
    expect(publicationRequests).toBe(1);

    await gui.getByLabel('Backend port').fill(matchesSaved ? '20000' : '19083');
    await expect(gui.getByRole('alert')).toContainText(
      matchesSaved ? 'review your pending values' : 'already match',
    );
    await gui.getByRole('button', {name: 'Cancel'}).click();
    await expect(gui.getByRole('alert')).toHaveCount(0);
    await expect(gui.getByRole('button', {name: 'Edit GUI startup settings'})).toBeFocused();
    await expect(gui).toContainText('127.0.0.1:19083/smithproxy-gui');
    await expect(gui).toContainText('Restart pending');
  });
}

test('keeps pending GUI startup activation visible in the global workflow', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  await page.route('**/api/v1/config/gui', async route => route.fulfill({json: {
    state: 'ready', schema_version: 3, restart_required: true,
    active_backend: {bind_address: '127.0.0.1', port: 18082, base_path: '/smithproxy-gui'},
    active_runtime: {
      smithproxy_api_credential_configured: true,
      smithproxy_api_credential_loaded: true,
      previous_smithproxy_api_credential_loaded: false,
      browser_gateway_credential_configured: false,
      browser_gateway_credential_loaded: false,
      previous_browser_gateway_credential_loaded: false,
      cli_broker_configured: true,
    },
    backend: {bind_address: '127.0.0.1', port: 19083, base_path: '/smithproxy-gui'},
    frontend: null,
    smithproxy: {
      api_url: 'https://127.0.0.1:55555', ca_cert: '/run/gui/api-ca.pem',
      api_token_file: '/run/credentials/gui.api-token', cli_socket: '/run/smithproxy-cli.sock',
    },
    gateway: null,
  }}));

  await page.goto('/');
  const activation = page.getByRole('button', {name: 'GUI restart pending'});
  await expect(activation).toBeVisible();
  await activation.click();
  await expect(page.getByRole('heading', {name: 'System'})).toBeVisible();
  await expect(page.getByRole('button', {name: 'GUI service'}))
    .toHaveAttribute('aria-current', 'page');
  await expect(page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Startup settings'}),
  })).toContainText('Restart pending');
});

test('submits system-account passwords for Core authentication', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', gatewayMode: 'standalone', gatewayAuthenticated: false,
  };
  let loginRequest: {administrator: string; password: string} | undefined;
  await page.route('**/api/v1/auth/login', async route => {
    loginRequest = route.request().postDataJSON() as typeof loginRequest;
    state.gatewayAuthenticated = true;
    state.gatewayAdministrator = loginRequest?.administrator;
    await route.fulfill({json: {administrator: loginRequest?.administrator}});
  });
  await mockSystemApi(page, state);
  await page.goto('/');

  await page.getByLabel('Administrator').fill('pam-admin');
  const signIn = page.getByRole('button', {name: 'Sign in'});
  await expect(signIn).toBeEnabled();
  await page.getByLabel('Password').fill('short-pam');
  await expect(signIn).toBeEnabled();
  await signIn.click();

  await expect.poll(() => loginRequest).toEqual({
    administrator: 'pam-admin', password: 'short-pam',
  });
});

test('sets and confirms the required initial password before login', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', gatewayMode: 'standalone', gatewayAuthenticated: false,
  };
  const loginRequests: Array<Record<string, string>> = [];
  await page.route('**/api/v1/auth/login', async route => {
    const request = route.request().postDataJSON() as Record<string, string>;
    loginRequests.push(request);
    if (loginRequests.length === 1) {
      await route.fulfill({
        status: 409,
        json: {error: {code: 'auth.password_change_required'}},
      });
      return;
    }
    state.gatewayAuthenticated = true;
    state.gatewayAdministrator = request.administrator;
    await route.fulfill({json: {administrator: request.administrator}});
  });
  await mockSystemApi(page, state);
  await page.goto('/');

  await page.getByLabel('Administrator').fill('admin');
  await page.getByRole('button', {name: 'Sign in'}).click();
  await expect(page.getByText('Set an initial password before signing in.')).toBeVisible();

  await expect(page.getByLabel('New password', {exact: true})).toBeFocused();
  const submit = page.getByRole('button', {name: 'Set password and sign in'});
  await page.getByLabel('New password', {exact: true}).fill('first-password');
  await expect(submit).toBeDisabled();
  await page.getByLabel('Confirm new password').fill('wrong');
  await expect(page.locator('#password-feedback')).toContainText('Passwords do not match.');
  await expect(submit).toBeDisabled();
  await page.getByLabel('Confirm new password').fill('first-password');
  await expect(page.getByText('Passwords do not match.')).toHaveCount(0);
  await expect(submit).toBeEnabled();
  await submit.click();

  await expect.poll(() => loginRequests).toEqual([
    {administrator: 'admin', password: ''},
    {
      administrator: 'admin', password: '',
      newPassword: 'first-password', confirmPassword: 'first-password',
    },
  ]);
});

test('manages Core-owned administrators independently from GUI service settings', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  const archiveHash = `sha256:${'a'.repeat(64)}`;
  let administrators = [
    {name: 'security-admin', enabled: true, password_authentication: true,
      authorized_keys: [] as string[]},
    {name: 'operations-admin', enabled: true, password_authentication: true,
      authorized_keys: [] as string[]},
  ];
  const mutations: Array<{path: string; body: unknown}> = [];
  const state: MockState = {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
    gatewayMode: 'standalone', gatewayAuthenticated: true,
    gatewayAdministrator: 'security-admin',
  };
  await mockSystemApi(page, state, true);
  await page.route('**/api/v1/auth/logout', async route => {
    state.gatewayAuthenticated = false;
    state.gatewayAdministrator = undefined;
    await route.fulfill({json: {state: 'logged-out'}});
  });
  await page.route('**/api/v1/config/gui', async route => route.fulfill({json: {
    state: 'ready', schema_version: 1, restart_required: true,
    backend: {bind_address: '127.0.0.1', port: 18082, base_path: '/'},
    smithproxy: null, gateway: null,
  }}));
  await page.route('**/api/v1/admin/administrators', async route => route.fulfill({json: {
    state: 'ready', revision, content_hash: archiveHash,
    restart_required: false,
    authentication: {socket_enabled: true, socket_path: '/run/smithproxy/admin-auth.sock'},
    administrators,
  }}));
  await page.route('**/api/v1/admin/administrators/**', async route => {
    const path = new URL(route.request().url()).pathname;
    const body = route.request().postDataJSON() as {
      name: string; enabled?: boolean; authorized_keys?: string[];
    };
    mutations.push({path, body});
    expect(route.request().headers()['x-smithproxy-expected-revision']).toBe(revision);
    expect(route.request().headers()['x-smithproxy-archive-sha256']).toBe(archiveHash);
    if (path.endsWith('/enabled')) {
      administrators = administrators.map(item => item.name === body.name
        ? {...item, enabled: body.enabled ?? item.enabled} : item);
      await route.fulfill({json: {
        state: 'enabled_changed', administrator: body.name, changed: true,
        revision, content_hash: archiveHash, restart_required: false,
      }});
      return;
    }
    if (path.endsWith('/authorized-keys')) {
      administrators = administrators.map(item => item.name === body.name
        ? {...item, authorized_keys: body.authorized_keys ?? item.authorized_keys} : item);
      await route.fulfill({json: {
        state: 'authorized_keys_changed', administrator: body.name, changed: true,
        revision, content_hash: archiveHash, restart_required: false,
      }});
      return;
    }
    if (path.endsWith('/password-authentication')) {
      administrators = administrators.map(item => item.name === body.name
        ? {...item, password_authentication: body.enabled ?? item.password_authentication} : item);
      await route.fulfill({json: {
        state: 'password_authentication_changed', administrator: body.name, changed: true,
        revision, content_hash: archiveHash, restart_required: false,
      }});
      return;
    }
    if (path.endsWith('/remove')) {
      administrators = administrators.filter(item => item.name !== body.name);
      await route.fulfill({json: {
        state: 'removed', administrator: body.name, changed: true,
        revision, content_hash: archiveHash, restart_required: false,
      }});
      return;
    }
    if (path.endsWith('/password')) {
      await route.fulfill({json: {
        state: 'password_changed', administrator: body.name, changed: true,
        revision, content_hash: archiveHash, restart_required: false,
      }});
      return;
    }
    await route.fulfill({status: 404, body: '{}'});
  });

  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Administrators', exact: true}).click();
  const card = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Configured accounts'}),
  });
  const accounts = card.getByRole('list', {name: 'Configured administrators'});
  const operations = accounts.getByRole('listitem').filter({hasText: 'operations-admin'});
  const actions = operations.getByRole('group', {name: 'Actions for operations-admin'});
  await expect(actions.getByRole('button')).toHaveCount(5);
  for (const width of [390, 768, 1280]) {
    await page.setViewportSize({width, height: 800});
    expect(await accounts.evaluate(list => list.scrollWidth <= list.clientWidth)).toBe(true);
    await expect(actions.getByRole('button', {name: 'Remove operations-admin'})).toBeVisible();
  }
  await expect(card.getByRole('button', {name: 'Add administrator'})).toBeVisible();
  await card.getByRole('button', {name: 'Add administrator'}).click();
  await expect(card.getByLabel('Administrator name')).toBeFocused();
  await expect(card.getByText(/Use 1 to 64 letters, digits/)).toBeVisible();
  await expect(card.getByText(/Passwords require 14 to 1024 characters/)).toBeVisible();
  await card.getByRole('button', {name: 'Cancel'}).click();
  await expect(card.getByRole('button', {name: 'Add administrator'})).toBeFocused();
  for (const [action, field] of [
    ['Change password for operations-admin', 'New password'],
    ['Edit SSH keys for operations-admin', 'SSH authorized keys'],
  ]) {
    const opener = actions.getByRole('button', {name: action});
    await opener.press('Enter');
    await expect(card.getByLabel(field)).toBeFocused();
    await card.getByRole('button', {name: 'Cancel'}).press('Enter');
    await expect(opener).toBeFocused();
  }
  await expect(card).toContainText('security-admin');
  await expect(card.getByRole('button', {name: 'Disable security-admin'})).toBeDisabled();
  await expect(card.getByRole('button', {name: 'Remove security-admin'})).toBeDisabled();
  await expect(card).toContainText('current session · protected from lockout');
  const remove = card.getByRole('button', {name: 'Remove operations-admin', exact: true});
  const confirm = card.getByRole('button', {name: 'Confirm remove operations-admin'});
  await remove.click();
  await expect(confirm).toBeVisible();
  await page.getByRole('button', {name: 'GUI service', exact: true}).click();
  await page.getByRole('button', {name: 'Administrators', exact: true}).click();
  await expect(remove).toBeVisible();
  await remove.click();
  await card.getByRole('button', {name: 'Refresh', exact: true}).click();
  await expect(remove).toBeEnabled();
  await remove.click();
  await card.getByRole('button', {name: 'Cancel action for operations-admin'}).click();
  await expect(remove).toBeVisible();
  expect(mutations).toHaveLength(0);
  await page.setViewportSize({width: 390, height: 800});
  await card.getByRole('button', {name: 'Edit SSH keys for operations-admin'}).click();
  const keys = card.getByLabel('SSH authorized keys for operations-admin');
  const saveKeys = card.getByRole('button', {name: 'Save SSH keys'});
  await expect(saveKeys).toBeDisabled();
  await keys.fill('  \n' + 'x'.repeat(4097));
  await expect(keys).toHaveAccessibleDescription(/Line 2 exceeds 4096 characters/);
  await expect(saveKeys).toBeDisabled();
  await keys.fill('example\n'.repeat(33));
  await expect(keys).toHaveAccessibleDescription(/Keep at most 32/);
  await expect(saveKeys).toBeDisabled();
  expect(mutations).toHaveLength(0);
  await keys.fill(
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/ operations@host',
  );
  await expect(keys).toHaveAccessibleDescription(/1 of 32 keys/);
  await saveKeys.press('Enter');
  await expect.poll(() => mutations.at(-1)).toEqual({
    path: '/api/v1/admin/administrators/authorized-keys',
    body: {name: 'operations-admin', authorized_keys: [
      'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMSbCxvjqfJdrGJXrJ7rAF/rLnd6PhPkzxGfYOwPp2D/ operations@host',
    ]},
  });
  const saved = card.getByRole('status').filter({hasText: 'operations-admin SSH keys changed'});
  await expect(saved).toBeInViewport({ratio: 1});
  await expect(saved).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(card.getByRole('button', {name: 'Add administrator'})).toBeFocused();
  await expect(operations).toContainText('1 SSH key');
  await card.getByRole('button', {name: 'Edit SSH keys for operations-admin'}).click();
  await keys.fill('  ' + await keys.inputValue() + '\n\n');
  await expect(saveKeys).toBeDisabled();
  await keys.fill('');
  await expect(keys).toHaveAccessibleDescription(/All SSH keys will be removed/);
  await expect(saveKeys).toBeEnabled();
  await card.getByRole('button', {name: 'Cancel'}).click();
  await page.setViewportSize({width: 390, height: 520});
  const result = (message: string) => card.getByRole('status').filter({hasText: message});
  await card.getByRole('button', {name: 'Disable password login for operations-admin'}).click();
  await card.getByRole('button', {name: 'Confirm disable password login for operations-admin'}).click();
  await expect(result('operations-admin password login was disabled')).toBeInViewport({ratio: 1});
  await expect.poll(() => mutations.at(-1)).toEqual({
    path: '/api/v1/admin/administrators/password-authentication',
    body: {name: 'operations-admin', enabled: false},
  });
  await expect(card).toContainText('key-only login');
  await card.getByRole('button', {name: 'Disable operations-admin'}).click();
  await card.getByRole('button', {name: 'Confirm disable operations-admin'}).click();
  await expect(result('operations-admin was disabled')).toBeInViewport({ratio: 1});
  await expect.poll(() => mutations.at(-1)).toEqual({
    path: '/api/v1/admin/administrators/enabled',
    body: {name: 'operations-admin', enabled: false},
  });
  await expect(card).toContainText('disabled');
  await card.getByRole('button', {name: 'Remove operations-admin'}).click();
  await card.getByRole('button', {name: 'Confirm remove operations-admin'}).click();
  await expect(result('operations-admin was removed')).toBeInViewport({ratio: 1});
  await expect.poll(() => mutations.at(-1)).toEqual({
    path: '/api/v1/admin/administrators/remove',
    body: {name: 'operations-admin'},
  });
  await expect(card.getByRole('list', {name: 'Configured administrators'}))
    .not.toContainText('operations-admin');

  await page.setViewportSize({width: 1280, height: 800});
  await card.getByRole('button', {name: 'Change password for security-admin'}).click();
  await expect(card.getByText(/Changing your password ends your sessions/)).toBeVisible();
  await card.getByLabel('New password').fill('replacement-security-password');
  await card.getByLabel('Confirm password').fill('different-security-password');
  await expect(card.getByRole('alert')).toContainText('Passwords do not match.');
  await expect(card.getByRole('button', {name: 'Change password'})).toBeDisabled();
  await card.getByLabel('Confirm password').fill('replacement-security-password');
  await card.getByRole('button', {name: 'Change password'}).click();
  await expect.poll(() => mutations.at(-1)).toEqual({
    path: '/api/v1/admin/administrators/password',
    body: {name: 'security-admin', password: 'replacement-security-password'},
  });
  await expect(page.getByRole('heading', {name: 'Administrator login'})).toBeVisible();
  await expect(page.getByRole('status'))
    .toContainText('Password changed. Sign in again with the new password.');
});

test('finds administrators without changing account protections or keeping confirmations', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', gatewayMode: 'standalone', gatewayAuthenticated: true,
    gatewayAdministrator: 'admin-1',
  }, true);
  const initial = {revision: `sha256:${'2'.repeat(64)}`, content_hash: `sha256:${'a'.repeat(64)}`};
  const updated = {revision: `sha256:${'3'.repeat(64)}`, content_hash: `sha256:${'b'.repeat(64)}`};
  let enabled = false;
  await page.route('**/api/v1/admin/administrators/enabled', async route => {
    expect(route.request().postDataJSON()).toEqual({name: 'admin-7', enabled: true});
    enabled = true;
    await route.fulfill({json: {
      state: 'enabled_changed', administrator: 'admin-7', changed: true,
      ...updated, restart_required: false,
    }});
  });
  await page.route('**/api/v1/admin/administrators', async route => route.fulfill({json: {
    state: 'ready', ...(enabled ? updated : initial),
    restart_required: false,
    authentication: {socket_enabled: true, socket_path: '/run/smithproxy/admin-auth.sock'},
    administrators: Array.from({length: 8}, (_, i) => ({
      name: `admin-${i + 1}`, enabled: i !== 6 || enabled, password_authentication: true, authorized_keys: [],
    })),
  }}));
  await page.setViewportSize({width: 390, height: 800});
  await page.goto('/');
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await button('System').click();
  await button('Administrators').click();
  const accounts = page.getByRole('list', {name: 'Configured administrators'});
  await expect(accounts.getByRole('listitem')).toHaveCount(8);
  const totals = page.getByText('7 enabled · 1 disabled', {exact: true});
  await expect(totals).toBeVisible();
  await expect(button('Clear filters')).toHaveCount(0);
  await expect(accounts.getByRole('listitem').first()).toBeInViewport({ratio: 1});
  await expect(button('Add administrator')).toBeInViewport();
  const search = page.getByRole('searchbox', {name: 'Filter by name', exact: true});
  const status = page.getByRole('combobox', {name: 'Account status'});
  await status.selectOption('disabled');
  await expect(accounts.getByRole('listitem')).toHaveCount(1);
  await expect(button('Enable admin-7')).toBeVisible();
  await expect(accounts).not.toContainText('password login enabled');
  await search.fill('ADMIN-8');
  await expect(page.getByText('No administrators match these filters.')).toBeVisible();
  await status.selectOption('enabled');
  await expect(page.getByText('1 of 8 accounts')).toBeVisible();
  await expect(accounts.getByRole('listitem')).toHaveCount(1);
  await expect(button('Disable admin-8')).toBeEnabled();
  await button('Add administrator').click();
  const name = page.getByLabel('Administrator name');
  await name.fill('admin-2');
  await expect(name).toHaveAccessibleDescription('An administrator with this name already exists.');
  await button('Cancel').click();
  await expect(search).toHaveValue('ADMIN-8');
  await button('Remove admin-8').click();
  await expect(button('Confirm remove admin-8')).toBeVisible();
  await search.fill('admin-1');
  await expect(button('Remove admin-1')).toBeDisabled();
  await search.fill('admin-8');
  await expect(button('Remove admin-8')).toBeVisible();
  await button('Change password for admin-8').click();
  await button('Cancel').click();
  await expect(search).toHaveValue('admin-8');
  await expect(button('Change password for admin-8')).toBeFocused();
  await expect(status).toHaveValue('enabled');
  await status.selectOption('all');
  await search.fill('absent');
  await expect(page.getByText('No administrators match this name.')).toBeVisible();
  await status.selectOption('disabled');
  await page.getByRole('button', {name: 'Clear filters'}).press('Enter');
  await expect(button('Clear filters')).toHaveCount(0);
  await expect(totals).toBeVisible();
  await expect(search).toBeFocused();
  await expect(status).toHaveValue('all');
  await expect(accounts.getByRole('listitem')).toHaveCount(8);

  await status.selectOption('disabled');
  await button('Enable admin-7').press('Enter');
  const result = page.getByText(/admin-7 was enabled/);
  await expect(result).toBeFocused();
  await expect(status).toHaveValue('disabled');
  await expect(page.getByText('No disabled administrators.')).toBeVisible();
  await button('Clear filters').press('Enter');
  await expect(search).toBeFocused();
  await expect(page.getByText('8 enabled', {exact: true})).toBeVisible();
  await expect(button('Disable admin-7')).toBeEnabled();
});

test('protects the final enabled administrator in gateway mode', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  const archiveHash = `sha256:${'a'.repeat(64)}`;
  const state: MockState = {
    smithproxy: 'ready', gatewayMode: 'gateway', gatewayAuthenticated: true,
  };
  await mockSystemApi(page, state, true);
  await page.route('**/api/v1/admin/administrators', async route => route.fulfill({json: {
    state: 'ready', revision, content_hash: archiveHash,
    restart_required: false,
    authentication: {socket_enabled: true, socket_path: '/run/smithproxy/admin-auth.sock'},
    administrators: [{name: 'security-admin', enabled: true,
      password_authentication: true, authorized_keys: []}],
  }}));

  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Administrators', exact: true}).click();

  const card = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Configured accounts'}),
  });
  await expect(card).toContainText('1 enabled');
  await expect(card).toContainText('final enabled identity · protected from lockout');
  await expect(card.getByRole('button', {name: 'Disable security-admin'})).toBeDisabled();
  await expect(card.getByRole('button', {name: 'Disable security-admin'})).toHaveAttribute(
    'title', 'Create or enable another administrator before changing the final enabled account.',
  );
  await expect(card.getByRole('button', {name: 'Remove security-admin'})).toBeDisabled();
});

test('keeps administrator management independent from configuration read access', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  const archiveHash = `sha256:${'a'.repeat(64)}`;
  const state: MockState = {
    smithproxy: 'ready', gatewayMode: 'standalone', gatewayAuthenticated: true,
    gatewayAdministrator: 'security-admin',
  };
  let createdAdministrator: {name: string; password: string} | undefined;
  await mockSystemApi(page, state, false);
  await page.route('**/api/v1/admin/administrators', async route => route.fulfill({json: {
    state: 'ready', revision, content_hash: archiveHash,
    restart_required: false,
    authentication: {socket_enabled: true, socket_path: '/run/smithproxy/admin-auth.sock'},
    administrators: [
      {name: 'security-admin', enabled: true,
        password_authentication: true, authorized_keys: []},
      {name: 'operations-admin', enabled: true,
        password_authentication: true, authorized_keys: []},
    ],
  }}));
  await page.route('**/api/v1/admin/administrators/create', async route => {
    createdAdministrator = route.request().postDataJSON() as typeof createdAdministrator;
    await route.fulfill({json: {
      state: 'created', administrator: createdAdministrator?.name, changed: true,
      revision, content_hash: archiveHash, restart_required: false,
    }});
  });

  await page.setViewportSize({width: 320, height: 720});
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Administrators', exact: true}).click();

  const card = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Configured accounts'}),
  });
  await expect(card).toContainText('operations-admin');
  await expect(card.getByRole('button', {name: 'Add administrator'})).toBeEnabled();
  await card.getByRole('button', {name: 'Add administrator'}).click();
  const name = card.getByLabel('Administrator name');
  await name.fill(' operations-admin ');
  await expect(name).toHaveAttribute('aria-invalid', 'true');
  await expect(name).toHaveAccessibleDescription('An administrator with this name already exists.');
  const password = card.getByLabel('Password', {exact: true});
  await password.fill('short');
  await expect(password).toHaveAccessibleDescription('Too short. Use at least 14 characters.');
  await expect(password).toHaveAttribute('aria-invalid', 'true');
  await password.fill('audit-password-1234');
  await expect(password).toHaveAttribute('aria-invalid', 'false');
  await card.getByLabel('Confirm password').fill('audit-password-1234');
  const create = card.getByRole('button', {name: 'Create administrator'});
  await expect(create).toBeDisabled();
  await name.fill('audit-admin');
  await expect(name).toHaveAttribute('aria-invalid', 'false');
  await create.click();
  await expect.poll(() => createdAdministrator).toEqual({
    name: 'audit-admin', password: 'audit-password-1234',
  });
  await expect(card.getByText('audit-admin is available immediately.')).toBeInViewport({ratio: 1});
});

test('reloads administrator inventory after a concurrent mutation conflict', async ({page}) => {
  await page.setViewportSize({width: 390, height: 520});
  const initialRevision = `sha256:${'2'.repeat(64)}`;
  const currentRevision = `sha256:${'3'.repeat(64)}`;
  const archiveHash = `sha256:${'a'.repeat(64)}`;
  let inventoryReads = 0;
  let mutationRequests = 0;
  const state: MockState = {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: initialRevision, savedConfigRevision: initialRevision,
    gatewayMode: 'standalone', gatewayAuthenticated: true,
    gatewayAdministrator: 'security-admin',
  };
  await mockSystemApi(page, state, true);
  await page.route('**/api/v1/admin/administrators', async route => {
    inventoryReads += 1;
    const concurrent = inventoryReads > 1;
    await route.fulfill({json: {
      state: 'ready', revision: concurrent ? currentRevision : initialRevision,
      content_hash: archiveHash, restart_required: false,
      authentication: {socket_enabled: true, socket_path: '/run/smithproxy/admin-auth.sock'},
      administrators: [
        {name: 'security-admin', enabled: true,
          password_authentication: true, authorized_keys: []},
        {name: 'operations-admin', enabled: !concurrent,
          password_authentication: true, authorized_keys: []},
      ],
    }});
  });
  await page.route('**/api/v1/admin/administrators/**', async route => {
    mutationRequests += 1;
    await route.fulfill({status: 409, json: {error: {code: 'revision_conflict'}}});
  });

  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Administrators', exact: true}).click();
  const card = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Configured accounts'}),
  });
  await card.getByRole('button', {name: 'Disable operations-admin'}).click();
  await card.getByRole('button', {name: 'Confirm disable operations-admin'}).click();

  await expect(card.getByRole('alert')).toContainText(
    'Administrator configuration changed concurrently. Current state was reloaded',
  );
  await expect(card.getByRole('listitem').filter({hasText: 'operations-admin'}))
    .toContainText('Disabled');
  await expect(card.getByRole('alert')).toBeInViewport({ratio: 1});
  await expect.poll(() => inventoryReads).toBe(2);
  expect(mutationRequests).toBe(1);
});

test('exposes network, object, and system vertical slices', async ({page}) => {
  // Inspect drawers in their default view without an automatic Edit click racing Escape.
  await mockSystemApi(page, {smithproxy: 'ready'}, true, false);
  await page.goto('/');

  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await expect(page.getByRole('heading', {level: 2, name: 'Network activity'})).toBeVisible();
  const neighborhood = page.getByRole('region', {name: 'Neighborhood activity'});
  await expect(neighborhood).toContainText('8 known endpoints');
  const neighborTable = neighborhood.getByRole('table', {name: 'Observed network neighbors'});
  await expect(neighborTable).toContainText('workstation.example');
  await expect(neighborTable).toContainText('office');
  await expect(neighborTable).toContainText('tls · browser');
  const workload = page.getByRole('table', {name: 'Runtime listener workload'});
  await expect(workload.getByRole('columnheader')).toHaveText([
    'Listener', 'State', 'Workers', 'Active sessions', 'Total sessions', 'Upload', 'Download',
  ]);
  const workloadRows = workload.getByRole('row');
  await expect(workloadRows.nth(1).getByRole('cell')).toHaveText([
    'tcp', 'Active', '2', '3', '12', '1.02 kB', '2.05 kB',
  ]);
  await expect(workloadRows.nth(2).getByRole('cell')).toHaveText([
    'tls', 'Active', '1', '1', '7', '512 B', '256 B',
  ]);
  await page.getByRole('button', {name: 'Listeners', exact: true}).click();
  const configuredListeners = page.getByRole('region', {name: 'Configured network listeners'});
  const listenerConfig = configuredListeners.getByRole('table', {
    name: 'Configured listener ports and workers',
  });
  const liveTls = listenerConfig.getByRole('row', {name: /^TLS /u});
  await expect(liveTls.getByRole('cell').nth(1)).toHaveText('50443');
  await expect(liveTls.getByRole('cell').nth(2)).toHaveText('4');
  const ingressConfig = configuredListeners.getByRole('table', {name: 'Configured ingress modes'});
  await expect(ingressConfig.getByRole('row').filter({hasText: 'SOCKS'})).toContainText('Disabled');
  await expect(ingressConfig.getByRole('row').filter({hasText: 'SOCKS'})).toContainText('Anonymous access');
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  await expect(page.getByRole('region', {name: 'Network interfaces'})).toBeVisible();
  await expectNoWcagViolations(page);

  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await selectObjectCategory(page, 'Address objects');
  await expect(page.getByRole('button', {name: 'New address'})).toBeDisabled();
  await expect(page.getByRole('button', {name: 'New address'})).toHaveAttribute(
    'title', 'Address creation is unavailable with the connected Smithproxy version.',
  );
  await selectObjectCategory(page, 'Port objects');
  await expect(page.getByRole('button', {name: 'New port'})).toBeDisabled();
  await selectObjectCategory(page, 'Protocol objects');
  await expect(page.getByRole('button', {name: 'New protocol'})).toBeDisabled();
  await page.getByRole('group', {name: 'Configuration object categories'})
    .getByRole('button', {name: /^All \d+$/u}).click();
  await expect(page.getByRole('button', {name: /^New (address|port|protocol|profile)$/u})).toHaveCount(0);
  await expect(page.getByRole('group', {name: 'Address objects'})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Port objects'})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Protocol objects'})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Profiles and routing'})).toBeVisible();
  await page.getByRole('button', {name: /office cidr/i}).click();
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toBeVisible();
  await page.keyboard.press('Escape');
  await page.getByRole('group', {name: 'Port objects'}).getByRole('button', {name: /https Port range 443/i}).click();
  await expect(page.getByRole('dialog', {name: 'Edit https'})).toBeVisible();
  await page.keyboard.press('Escape');
  await page.getByRole('group', {name: 'Protocol objects'}).getByRole('button', {name: /tcp IP protocol 6/i}).click();
  await expect(page.getByRole('dialog', {name: 'Edit tcp'})).toBeVisible();
  await page.keyboard.press('Escape');
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  await profiles.getByRole('button', {name: /^detect detection /i}).click();
  const detection = page.getByRole('dialog', {name: 'Edit detect'});
  await expect(detection.getByLabel('Detection phase')).toHaveValue('1');
  await expect(detection.getByRole('button', {name: 'Edit', exact: true})).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(detection).toBeHidden();
  await profiles.getByRole('button', {name: /^capture content /i}).click();
  const contentEditor = page.getByRole('dialog', {name: 'Edit capture'});
  await expect(contentEditor.getByRole('group', {name: 'Content rules'})
    .getByRole('button', {name: /Rule \d/i})).toHaveCount(2);
  await expect(contentEditor.getByLabel('Session filter', {exact: true})).toHaveValue('tcp.port == 443');
  await page.keyboard.press('Escape');
  await profiles.getByRole('button', {name: /^default-ssh ssh /i}).click();
  const sshEditor = page.getByRole('dialog', {name: 'Edit default-ssh'});
  await expect(sshEditor.getByLabel('Host key', {exact: true}))
    .toHaveValue('/etc/ssh/ssh_host_ed25519_key');
  await expect(sshEditor.getByLabel('Upstream host-key policy')).toHaveValue('strict');
  await page.keyboard.press('Escape');
  await profiles.getByRole('button', {name: /^resolver dns /i}).click();
  await expect(page.getByRole('dialog', {name: 'Edit resolver'}).getByText('Randomize upstream ID')).toBeVisible();
  await page.keyboard.press('Escape');
  await profiles.getByRole('button', {name: /^audit script /i}).click();
  const scriptEditor = page.getByRole('dialog', {name: 'Edit audit'});
  await expect(scriptEditor.getByLabel('Module path', {exact: true}))
    .toHaveValue('/etc/smithproxy/audit.py');
  await expect(scriptEditor.getByLabel('Runtime')).toHaveValue('python');
  await page.keyboard.press('Escape');
  const trust = page.getByRole('group', {name: 'Trust and signatures'});
  await expect(trust.getByRole('button', {
    name: /default Certificate authority.*default-ca\.pem/i,
  })).toBeVisible();
  await trust.getByRole('button', {name: /smtp\/starttls STARTTLS signature mail · client/i}).click();
  await expect(page.getByRole('dialog', {name: 'Edit smtp/starttls'})).toBeVisible();
  await page.keyboard.press('Escape');
  await trust.getByRole('button', {name: /http\/request Detection signature www · client · severity 4/i}).click();
  await expect(page.getByRole('dialog', {name: 'Edit http/request'})).toBeVisible();
  await page.keyboard.press('Escape');

  await expect(page.getByRole('group', {name: 'Address objects'})).toHaveCSS('border-radius', '4px');

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(page.getByRole('button', {name: 'New policy'})).toBeDisabled();
  await expect(page.getByText('Policy creation is unavailable with the connected Smithproxy version.')).toBeVisible();

  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Operational events'})).toBeVisible();
  const events = page.getByRole('list', {name: 'Operational events'});
  const readyEvent = events.getByRole('listitem').filter({
    hasText: 'Smithproxy management connection is available',
  });
  await expect(readyEvent).toBeVisible();
  await expect(readyEvent.getByText('control-plane.ready')).toBeHidden();
  await expect(readyEvent.getByText('gui-core')).toBeHidden();
  await readyEvent.getByText('Technical details').click();
  await expect(readyEvent.getByText('control-plane.ready')).toBeVisible();
  await expect(readyEvent.getByText('gui-core')).toBeVisible();
  await page.getByRole('button', {name: 'Management audit', exact: true}).click();
  const audit = page.getByRole('list', {name: 'Management audit'});
  await expect(audit.getByText('Draft change recorded')).toBeVisible();
  await expect(audit.getByText('Succeeded', {exact: true})).toBeVisible();
  await expect(audit.getByText('policy.[0].action')).toBeVisible();
  await expect(audit.getByText('abc123-7')).toBeHidden();
  await audit.getByText('Technical details').click();
  await expect(audit.getByText('abc123-7')).toBeVisible();
  await expect(audit.getByText('config.draft.upsert')).toBeVisible();
  await expect(page.getByText(/User names, configuration values and secrets are omitted/)).toBeVisible();

  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Operations', exact: true}).click();
  await expect(page.getByRole('heading', {level: 2, name: 'Operations', exact: true})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Download diagnostics'})).toBeHidden();
  await page.getByRole('heading', {name: 'Management diagnostics'}).click();
  await expect(page.getByRole('button', {name: 'Download diagnostics'})).toBeVisible();
  const capabilityCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Capability bootstrap'}),
  });
  await expect(capabilityCard).toContainText('Ready');
  await expect(capabilityCard).toContainText('API contractv1');
  await expect(capabilityCard).toContainText('Enabled surfaces12 / 15');
  await expect(capabilityCard).toContainText('30 seconds · connectivity-triggered');
  const jobsCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Background operations'}),
  });
  await expect(jobsCard).toContainText('No recent operations.');
  await expect(page.getByRole('button', {name: '● Operations: Idle'})).toHaveCount(0);
  const [diagnosticsDownload] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', {name: 'Download diagnostics'}).click(),
  ]);
  expect(diagnosticsDownload.suggestedFilename()).toBe('smithproxy-gui-diagnostics.json');
  const diagnosticsPath = await diagnosticsDownload.path();
  expect(diagnosticsPath).not.toBeNull();
  const diagnosticsText = await readFile(diagnosticsPath!, 'utf8');
  const diagnostics = JSON.parse(diagnosticsText) as Record<string, unknown>;
  expect(diagnostics).toMatchObject({
    schemaVersion: 1,
    application: {apiVersion: 'v1'},
    controlPlane: {core: 'online', smithproxy: 'ready'},
    runtime: {listenerCount: 2, sessionsActive: 4},
    capabilities: {bootstrapState: 'ready', enabledFeatureCount: 12, jobs: true},
    operations: {
      eventCountVerified: true, alertCountVerified: true, auditCountVerified: true, jobCountsVerified: true,
      eventCount: 1, activeAlertCount: 0, auditEntryCount: 1,
      jobCount: 0, activeJobCount: 0, failedJobCount: 0,
    },
    configuration: {source: 'live', state: 'ready', draftChangeCount: 0},
  });
  expect(diagnostics.observedConnections).toEqual({
    state: 'ready', checkedAtUnixMs: expect.any(Number), lastSuccessAtUnixMs: expect.any(Number),
  });
  expect(diagnosticsText).not.toContain('192.0.2.10');
  expect(diagnosticsText).not.toContain('Web browsing');
  const diagnosticOperations = diagnostics.operations as Record<string, unknown>;
  expect(diagnosticOperations.eventStreamReconnectCount).toEqual(expect.any(Number));
  expect(diagnosticOperations.eventStreamLastMessageAtUnixMs).toEqual(expect.any(Number));
  expect(diagnosticsText).not.toMatch(/"(detail|basePath|revision|listeners|protocols|events|alerts|auditEntries|targets|requestId)"/i);
  expect(diagnosticsText).not.toContain('policy.[0].action');
  expect(diagnosticsText).not.toContain('abc123-7');
  expect(diagnosticsText).not.toContain('Smithproxy management connection is available');
  const gatewayCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Saslik gateway'}),
  });
  await expect(gatewayCard).toContainText('Gateway configured');
  await expect(gatewayCard).toContainText('Current requestVerified');
  await expect(gatewayCard).toContainText('Configuration readAvailable');
  await expect(gatewayCard).toContainText('Shared draftAvailable');
  await expect(gatewayCard).toContainText('Atomic commitBlocked');
  await expect(gatewayCard).toContainText('Upstream transactionSchema review required');
  await expect(page.getByRole('heading', {name: 'Security boundary'})).toHaveCount(0);
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  await expect(page.getByText('Listener, access, TLS, logging, and service behavior')).toBeVisible();
  await expect(page.getByRole('heading', {name: 'Traffic admission'})).toBeVisible();
  await expect(page.getByText('Fail closed')).toHaveCount(2);
  await page.getByRole('button', {name: 'Captures', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Traffic captures'})).toBeVisible();
  const capturePosture = page.getByRole('article').filter({has: page.getByRole('heading', {name: 'Capture settings'})});
  await expect(capturePosture.getByRole('heading', {name: 'Local capture Disabled'})).toBeVisible();
  await expect(capturePosture.getByRole('heading', {name: 'Remote capture Disabled'})).toBeVisible();
  await expect(capturePosture.getByText('pcap_single / 1024 MiB')).toBeVisible();
  await page.getByRole('button', {name: 'Administrators', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Administrators', exact: true})).toBeVisible();
  await expect(page.getByRole('heading', {name: 'Management access'})).toBeVisible();
  await page.getByRole('button', {name: 'Integrations', exact: true}).click();
  await expect(page.getByText('Configure external management and enrichment services')).toBeVisible();
  await expect(page.getByRole('heading', {name: 'Webhook integration'})).toBeVisible();
  await page.getByRole('button', {name: 'Startup & backups', exact: true}).click();
  await expect(page.getByText('Save, download, validate, and restore the startup configuration')).toBeVisible();
  await expect(page.getByText('Selected file', {exact: true})).toHaveCount(0);
  await page.locator('smithproxy-gui').evaluate((application: HTMLElement & {
    archiveInventory?: {
      state: 'ready'; contentHash: string;
      resources: Array<{path: string; size: number; executable: boolean}>;
    };
    archiveValidation?: {
      state: 'valid'; contentHash: string; archiveSize: number; payloadSize: number;
      formatVersion: number; entries: Array<{path: string; size: number; executable: boolean}>;
    };
    archiveFileName?: string;
    updateComplete: Promise<unknown>;
  }) => {
    application.archiveInventory = {
      state: 'ready', contentHash: `sha256:${'a'.repeat(64)}`,
      resources: [{path: 'pki/trust/live.pem', size: 12, executable: false}],
    };
    application.archiveValidation = {
      state: 'valid', contentHash: `sha256:${'b'.repeat(64)}`,
      archiveSize: 64, payloadSize: 64, formatVersion: 1,
      entries: [{path: 'templates/restored.html', size: 8, executable: false}],
    };
    application.archiveFileName = 'backup.cftar';
    return application.updateComplete;
  });
  await expect(page.getByRole('heading', {name: 'Configuration backups'})).toBeVisible();
  const backups = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Configuration backups'}),
  });
  const resources = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Managed resources'}),
  });
  await expect(backups).toContainText('backup.cftar');
  await expect(backups).toContainText('CFtar v1 · 1 entry');
  await expect(backups).toContainText('templates/restored.html');
  await expect(backups).not.toContainText('pki/trust/live.pem');
  await expect(resources).toContainText('pki/trust/live.pem');
  await expect(resources).not.toContainText('templates/restored.html');
  await expect(resources.getByLabel('Managed resource path')).toHaveCount(0);
  await expect(page.getByRole('heading', {name: 'Trust and signatures'})).toHaveCount(0);
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await page.getByRole('button', {name: 'Trust', exact: true}).click();
  await page.getByRole('group', {name: 'Trust', exact: true})
    .getByRole('button', {name: /default Certificate authority/i}).click();
  const authorityEditor = page.getByRole('dialog', {name: 'Edit default'});
  await expect(authorityEditor.getByLabel('CA path', {exact: true}))
    .toHaveValue('/etc/smithproxy/default-ca.pem');
});

test('mounts only the active system cards and restores expanded diagnostics', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const select = (name: string) => page.getByRole('button', {name, exact: true}).click();
  const grid = page.locator('.system-grid[data-view]');
  const checkCards = async (view: string) => {
    await expect(grid.locator(`:scope > [data-system-section="${view}"]`).first()).toBeVisible();
    await expect(grid.locator(`:scope > [data-system-section]:not([data-system-section="${view}"])`)).toHaveCount(0);
  };
  await select('System');
  await checkCards('configuration');
  await select('Operations');
  await checkCards('operations');
  const diagnostics = grid.locator('details.management-diagnostics');
  await diagnostics.locator('summary').click();
  await expect(diagnostics).toHaveAttribute('open', '');
  await select('System settings');
  await checkCards('settings');
  await select('Integrations');
  await checkCards('integrations');
  await select('Administrators');
  await checkCards('administrators');
  await select('Operations');
  await expect(diagnostics).toHaveAttribute('open', '');
});

test('organizes operational surfaces into focused administrator views', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');

  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  const interfaces = page.getByRole('region', {name: 'Network interfaces'});
  await expect(interfaces).toBeVisible();
  await expect(interfaces).toContainText('3 interfaces · 5 addresses (3 IPv4 · 2 IPv6)');
  const inventory = interfaces.getByRole('table', {name: 'Observed network interfaces'});
  await expect(inventory.getByRole('row').filter({hasText: 'lan0'})).toContainText('Inside');
  await expect(inventory.getByRole('row').filter({hasText: 'lan0'})).toContainText('192.0.2.10/24');
  await expect(inventory.getByRole('row').filter({hasText: 'wan0'})).toContainText('Default-route uplink');
  await expect(inventory.getByRole('row').filter({hasText: 'wan0'})).toContainText('2001:db8::2/64');
  const synchronizationDiagnostics = interfaces.locator('details.diagnostic-section').filter({
    hasText: 'Synchronization diagnostics',
  });
  await expect(synchronizationDiagnostics).not.toHaveAttribute('open', '');
  await synchronizationDiagnostics.locator('summary').click();
  await expect(synchronizationDiagnostics).toContainText('Event datagrams15');
  await expect(page.getByRole('region', {name: 'Neighborhood activity'})).toHaveCount(0);
  await page.getByRole('button', {name: 'Neighborhood', exact: true}).click();
  await expect(page.getByRole('region', {name: 'Neighborhood activity'})).toBeVisible();

  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'TLS cache', exact: true}).click();
  await expect(page.getByRole('region', {name: 'TLS interception cache'})).toBeVisible();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  await expect(page.getByRole('region', {name: 'Session activity'})).toBeVisible();

  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  await page.getByRole('button', {name: 'Management audit', exact: true}).click();
  await expect(page.getByRole('list', {name: 'Management audit'})).toBeVisible();
  await expect(page.getByRole('list', {name: 'Operational events'})).toHaveCount(0);

  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Startup & backups', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Augment overlays'})).toHaveCount(0);
  await expect(page.getByRole('heading', {name: 'Background operations'})).toHaveCount(0);
  await page.getByRole('button', {name: 'Operations', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Background operations'})).toBeVisible();
  const diagnostics = page.locator('details.management-diagnostics');
  await expect(page.getByRole('heading', {name: 'Augment overlays'})).toHaveCount(0);
  await diagnostics.locator('summary').click();
  await expect(page.getByRole('heading', {name: 'Augment overlays'})).toBeVisible();
  await expectNoWcagViolations(page);
});

test('keeps interface rules editable without inventing synchronization results', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.route('**/api/v1/network/interfaces/summary', route => route.fulfill({status: 503}));
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();

  const panel = page.getByRole('region', {name: 'Network interfaces'});
  await expect(panel.getByRole('status')).toContainText('No successful sample');
  await expect(panel.getByRole('status')).not.toContainText('values are not current');
  await expect(panel.getByText('Synchronization diagnostics')).toHaveCount(0);
  await expect(panel.getByRole('table', {name: 'Observed network interfaces'})).toHaveCount(0);
  await expect(panel.getByRole('table', {name: 'Configured interface roles'})).toBeVisible();
  await expect(panel.getByRole('button', {name: 'Edit role rules'})).toBeEnabled();
});

test('does not report invalid interface synchronization as healthy', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', interfaceRolesValid: false, interfaceSynchronizationErrors: 2,
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();

  const heading = page.getByRole('region', {name: 'Network interfaces'}).locator('.runtime-heading').first();
  await expect(heading).toContainText('Invalid role map');
  await expect(heading.locator('time')).toHaveCount(0);
  await expect(heading).not.toContainText('Ready');
  await page.setViewportSize({width: 390, height: 844});
  const inventory = page.getByRole('table', {name: 'Observed network interfaces'});
  expect(await inventory.evaluate(node => node.scrollWidth - node.clientWidth)).toBe(0);
  await expect(inventory.getByText('2001:db8::2/64')).toBeVisible();

  const diagnostics = page.locator('details.diagnostic-section').filter({
    hasText: 'Synchronization diagnostics',
  });
  await expect(diagnostics.locator('summary')).toContainText('Invalid role map');
  await expect(diagnostics.locator('summary')).not.toContainText('Healthy');
  await diagnostics.locator('summary').click();
  await expect(diagnostics).toContainText('Role validityInvalid');
  await expect(diagnostics).toContainText('Errors2');
});

test('dates cached event and audit records until history recovers', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', jobFailure: true}, true);
  let offline = false;
  for (const endpoint of ['events', 'audit']) {
    await page.route(`**/api/v1/${endpoint}/recent`, route => offline ? route.fulfill({status: 503}) : route.fallback());
  }
  await page.route('**/api/v1/events', route => route.fulfill({status: 204}));
  await page.goto('/');
  const click = (name: string) => page.getByRole('button', {name, exact: true}).click();
  const badge = page.locator('.logs-nav-item .nav-badge');
  const logs = page.locator('.logs-content');
  const timestamp = logs.locator('.metrics-message time');
  const refresh = () => page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(badge).toHaveText('1');
  await click('Logs');
  await expect(logs.getByRole('list')).toBeVisible();

  offline = true;
  await refresh();
  await expect(timestamp).toBeVisible();
  await expect(badge).toHaveCount(0);
  await logs.getByRole('searchbox').fill('config-refresh.failed');
  await expect(logs.getByRole('list')).toContainText('Configuration refresh did not converge');
  await click('Management audit');
  await expect(timestamp).toBeVisible();
  await expect(logs.getByRole('list')).toBeVisible();

  offline = false;
  await refresh();
  await expect(badge).toHaveText('1');
  await expect(timestamp).toHaveCount(0);
  await click('Operational events');
  await expect(timestamp).toHaveCount(0);
  await expect(logs.getByRole('searchbox')).toHaveValue('config-refresh.failed');
});

test('uses the Logs navigation badge only for events requiring attention', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', jobFailure: true}, true);
  await page.goto('/');

  const badge = page.locator('.logs-nav-item .nav-badge');
  await expect(badge).toHaveText('1');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  await expect(page.getByRole('list', {name: 'Operational events'})).toContainText(
    'Configuration refresh did not converge',
  );
});

test('keeps unrelated logging changes out of the listener preview', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [{path: 'settings.log_file', value: '/var/log/next.log'}],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  const cards = page.locator('.system-grid[data-view="settings"]');
  await expect(cards.getByText('/var/log/next.log')).toBeVisible();
  await expect(cards.getByText('Pending', {exact: true})).toHaveCount(1);
  await expect(cards.getByRole('heading', {name: 'Logging and payloads'})).toContainText('Pending');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Listeners', exact: true}).click();
  const configured = page.getByRole('region', {name: 'Configured network listeners'});
  await expect(configured.getByRole('table', {name: 'Configured ingress modes'})).toBeVisible();
  await expect(configured.getByText('Pending', {exact: true})).toHaveCount(0);
});

test('projects pending listener settings into Network and opens their real editor', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'settings.ssl_port', value: 5443},
      {path: 'settings.ssl_workers', value: 8},
      {path: 'settings.accept_socks', value: true},
      {path: 'settings.socks.proxy_authorization', value: true},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Listeners', exact: true}).click();

  const configured = page.getByRole('region', {name: 'Configured network listeners'});
  const tls = configured.getByRole('table', {name: 'Configured listener ports and workers'})
    .getByRole('row', {name: /^TLS /u});
  await expect(tls.getByRole('cell').nth(1)).toHaveText('5443 Was: 50443');
  await expect(tls.getByRole('cell').nth(2)).toHaveText('8 Was: 4');
  const socks = configured.getByRole('table', {name: 'Configured ingress modes'})
    .getByRole('row').filter({hasText: 'SOCKS'});
  await expect(socks).toContainText('Enabled');
  await expect(socks).toContainText('Authentication required');
  await expect(socks.locator('.listener-before')).toHaveText(['Was: Disabled', 'Was: Anonymous access']);
  await expect(configured.locator('.listener-before')).toHaveCount(4);
  await expect(tls.getByText('Pending', {exact: true})).toBeVisible();
  await expect(socks.getByText('Pending', {exact: true})).toBeVisible();
  await expect(configured.getByText('Pending', {exact: true})).toHaveCount(2);

  await page.setViewportSize({width: 320, height: 800});
  for (const selector of ['.content', '.network-config-table']) {
    const overflow = await page.locator(selector).evaluateAll(tables =>
      tables.filter(el => el.scrollWidth > el.clientWidth + 1).map(el => el.scrollWidth - el.clientWidth));
    expect(overflow).toEqual([]);
  }
  const status = socks.locator('.status');
  expect(await status.evaluate(el => {
    const text = document.createRange();
    text.selectNodeContents(el);
    return text.getClientRects().length;
  })).toBe(1);
  await page.setViewportSize({width: 1280, height: 800});
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  for (const [action, section, field] of [
    ['Edit workers', 'Worker capacity', 'TLS workers'],
    ['Edit traffic admission', 'Traffic admission', 'SOCKS listener'],
  ]) {
    const trigger = configured.getByRole('button', {name: action});
    await trigger.click();
    await expect(editor.getByRole('group', {name: section})).toBeInViewport();
    await expect(editor.getByLabel(field, {exact: true})).toBeInViewport();
    await page.keyboard.press('Escape');
    await expect(trigger).toBeFocused();
  }
  await configured.getByRole('button', {name: 'Edit ports'}).click();
  await expect(editor.getByRole('group', {name: 'Listener endpoints'})).toBeInViewport();
  await expect(editor.getByLabel('TLS port', {exact: true})).toHaveValue('5443');
  await expect(editor.getByLabel('TLS workers', {exact: true})).toHaveValue('8');
  await expect(editor.getByLabel('SOCKS listener')).toHaveValue('true');
  await expect(editor.getByLabel('Require SOCKS authentication')).toHaveValue('true');
});

for (const [condition, options, expected] of [
  ['delayed sample', {collectorLastSuccessAgeMs: 200_000}, 'Interface data delayed'],
  ['invalid snapshot', {interfaceSnapshotValid: false}, 'Invalid interface snapshot'],
  ['sync error', {interfaceSynchronizationErrors: 1}, 'Interface synchronization errors'],
  ['unmatched name', {initialDraftChanges: [{path: 'networking.interfaces', value: ['missing0']}]}, 'No current interface matches'],
] satisfies Array<[string, Partial<MockState>, string]>) {
  test(`distinguishes Networkd topology results for ${condition}`, async ({page}) => {
    await mockSystemApi(page, {smithproxy: 'ready', ...options}, true);
    await page.goto('/');
    await page.getByRole('button', {name: 'Network', exact: true}).click();
    await page.getByRole('button', {name: 'Interception', exact: true}).click();
    const summary = page.getByRole('region', {name: 'Network interception'});
    const match = summary.getByRole('row', {name: /Current interface match/});
    await expect(match.getByRole('cell')).toHaveText(expected);
    await page.setViewportSize({width: 320, height: 800});
    expect(await summary.evaluate(node => node.getBoundingClientRect().right <= innerWidth)).toBe(true);
    await expect(match.getByRole('cell')).toBeInViewport({ratio: 0.99});
  });
}

test('edits the complete Networkd configuration through one controlled draft', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interception', exact: true}).click();

  const summary = page.getByRole('region', {name: 'Network interception'});
  await expect(summary.getByRole('row', {name: /Interface scope/})).toContainText('Internal routes (−)');
  await expect(summary).toContainText('smithproxy_networkd');
  await expect(summary.getByRole('row', {name: /Plain TCP ports/u})).toContainText('All');
  await expect(summary.getByRole('row', {name: /^TLS ports/u})).toContainText('443');
  await expect(summary.getByRole('row', {name: /Tenant ranges/u})).toContainText('10.0.0.0/8');
  await expect(summary.getByRole('table', {name: 'Effective interception bypass rules'}))
    .toContainText('10.0.0.0/8');
  await expect(summary.getByRole('row', {name: /Current interface match/u})).toContainText('lan0');
  await expect(summary.getByRole('row', {name: /Current interface match/u})).not.toContainText('wan0');
  await summary.getByRole('button', {name: 'Edit interception'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Network interception'});
  await expect(editor.locator('.scope-note').filter({hasText: 'controlled Networkd restart'})).toBeVisible();
  await editor.getByLabel('Table name').fill('edge-networkd');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText(/letters, numbers, or underscores/u)).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(0);
  await editor.getByLabel('Table name').fill('edge_networkd');
  await editor.getByLabel('Control socket override').fill('relative.sock');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText(/must be empty or an absolute path/u)).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(0);
  await editor.getByLabel('Control socket override').fill('/run/smithproxy-networkd/edge.sock');
  await editor.getByLabel('Tenant index').fill('7');
  const tenantRanges = editor.getByRole('group', {name: 'Tenant ranges'});
  await tenantRanges.getByRole('textbox').first().fill('not-a-network');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText(/must be an IPv4 or IPv6 network in CIDR notation/u)).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(0);
  await tenantRanges.getByRole('textbox').first().fill('10.7.0.0/16');
  await tenantRanges.getByRole('button', {name: 'Add tenant range'}).click();
  await tenantRanges.getByRole('textbox').nth(1).fill('2001:db8:7::/48');
  await editor.getByRole('button', {name: 'Default routes (+)', exact: true}).click();
  const interfaces = editor.getByRole('group', {name: 'Interface selectors'});
  await expect(interfaces.getByRole('textbox')).toHaveValue('+');

  await editor.getByLabel('Rule placement').selectOption('after');
  await interfaces.getByRole('textbox').fill('lan0');
  await interfaces.getByRole('button', {name: 'Add interface selector'}).click();
  await interfaces.getByRole('textbox').nth(1).fill('wan0');
  const tcpPorts = editor.getByRole('group', {name: 'Plain TCP ports'});
  await tcpPorts.getByRole('button', {name: 'Add port'}).click();
  await tcpPorts.getByRole('textbox').nth(1).fill('8080');
  await editor.getByLabel('Routing priority').fill('0');
  await editor.getByRole('button', {name: 'Save to draft'}).click();

  await expect(editor.getByText('Routing priority must be a whole number from 1 through 32765.')).toBeVisible();
  await expect(editor.getByLabel('Routing priority')).toBeFocused();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(0);
  await editor.getByLabel('Routing priority').fill('100');
  await editor.getByLabel('Routing table').fill('1000');
  await editor.locator('#networking-bypass-0-destination').fill('2001:db8::10');
  await editor.locator('#networking-bypass-0-port').fill('8443');
  await editor.getByRole('button', {name: 'Save to draft'}).click();

  await expect(editor.getByText(/networks from the same IP family/i)).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(0);
  await editor.locator('#networking-bypass-0-destination').fill('192.0.2.10');
  await editor.locator('#networking-bypass-0-port').fill('0');
  await editor.getByRole('button', {name: 'Save to draft'}).click();

  await expect(editor.getByText(/port from 1 through 65535/i)).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(0);
  await editor.locator('#networking-bypass-0-port').fill('8443');
  await editor.getByRole('button', {name: 'Save to draft'}).click();

  await expect.poll(() => state.draftMutationBatches).toHaveLength(1);
  expect(state.draftMutationBatches![0]).toEqual(expect.arrayContaining([
    {path: 'networking.table', value: 'edge_networkd'},
    {path: 'networking.control_socket', value: '/run/smithproxy-networkd/edge.sock'},
    {path: 'networking.tenant_index', value: 7},
    {path: 'networking.tenant_ranges', value: ['10.7.0.0/16', '2001:db8:7::/48']},
    {path: 'networking.placement', value: 'after'},
    {path: 'networking.interfaces', value: ['lan0', 'wan0']},
    {path: 'networking.tcp_ports', value: [80, 8080]},
    {path: 'networking.routing_table', value: 1000},
    {path: 'networking.bypass.[0].port', value: 8443},
  ]));
  await expect(summary.getByRole('row', {name: /Firewall table/u})).toContainText(
    'after existing rules',
  );
  await expect(summary.getByRole('row', {name: /Interface scope/u})).toContainText('lan0, wan0');
  await expect(summary.getByRole('row', {name: /Plain TCP ports/u})).toContainText('All');
  await expect(summary.getByRole('table', {name: 'Draft interception bypass rules'})).toContainText('8443');
  await expect(summary.getByRole('status')).toHaveText('Draft preview');
  await expect(summary).toContainText('edge_networkd');
  await expect(summary).toContainText('/run/smithproxy-networkd/edge.sock');
  await expect(summary.getByRole('row', {name: /Tenant index/})).toContainText('7');
  await summary.getByRole('button', {name: 'Show current'}).click();
  await expect(summary.getByRole('status')).toHaveText('Current configuration');
  await expect(summary).toContainText('smithproxy_networkd');
  await expect(summary).toContainText('/run/networkd/control.sock');
  await expect(summary.getByRole('row', {name: /Tenant index/})).toContainText('3');
  await expect(summary.getByRole('row', {name: /Current interface match/})).not.toContainText('wan0');
  await expect(summary.getByRole('table', {name: 'Effective interception bypass rules'})).toContainText('443');
  await summary.getByRole('button', {name: 'Show draft'}).click();
  await expect(summary.getByRole('row', {name: /Current interface match/})).toContainText('wan0');
  expect(state.draftMutationBatches).toHaveLength(1);
});

test('shows pending numeric Networkd lists when the persistent lists are empty', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    emptyNetworkingPortLists: true,
    initialDraftChanges: [{path: 'networking.dtls_ports', value: [4444]}],
  }, true, false);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interception', exact: true}).click();

  const summary = page.getByRole('region', {name: 'Network interception'});
  await expect(summary.getByRole('row', {name: /^DTLS ports/u})).toContainText('4444');
  await summary.getByRole('button', {name: 'Edit draft'}).click();

  const editor = page.getByRole('dialog', {name: 'Edit Network interception'});
  const dtlsPorts = editor.getByRole('group', {name: 'DTLS ports'});
  await expect(dtlsPorts.getByRole('textbox')).toHaveValue('4444');
  await expect(dtlsPorts.getByRole('textbox')).toHaveAttribute('readonly', '');
  await expect(dtlsPorts.getByText('None configured')).toHaveCount(0);
});

test('protects unfinished Networkd rules and resets only staged fields', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, draftMutationBatches: [],
    structuralCollections: ['networking.bypass'], structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interception', exact: true}).click();
  await page.getByRole('button', {name: 'Edit interception'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Network interception'});
  const source = editor.getByLabel('New source');
  const destination = editor.getByLabel('New destination', {exact: true});
  const port = editor.getByLabel('New destination port');
  const save = editor.getByRole('button', {name: 'Save to draft'});
  await port.fill('8443');
  await save.click();
  await expect(source).toBeFocused();
  await expect(port).toHaveValue('8443');
  await editor.getByRole('button', {name: 'Clear new rule'}).click();
  await expect(port).toHaveValue('443');
  await editor.getByLabel('Routing priority').fill('9000');
  await source.fill('10.1.0.0/16');
  await destination.fill('192.0.2.20');
  await save.click();
  const add = editor.getByRole('button', {name: 'Add bypass rule'});
  await expect(add).toBeFocused();
  expect(state.draftMutationBatches).toEqual([]);
  expect(state.structuralMutationRequests).toEqual([]);
  await add.click();
  await expect(source).toHaveValue('');
  await expect(destination).toHaveValue('');
  await expect(port).toHaveValue('443');
  await expect(add).toBeFocused();
  expect(state.structuralMutationRequests).toHaveLength(1);
  expect(state.structuralMutationRequests![0]!.operation).toMatchObject({
    op: 'create', collection: 'networking.bypass',
    fields: {source: '10.1.0.0/16', destination: '192.0.2.20', port: 443},
  });
  await expect(editor.getByText('Unsaved changes', {exact: true})).toBeVisible();
  await save.click();
  await expect(editor).toHaveCount(0);
  expect(state.draftMutationBatches).toEqual([[{path: 'networking.routing_priority', value: 9000}]]);
});

test('preserves Networkd rule edits across reordering and removal of another rule', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, draftMutationBatches: [], secondBypassRule: true,
    structuralCollections: ['networking.bypass'], structuralMutationRequests: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interception', exact: true}).click();
  await page.getByRole('button', {name: 'Edit interception'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Network interception'});
  const ports = editor.getByLabel('Destination port', {exact: true});
  await ports.last().fill('8080');
  await editor.getByRole('button', {name: 'Move bypass rule up'}).last().click();
  await expect(ports.first()).toHaveAttribute('id', 'networking-bypass-1-port');
  await expect(ports.first()).toHaveValue('8080');
  await editor.getByRole('button', {name: 'Delete', exact: true}).last().click();
  await editor.getByRole('button', {name: 'Confirm delete', exact: true}).click();
  await expect(ports).toHaveCount(1);
  await expect(ports.first()).toHaveValue('8080');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches).toEqual([[
    {path: 'networking.bypass.[1].port', value: 8080},
  ]]);
});

test('keeps scalar Networkd edits independent from a pending bypass deletion', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, draftMutationBatches: [],
    structuralCollections: ['networking.bypass'], structuralMutationRequests: [],
    configRevision: `sha256:${'1'.repeat(64)}`,
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interception', exact: true}).click();

  const summary = page.getByRole('region', {name: 'Network interception'});
  await summary.getByRole('button', {name: 'Edit interception'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Network interception'});
  await editor.getByRole('button', {name: 'Delete', exact: true}).click();
  await editor.getByRole('button', {name: 'Confirm delete', exact: true}).click();

  await expect.poll(() => state.structuralMutationRequests?.length).toBe(1);
  expect(state.structuralMutationRequests![0]!.operation).toMatchObject({
    op: 'delete', collection: 'networking.bypass', entity_id: 'network-bypass-0',
  });
  await expect(editor.locator('#networking-bypass-0-source')).toHaveCount(0);
  await expect(editor.getByText('No interception bypass rules are configured.')).toBeVisible();

  await editor.getByLabel('Routing priority').fill('9000');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches?.length).toBe(1);
  expect(state.draftMutationBatches![0]).toContainEqual({
    path: 'networking.routing_priority', value: 9000,
  });
  expect(state.draftMutationBatches![0]!.some(change =>
    change.path.startsWith('networking.bypass.'))).toBe(false);
  await expect(summary.getByText('No bypass rules are configured.')).toHaveCount(1);
  await summary.getByRole('button', {name: 'Show current'}).click();
  await expect(summary.getByRole('table', {name: 'Effective interception bypass rules'})).toContainText('192.0.2.10');
  await summary.getByRole('button', {name: 'Show draft'}).click();
  await expect(summary.getByText('No bypass rules are configured.')).toHaveCount(1);
  expect(state.structuralMutationRequests).toHaveLength(1);
});

test('materializes absent nested settings groups through editable defaults', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready',
    absentSettingsGroups: ['cli', 'tuning', 'http_api', 'webhook'],
    draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  const trafficCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Traffic admission'}),
  });
  await trafficCard.getByRole('button', {name: 'Open traffic settings'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});

  await expect(editor.getByText(/Defaults are shown for absent settings groups/i)).toContainText(
    'cli, tuning, http_api, webhook',
  );
  await expect(editor.getByLabel('Plaintext port')).not.toHaveAttribute('readonly', '');
  await expect(editor.getByLabel('SSH port', {exact: true})).not.toHaveAttribute('readonly', '');
  await expect(editor.getByLabel('Initial host buffer (bytes)')).not.toHaveAttribute('readonly', '');
  await expect(editor.getByLabel('API port')).not.toHaveAttribute('readonly', '');
  const apiKeys = editor.getByRole('group', {name: 'HTTP API keys'});
  await expect(apiKeys.getByRole('button', {name: 'Add API key'})).toBeEnabled();
  await expect(editor.getByLabel('Webhook', {exact: true})).toBeEnabled();

  await editor.getByLabel('Policy failure').selectOption('true');
  await editor.getByLabel('SSH port', {exact: true}).fill('2201');
  await apiKeys.getByLabel('HTTP API key value 1', {exact: true}).fill('first-administrator-key');
  await editor.getByLabel('Webhook', {exact: true}).selectOption('true');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches?.length).toBe(1);
  expect(state.draftMutationBatches![0]).toEqual(expect.arrayContaining([
    {path: 'settings.policy_fail_open', value: true},
    {path: 'settings.cli.ssh.port', value: 2201},
    {path: 'settings.http_api.keys', value: ['first-administrator-key']},
    {path: 'settings.webhook.enabled', value: true},
  ]));
});

test('shows identical listener ports and worker modes across System and Network', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', workerOverrides: {socks: -1},
    initialDraftChanges: [
      {path: 'settings.quic_workers', value: -1},
      {path: 'settings.dtls_port', value: 51443},
      {path: 'settings.socks_port', value: 1081},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  const workers = page.getByRole('article').filter({hasText: 'Worker pools'});
  await expect(workers).toContainText('UDP / DTLS / QUIC1 / 1 / Disabled');
  await expect(workers).toContainText('SOCKS / CONNECTLegacy (-1) / 1');
  const ports = page.getByRole('article').filter({hasText: 'Listener endpoints'});
  await expect(ports).toContainText('UDP / DTLS / QUIC50080 / 51443 / 443');
  await expect(ports).toContainText('SOCKS / CONNECT1081 / 3128');

  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Listeners', exact: true}).click();
  const table = page.getByRole('table', {name: 'Configured listener ports and workers'});
  await expect(table.getByRole('row', {name: /^DTLS /u}).getByRole('cell').nth(1)).toHaveText('51443 Was: 50443');
  await expect(table.getByRole('row', {name: /^SOCKS /u}).getByRole('cell').nth(1)).toHaveText('1081 Was: 1080');
  await expect(table.getByRole('row', {name: /^SOCKS /u})).toContainText('Legacy (-1)');
  await expect(table.getByRole('row', {name: /^QUIC /u})).toContainText('Disabled');
});

test('preserves legacy worker values while enforcing pinned worker semantics', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', workerOverrides: {socks: -1}, draftMutationBatches: [],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  const trafficCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Traffic admission'}),
  });
  await trafficCard.getByRole('button', {name: 'Open traffic settings'}).click();
  let editor = page.getByRole('dialog', {name: 'Edit System settings'});

  await expect(editor.getByLabel('Plaintext workers')).toHaveAttribute('min', '0');
  await expect(editor.getByLabel('SOCKS workers')).toHaveAttribute('min', '0');
  await expect(editor.getByLabel('SOCKS workers')).toHaveValue('-1');
  await expect(editor.getByLabel('QUIC workers')).toHaveAttribute('min', '-1');
  await expect(editor.getByLabel('QUIC workers')).toHaveAttribute('max', '1');
  await expect(editor.getByText(/QUIC alone uses -1 to disable/i)).toBeVisible();

  await editor.getByLabel('Policy failure').selectOption('true');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches).toEqual([[
    {path: 'settings.policy_fail_open', value: true},
  ]]);

  await expect(editor).not.toBeVisible();
  await page.getByRole('button', {name: 'Integrations', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Webhook integration'})).toBeVisible();
  await expect(page.getByText('Draft values · not applied yet')).not.toBeVisible();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();
  await trafficCard.getByRole('button', {name: 'Open traffic settings'}).click();
  editor = page.getByRole('dialog', {name: 'Edit System settings'});

  await editor.getByLabel('Plaintext workers').fill('-1');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText(/Worker counts must use 0 or more/i)).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(1);

  await editor.getByLabel('Plaintext workers').fill('2');
  await editor.getByLabel('QUIC workers').fill('2');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(editor.getByText(/QUIC accepts -1, 0, or 1/i)).toBeVisible();
  await expect.poll(() => state.draftMutationBatches).toHaveLength(1);

  await editor.getByLabel('QUIC workers').fill('1');
  await editor.getByLabel('TLS workers', {exact: true}).fill('8');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches).toEqual([
    [{path: 'settings.policy_fail_open', value: true}],
    [
      {path: 'settings.ssl_workers', value: 8},
      {path: 'settings.quic_workers', value: 1},
    ],
  ]);
});

test('shows and saves the complete typed system and capture configuration', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'System settings', exact: true}).click();

  const certificateCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Certificate resources'}),
  });
  await expect(certificateCard).toContainText('CA passwordConfigured');
  await expect(page.getByText('private-ca-password', {exact: true})).toHaveCount(0);

  const trafficCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Traffic admission'}),
  });
  await trafficCard.getByRole('button', {name: 'Open traffic settings'}).click();
  const settingsEditor = page.getByRole('dialog', {name: 'Edit System settings'});
  const sectionNavigation = settingsEditor.getByRole('navigation', {name: 'System settings sections'});
  await expect(sectionNavigation).toBeVisible();
  await sectionNavigation.getByRole('button', {name: 'Management API'}).click();
  await expect(settingsEditor.getByRole('group', {name: 'Management API'})).toBeInViewport();
  for (const group of [
    'Traffic admission', 'Worker capacity', 'Listener endpoints', 'Logging and payloads',
    'Local administration', 'Name resolution', 'Certificate resources', 'Supporting resources',
    'Performance tuning', 'Management API', 'Webhook integration',
  ]) {
    await expect(settingsEditor.getByRole('group', {name: group})).toBeVisible();
  }
  const diagnostics = settingsEditor.locator('details.editor-group').filter({hasText: 'Developer diagnostics'});
  await expect(diagnostics).not.toHaveAttribute('open', '');
  await sectionNavigation.getByRole('button', {name: 'Diagnostics'}).click();
  await expect(diagnostics).toHaveAttribute('open', '');
  await expect(diagnostics).toBeInViewport();
  await expect(settingsEditor.getByLabel('Socket event logging')).toBeVisible();
  await expect(settingsEditor.getByLabel('Plaintext port')).toHaveAttribute('min', '1024');
  await expect(settingsEditor.getByLabel('QUIC port')).toHaveAttribute('min', '1');
  await expect(settingsEditor.getByLabel('Log level', {exact: true})).toHaveAttribute('max', '8');
  await expect(settingsEditor.getByLabel('Syslog facility')).toHaveAttribute('max', '32');
  await expect(settingsEditor.getByLabel('Syslog level')).toHaveAttribute('max', '8');
  await expect(settingsEditor.getByLabel('SSH port', {exact: true})).toHaveAttribute('min', '1');
  await expect(settingsEditor.getByLabel('API port')).toHaveAttribute('min', '1024');
  await expect(settingsEditor.getByLabel('API port')).toHaveAttribute('max', '65535');
  await expect(settingsEditor.getByLabel('OCSP status TTL (seconds)')).not.toHaveAttribute('readonly', '');
  await expect(settingsEditor.getByLabel('CRL status TTL (seconds)')).not.toHaveAttribute('readonly', '');
  await expect(settingsEditor.getByLabel('Protect local destinations')).toHaveValue('true');
  await expect(settingsEditor.getByLabel('Require SOCKS authentication')).toHaveValue('false');
  await expect(settingsEditor.getByLabel('Require HTTP CONNECT authentication')).toHaveValue('false');
  await expect(settingsEditor.getByLabel('Certificate password'))
    .toHaveValue('private-ca-password');
  await expect(settingsEditor.getByLabel('Certificate password')).toHaveAttribute('type', 'password');
  const apiKeys = settingsEditor.getByRole('group', {name: 'HTTP API keys'});
  await expect(apiKeys.getByLabel('HTTP API key value 1', {exact: true})).toHaveValue('backend-secret-value');
  await expect(apiKeys.getByLabel('HTTP API key value 1', {exact: true})).toHaveAttribute('type', 'password');
  await settingsEditor.getByLabel('Certificate password').fill('unsaved-private-password');
  await settingsEditor.getByRole('button', {name: 'Show sensitive values'}).click();
  await expect(settingsEditor.getByLabel('Certificate password')).toHaveAttribute('type', 'text');
  await expect(apiKeys.getByLabel('HTTP API key value 1', {exact: true})).toHaveAttribute('type', 'text');
  await expect(settingsEditor.getByLabel('Certificate password')).toHaveValue('unsaved-private-password');
  await settingsEditor.getByRole('button', {name: 'Hide sensitive values'}).click();
  await expect(settingsEditor.getByLabel('Certificate password')).toHaveAttribute('type', 'password');
  await expect(apiKeys.getByLabel('HTTP API key value 1', {exact: true})).toHaveAttribute('type', 'password');
  await expect(settingsEditor.getByLabel('Certificate password')).toHaveValue('unsaved-private-password');
  await settingsEditor.getByLabel('TLS port', {exact: true}).fill('1023');
  await settingsEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(settingsEditor.getByText(/TLS port must be a whole number from 1024 through 65535/i))
    .toBeVisible();
  await expect(settingsEditor.getByLabel('TLS port', {exact: true})).toBeFocused();
  await settingsEditor.getByLabel('Policy failure').selectOption('true');
  await settingsEditor.getByLabel('TLS workers', {exact: true}).fill('8');
  await settingsEditor.getByLabel('TLS port', {exact: true}).fill('5443');
  await settingsEditor.getByLabel('DTLS port', {exact: true}).fill('50444');
  await settingsEditor.getByLabel('SOCKS port', {exact: true}).fill('1081');
  await settingsEditor.getByLabel('API header access').selectOption('true');
  await settingsEditor.getByLabel('API token TTL (seconds)').fill('900');
  await settingsEditor.getByLabel('API port').fill('55580');
  await settingsEditor.getByLabel('OCSP status TTL (seconds)').fill('3600');
  await settingsEditor.getByLabel('CRL status TTL (seconds)').fill('172800');
  await settingsEditor.getByLabel('Refresh tokens on access').selectOption('false');
  await settingsEditor.getByLabel('API bind address').fill('192.0.2.999');
  await settingsEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(settingsEditor.getByText(/API bind address must be a canonical IPv4 address/i)).toBeVisible();
  await expect(settingsEditor.getByLabel('API bind address')).toBeFocused();
  await settingsEditor.getByLabel('API bind address').fill('192.0.2.77');
  await settingsEditor.getByLabel('API bind interface').fill('private-api0');
  await settingsEditor.getByLabel('Socket event logging').selectOption('true');
  await settingsEditor.getByLabel('Log level', {exact: true}).fill('7');
  await settingsEditor.getByLabel('SSH port', {exact: true}).fill('50001');
  await settingsEditor.getByLabel('Thread-pool task logging').selectOption('true');
  await settingsEditor.getByLabel('SOCKS IP-version mixing').selectOption('false');
  await settingsEditor.getByLabel('SOCKS prefer IPv6').selectOption('true');
  await settingsEditor.getByLabel('Protect local destinations').selectOption('false');
  await settingsEditor.getByLabel('Require SOCKS authentication').selectOption('true');
  await settingsEditor.getByLabel('Require HTTP CONNECT authentication').selectOption('true');
  const nameservers = settingsEditor.getByRole('group', {name: 'Nameservers'});
  await nameservers.getByRole('button', {name: 'Add nameserver'}).click();
  await nameservers.getByLabel('Nameserver 3', {exact: true}).fill('bad resolver');
  await settingsEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(settingsEditor.getByText(/Nameserver 3 must be a bounded host or address/i)).toBeVisible();
  await expect(nameservers.getByLabel('Nameserver 3', {exact: true})).toBeFocused();
  await nameservers.getByLabel('Nameserver 3', {exact: true}).fill('resolver.example');
  const quickPorts = settingsEditor.getByRole('group', {name: 'UDP quick ports'});
  await quickPorts.getByRole('button', {name: 'Add udp quick port'}).click();
  await quickPorts.getByLabel('UDP quick port 2', {exact: true}).fill('53');
  await quickPorts.getByRole('button', {name: 'Add udp quick port'}).click();
  await quickPorts.getByLabel('UDP quick port 3', {exact: true}).fill('443');
  const apiAllowedClients = settingsEditor.getByRole('group', {name: 'HTTP API allowed clients'});
  await apiAllowedClients.getByLabel('HTTP API allowed client 1', {exact: true}).fill('127.0.0.1');
  await apiAllowedClients.getByRole('button', {name: 'Add allowed client'}).click();
  await apiAllowedClients.getByLabel('HTTP API allowed client 2', {exact: true}).fill('192.0.2.0/24');
  await apiAllowedClients.getByRole('button', {name: 'Add allowed client'}).click();
  await apiAllowedClients.getByLabel('HTTP API allowed client 3', {exact: true}).fill('198.51.100.8');
  await apiAllowedClients.getByRole('button', {name: 'Remove HTTP API allowed client 3'}).click();
  await expect(apiAllowedClients.getByLabel('HTTP API allowed client 3', {exact: true})).toHaveCount(0);
  await settingsEditor.getByLabel('Log file', {exact: true}).fill('/var/log/test-next.log');
  await settingsEditor.getByLabel('Syslog server').fill('logs.example.test');
  await settingsEditor.getByLabel('Certificates path').fill('/srv/certs-next');
  await settingsEditor.getByLabel('Message assets').fill('/srv/messages-next');
  await settingsEditor.getByLabel('Webhook URL').fill('https://hooks.example.test/smithproxy');
  await settingsEditor.getByLabel('Sift payload limit per direction').fill('524288');
  await settingsEditor.getByLabel('Synchronous webhook delivery').selectOption('true');
  await settingsEditor.getByLabel('Sift LoreD mode').selectOption('required');
  await settingsEditor.getByLabel('Include observed URLs in LoreD requests').selectOption('true');
  await settingsEditor.getByLabel('Sift URL').fill('http://private-sift.test/webhook');
  await settingsEditor.getByLabel('Sift tenant ID').fill('private-tenant');
  await settingsEditor.getByLabel('Sift instance ID').fill('private-instance');
  await settingsEditor.getByLabel('Webhook host ID').fill('private-host');
  await settingsEditor.getByLabel('Webhook bind interface').fill('private-webhook0');
  await settingsEditor.getByLabel('Initial host buffer (bytes)').fill('4096');
  await settingsEditor.getByLabel('QUIC listener receive buffer (bytes)').fill('2097152');
  await settingsEditor.getByLabel('QUIC inbox packets per worker').fill('8192');
  await settingsEditor.getByLabel('QUIC inbox bytes per worker').fill('33554432');
  await settingsEditor.getByLabel('Neighbor cache entries').fill('9000');
  await settingsEditor.getByLabel('CT log list update URL').fill('https://ct.example/list');
  await settingsEditor.getByLabel('Certificate transparency log file').fill('/private/ct-log.cnf');
  await settingsEditor.getByLabel('Custom certificate fallback directory')
    .fill('/var/lib/smithproxy/custom-certs-next');
  await settingsEditor.getByLabel('CA bundle file').fill('/private/ca-bundle.pem');
  await settingsEditor.getByLabel('Administration group').fill('private-admins');
  await settingsEditor.getByLabel('Certificate password').fill('new-private-password');
  await settingsEditor.getByLabel('CA bundle path').fill('');
  await apiKeys.getByLabel('HTTP API key value 1', {exact: true}).fill('new-api-key');
  await apiKeys.getByRole('button', {name: 'Add API key'}).click();
  await apiKeys.getByLabel('HTTP API key value 2', {exact: true}).fill('new-api-key');
  await settingsEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(settingsEditor.getByText(/HTTP API key value 2 duplicates an earlier key/i)).toBeVisible();
  await expect(apiKeys.getByLabel('HTTP API key value 2', {exact: true})).toBeFocused();
  await apiKeys.getByLabel('HTTP API key value 2', {exact: true}).fill('overlap-api-key');
  await apiKeys.getByRole('button', {name: 'Add API key'}).click();
  await apiKeys.getByLabel('HTTP API key value 3', {exact: true}).fill('discarded-api-key');
  await apiKeys.getByRole('button', {name: 'Remove HTTP API key 3'}).click();
  await expect(apiKeys.getByLabel('HTTP API key value 3', {exact: true})).toHaveCount(0);
  await settingsEditor.getByLabel('proxy module override').fill('8');
  await settingsEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(settingsEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();

  const pendingSystemValues = page.getByRole('status').filter({
    hasText: 'Pending draft values are shown in these cards.',
  });
  await expect(pendingSystemValues).toContainText(
    'Running configuration remains unchanged until you commit the draft.',
  );
  await expect(certificateCard).toContainText('/srv/certs-next');
  await expect(certificateCard).toContainText('/private/ca-bundle.pem');
  await expect(certificateCard).not.toContainText('new-private-password');
  const summaries = page.locator('.system-grid[data-view="settings"]');
  for (const text of ['/var/log/test-next.log', 'logs.example.test', 'private-admins', '/srv/messages-next']) {
    await expect(summaries.getByText(text, {exact: true})).toBeVisible();
  }
  await expect(trafficCard).toContainText('Policy failureFail open');
  await expect(trafficCard).toContainText('Local destinationsAllowed');
  await expect(trafficCard).toContainText('HTTP CONNECTAuthentication required');
  await expect(trafficCard.locator('.danger')).toHaveCount(0);
  await expect(trafficCard.getByText('Pending', {exact: true})).toBeVisible();
  const workerCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Worker pools'}),
  });
  await expect(workerCard).toContainText('Plaintext / TLS2 / 8');
  await expect(workerCard).toContainText('UDP / DTLS / QUIC1 / 1 / Default');
  const listenerCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Listener endpoints'}),
  });
  await expect(listenerCard).toContainText('Plaintext / TLS50080 / 5443');
  const debugCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Debug logging'}),
  });
  await expect(debugCard.getByText('Socket eventsEnabled')).toBeHidden();
  await debugCard.getByRole('heading', {name: 'Debug logging'}).click();
  await expect(debugCard).toContainText('Socket eventsEnabled');
  await page.getByRole('button', {name: 'Administrators', exact: true}).click();
  const apiPosture = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Management access'}),
  });
  await expect(apiPosture).toContainText('EndpointPort 55580');
  await expect(apiPosture.getByRole('status')).toContainText('Draft values');
  await expect(apiPosture).toContainText('Bind address192.0.2.77');
  await expect(apiPosture).toContainText('Bind interfaceprivate-api0');
  await expect(apiPosture).toContainText('API keys2 configured');
  await expect(apiPosture).not.toContainText('overlap-api-key');
  await page.getByRole('button', {name: 'Integrations', exact: true}).click();
  const webhookPosture = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Webhook integration'}),
  });
  await expect(webhookPosture.getByRole('status')).toContainText('Draft values');
  for (const value of [
    'https://hooks.example.test/smithproxy', 'http://private-sift.test/webhook',
    'private-tenant', 'private-instance', 'private-host', 'private-webhook0',
  ]) await expect(webhookPosture.getByText(value, {exact: true})).toBeVisible();
  await page.getByRole('button', {name: 'Captures', exact: true}).click();
  const captureCard = page.getByRole('article').filter({
    has: page.getByRole('heading', {name: 'Capture settings'}),
  });
  await captureCard.getByRole('button', {name: 'Edit'}).click();
  const captureEditor = page.getByRole('dialog', {name: 'Edit Capture settings'});
  await expect(captureEditor.getByRole('group', {name: 'Local capture'})).toBeVisible();
  await expect(captureEditor.getByRole('group', {name: 'Remote capture tunnel'})).toBeVisible();
  await expect(captureEditor.getByRole('group', {name: 'Packet processing'})).toBeVisible();
  await expect(captureEditor.getByLabel('Tunnel type')).toHaveValue('gre');
  await expect(captureEditor.getByLabel('Local quota (MiB)'))
    .toHaveAttribute('max', '8796093022207');
  await captureEditor.getByLabel('Local capture').selectOption('true');
  await captureEditor.getByLabel('Local format').selectOption('smcap');
  await captureEditor.getByLabel('Tunnel TTL').fill('256');
  await captureEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(captureEditor.getByText('Tunnel TTL must be a whole number from 0 through 255.')).toBeVisible();
  await expect(captureEditor.getByLabel('Tunnel TTL')).toBeFocused();
  await captureEditor.getByLabel('Tunnel TTL').fill('32');
  await captureEditor.getByLabel('Session metadata blocks').selectOption('false');
  await captureEditor.getByLabel('Flow statistics blocks').selectOption('true');
  await captureEditor.getByLabel('Transport security blocks').selectOption('false');
  await captureEditor.getByLabel('Protocol lifecycle events').selectOption('true');
  await captureEditor.getByLabel('Local directory').fill('/new/private/captures');
  await captureEditor.getByLabel('Local filename prefix').fill('');
  await captureEditor.getByLabel('Local filename suffix').fill('.draft');
  await captureEditor.getByLabel('Remote destination').fill('192.0.2.43');
  await captureEditor.getByLabel('Bound interface').fill('test0');
  await captureEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(captureEditor).not.toBeVisible();
  await expect(page.getByText(/Draft: \d+ changes?\b/u)).toBeVisible();
  await expect(captureCard).toContainText('Local captureEnabled');
  await expect(captureCard).toContainText('Format / quotasmcap / 1024 MiB');
  await expect(captureCard).toContainText('Local target/new/private/captures');
  await expect(captureCard).toContainText('Filename prefix / suffix(empty) / .draft');
  await expect(captureCard).toContainText('Remote target192.0.2.43');
  await expect(captureCard).toContainText('TTL / bound interface32 / test0');
  await expect(captureCard).toContainText('Session metadataExcluded');
  await expect(captureCard).toContainText('Flow statisticsIncluded');
  await expect(captureCard).toContainText('Transport securityExcluded');
  await expect(captureCard).toContainText('Protocol eventsIncluded');
  await expect(captureCard.getByText('Pending', {exact: true})).toBeVisible();

  await page.getByRole('button', {name: /Review draft · \d+/u}).click();
  const changes = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(changes).toContainText('settings.ssl_workers');
  await expect(changes).toContainText('settings.ssl_port');
  await expect(changes).toContainText('settings.dtls_port');
  await expect(changes).toContainText('settings.custom_cert_fallback_dir');
  await expect(changes).toContainText('captures.options.protocol_events');
  await expect(changes).toContainText('settings.socks_port');
  await expect(changes).toContainText('settings.tpool_log');
  await expect(changes).toContainText('settings.socks.ipver_mixing');
  await expect(changes).toContainText('settings.socks.prefer_ipv6');
  await expect(changes).toContainText('settings.extended_local_destination_protection');
  await expect(changes).toContainText('settings.socks.proxy_authorization');
  await expect(changes).toContainText('settings.http_connect.proxy_authorization');
  await expect(changes).toContainText('settings.log_level');
  await expect(changes).toContainText('settings.cli.ssh.port');
  await expect(changes).toContainText('settings.nameservers');
  await expect(changes).toContainText('settings.udp_quick_ports');
  await expect(changes).toContainText('settings.http_api.allowed_ips');
  await expect(changes).toContainText('settings.http_api.key_timeout');
  await expect(changes).toContainText('settings.http_api.port');
  await expect(changes).toContainText('settings.http_api.key_extend_on_access');
  await expect(changes).toContainText('settings.http_api.bind_address');
  await expect(changes).toContainText('settings.http_api.bind_interface');
  await expect(changes).toContainText('settings.webhook.url');
  await expect(changes).toContainText('settings.webhook.sift_payload_limit_per_direction');
  await expect(changes).toContainText('settings.webhook.synchronous_mode');
  await expect(changes).toContainText('settings.webhook.sift_lored_mode');
  await expect(changes).toContainText('settings.webhook.sift_lored_include_url');
  await expect(changes).toContainText('settings.webhook.sift_url');
  await expect(changes).toContainText('settings.webhook.sift_tenant_id');
  await expect(changes).toContainText('settings.webhook.sift_instance_id');
  await expect(changes).toContainText('settings.webhook.hostid');
  await expect(changes).toContainText('settings.webhook.bind_interface');
  await expect(changes).toContainText('settings.tuning.host_bufsz_min');
  await expect(changes).toContainText('settings.tuning.quic_listener_rcvbuf');
  await expect(changes).toContainText('settings.tuning.quic_inbox_packets');
  await expect(changes).toContainText('settings.tuning.quic_inbox_bytes');
  await expect(changes).toContainText('settings.tuning.nbr_cache_size');
  await expect(changes).toContainText('settings.certs_ctlog');
  await expect(changes).toContainText('settings.certs_ctlog_url');
  await expect(changes).toContainText('settings.ca_bundle_file');
  await expect(changes).toContainText('settings.admin.group');
  await expect(changes).toContainText('settings.certs_ca_key_password');
  await expect(changes).toContainText('settings.http_api.keys');
  await expect(changes).toContainText('settings.ca_bundle_path');
  await expect(changes).toContainText('Cleared');
  await expect(changes).toContainText('settings.http_api.allow_api_header');
  await expect(changes).toContainText('debug.log_sockets');
  await expect(changes).toContainText('debug.log.proxy');
  await expect(changes).toContainText('captures.local.format');
  await expect(changes).toContainText('captures.remote.tun_ttl');
  await expect(changes).toContainText('captures.local.dir');
  await expect(changes).toContainText('captures.local.file_prefix');
  for (const value of [
    'hooks.example.test', 'new-private-password', 'new-api-key', 'overlap-api-key',
    '192.0.2.77', 'private-api0', 'private-sift.test', 'private-tenant', 'private-instance',
    'private-host', 'private-webhook0', 'ct-log.cnf', 'ca-bundle.pem', 'private-admins',
    '/new/private/captures',
  ]) await expect(changes).toContainText(value);
});

test('edits nested signature flow metadata with complete expressions', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const trustPosture = await selectSecurityCategory(page, 'Detection signatures');
  await trustPosture.getByRole('button', {name: /http\/request Detection signature/i}).click();
  const signatureEditor = page.getByRole('dialog', {name: 'Edit http/request'});
  await expect(signatureEditor.getByLabel('On regex runtime error')).toHaveValue('continue');
  await signatureEditor.getByLabel('On regex runtime error').selectOption('terminate');
  await signatureEditor.getByLabel('Group').fill('web');
  await signatureEditor.getByLabel('Severity').fill('5');
  await signatureEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(page.getByText('Draft: 3 changes')).toBeVisible();

  await trustPosture.getByRole('button', {name: /http\/request Detection signature/i}).click();
  const reopenedSignatureEditor = page.getByRole('dialog', {name: 'Edit http/request'});
  await reopenedSignatureEditor.getByRole('button', {name: /1\. R · regex/i}).click();
  const flowEditor = page.getByRole('dialog', {name: 'Edit Flow R'});
  await flowEditor.getByLabel('Byte window').fill('512');
  await flowEditor.getByLabel('Expression', {exact: true}).fill('^PRIVATE[0-9]+$');
  await flowEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(page.getByText('Draft: 5 changes')).toBeVisible();
  await expect(flowEditor).not.toBeVisible();
  await reopenedSignatureEditor.getByRole('button', {name: 'Cancel'}).click();

  await page.getByRole('button', {name: 'Review draft · 5'}).click();
  const changes = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(changes).toContainText('detection_signatures.[0].group');
  await expect(changes).toContainText('detection_signatures.[0].on_match_error');
  await expect(changes).toContainText('detection_signatures.[0].severity');
  await expect(changes).toContainText('detection_signatures.[0].flow.[0].signature');
  await expect(changes).toContainText('^PRIVATE[0-9]+$');
  await page.getByRole('button', {
    name: 'Edit detection_signatures.[0].flow.[0].signature',
  }).click();
  await expect(page.getByRole('dialog', {name: 'Edit Flow R'})).toBeVisible();
});

test('edits nested content rules with complete expressions', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const profiles = page.getByRole('group', {name: 'Profiles and routing'});
  await profiles.getByRole('button', {name: /^capture content /i}).click();
  const contentEditor = page.getByRole('dialog', {name: 'Edit capture'});
  await contentEditor.getByRole('group', {name: 'Content rules'})
    .getByRole('button', {name: /Rule 1/}).click();
  const ruleEditor = page.getByRole('dialog', {name: 'Edit Content rule 1'});
  await expect(ruleEditor.getByLabel('Preserve matched length')).toHaveValue('true');
  await ruleEditor.getByLabel('Preserve matched length').selectOption('false');
  await ruleEditor.getByLabel('Replace every Nth match').fill('5');
  await ruleEditor.getByLabel('Match expression').fill('PRIVATE-MATCH-[0-9]+');
  await ruleEditor.getByLabel('Replacement expression').fill('');
  await ruleEditor.getByRole('button', {name: 'Save to draft'}).click();
  await expect(page.getByText('Draft: 4 changes')).toBeVisible();
  await expect(ruleEditor).not.toBeVisible();
  await contentEditor.getByRole('button', {name: 'Cancel'}).click();

  await page.getByRole('button', {name: 'Review draft · 4'}).click();
  const changes = page.getByRole('table', {name: 'Pending draft changes'});
  await expect(changes).toContainText('content_profiles.[0].content_rules.[0].match');
  await expect(changes).toContainText('content_profiles.[0].content_rules.[0].replace');
  await expect(changes).toContainText('content_profiles.[0].content_rules.[0].fill_length');
  await expect(changes).toContainText('content_profiles.[0].content_rules.[0].replace_each_nth');
  await expect(changes).toContainText('5');
  await expect(changes).toContainText('PRIVATE-MATCH-[0-9]+');
  await expect(changes).toContainText('Cleared');
  await page.getByRole('button', {
    name: 'Edit content_profiles.[0].content_rules.[0].fill_length',
  }).click();
  await expect(page.getByRole('dialog', {name: 'Edit Content rule 1'})).toBeVisible();
});

test('finds syslog settings without echoing destination values in results', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'settings.syslog_port', value: 6514},
      {path: 'settings.syslog_server', value: 'audit.example.test'},
    ],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeAttached();
  const search = page.getByRole('searchbox', {name: 'Search'});
  const results = page.getByRole('group', {name: 'Search results'});
  for (const query of ['logging', 'syslog']) {
    await search.fill(query);
    await expect(results.getByText('Logging and payloads')).toBeVisible();
  }
  await search.fill('audit.example');
  const server = results.getByRole('button').filter({hasText: 'settings.syslog_server'});
  await expect(server).toContainText('Syslog server');
  await expect(server).not.toContainText('audit.example.test');
  await search.fill('Log level');
  await expect(results.getByText('settings.log_level', {exact: true})).toBeVisible();
  const port = results.getByRole('button').filter({hasText: 'settings.syslog_port'});
  for (const query of ['Syslog port', 'settings.syslog_port', '6514']) {
    await search.fill(query);
    await expect(port).toContainText('Syslog port');
  }
  await port.click();
  const field = page.getByLabel('Syslog port', {exact: true});
  await expect(page.getByLabel('Syslog server', {exact: true})).toBeInViewport({ratio: 1});
  await expect(field).toHaveValue('6514');
  await expect(field).toBeInViewport({ratio: 1});
});

test('separates shared listener ports and opens the selected protocol on phones', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [{path: 'settings.http_connect_port', value: 8312}],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeAttached();
  const search = page.getByRole('searchbox', {name: 'Search'});
  const results = page.getByRole('group', {name: 'Search results'});
  const listeners = results.getByRole('button').filter({hasText: /settings\.\w+_port/});
  for (const [query, detail] of [
    ['443', 'QUIC port · 443'],
    ['settings.ssl_port', 'TLS port · 50443'],
    ['TLS port', 'TLS port · 50443'],
    ['8312', 'HTTP CONNECT port · 8312'],
  ] as const) {
    await search.fill(query);
    await expect(listeners).toHaveCount(1);
    await expect(listeners).toContainText(detail);
    await expect(listeners.locator('.pending-badge')).toHaveCount(query === '8312' ? 1 : 0);
  }
  await search.fill('3128');
  await expect(listeners).toHaveCount(0);
  await search.fill('50443');
  await expect(listeners).toHaveCount(2);
  await expect(listeners.locator('strong')).toHaveText(['TLS port · 50443', 'DTLS port · 50443']);
  await expect(listeners.last()).toContainText('settings.dtls_port');
  await listeners.filter({hasText: 'DTLS port · 50443'}).click();
  const field = page.getByLabel('DTLS port', {exact: true});
  await expect(field).toBeInViewport({ratio: 1});
  await expect(field).toHaveValue('50443');
});

test('distinguishes pending edits, moves and deletes in object search', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {
    smithproxy: 'ready', structuralDraftsReady: true, commitReady: true, secondPolicy: true,
    initialDraftChanges: [{path: 'port_objects.[0].name', value: 'office-https'}],
    initialStructuralOperations: [
      {op: 'delete', local_id: 'delete-office', collection: 'address_objects', entity_id: 'address-0'},
      {op: 'move', local_id: 'move-first', collection: 'policy', entity_id: 'policy-0', position: {last: true}},
    ],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeAttached();
  const search = page.getByRole('searchbox', {name: 'Search'});
  const results = page.getByRole('group', {name: 'Search results'});
  const row = (name: string) => results.getByRole('button').filter({
    has: page.getByText(name, {exact: true}),
  });
  await search.fill('office');
  await expect(row('office')).toContainText('Pending delete');
  await expect(row('office-https').locator('.pending-badge')).toHaveText('Pending');
  await search.fill('Policy');
  await expect(row('Policy 2').locator('.pending-badge')).toHaveCount(0);
  await expect(row('Policy 2')).toBeVisible();
  await expect(row('Policy 1')).toContainText('Pending move');
  await row('Policy 1').click();
  await expect(page.getByLabel('Draft order')).toHaveValue('last');
});

test('finds traffic admission by label or path and reveals the pending control', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [{path: 'settings.socks.proxy_authorization', value: true}],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeAttached();
  const search = page.getByRole('searchbox', {name: 'Search'});
  const results = page.getByRole('group', {name: 'Search results'});
  const traffic = results.getByRole('button').filter({hasText: 'Traffic admission'});
  await search.fill('proxy_authorization');
  await expect(traffic).toContainText('Ingress methods');
  await search.fill('accept_api');
  await expect(traffic).toContainText('Management API listener');
  await expect(traffic.locator('.pending-badge')).toHaveCount(0);
  for (const query of ['Require SOCKS authentication', 'settings.socks.proxy_authorization']) {
    await search.fill(query);
    await expect(traffic).toContainText('Require SOCKS authentication · Enabled');
  }
  await expect(traffic.getByText('Pending', {exact: true})).toBeVisible();
  await traffic.click();
  const field = page.getByLabel('Require SOCKS authentication');
  await expect(field).toHaveValue('true');
  await expect(field).toBeInViewport({ratio: 1});
});

test('distinguishes TLS and DTLS worker searches and reveals the pending pool size', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [{path: 'settings.ssl_workers', value: 8}],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeAttached();
  const search = page.getByRole('searchbox', {name: 'Search'});
  const results = page.getByRole('group', {name: 'Search results'});
  const pools = results.getByRole('button').filter({hasText: 'Worker pools'});
  await search.fill('workers');
  await expect(pools).toContainText('Runtime concurrency');
  await search.fill('DTLS workers');
  await expect(pools).toContainText('DTLS workers · 1');
  await expect(pools.locator('.pending-badge')).toHaveCount(0);
  for (const query of ['TLS workers', 'settings.ssl_workers']) {
    await search.fill(query);
    await expect(pools).toContainText('TLS workers · 8');
    await expect(pools.getByText('Pending', {exact: true})).toBeVisible();
  }
  await pools.click();
  const field = page.getByLabel('TLS workers', {exact: true});
  await expect(field).toHaveValue('8');
  for (const width of [390, 1280, 390]) {
    await page.setViewportSize({width, height: 800});
    await expect(field).toBeInViewport({ratio: 1});
  }

  const body = page.getByRole('dialog', {name: 'Edit System settings'}).locator('.drawer-body');
  await body.evaluate(node => { node.scrollTop = 0; });
  await expect(field).not.toBeInViewport();
  await page.setViewportSize({width: 1280, height: 800});
  await expect(page.getByRole('group', {name: 'Interface roles', exact: true})).toBeInViewport();
});

test('opens the matching tuning field from a label, path or draft value on phones', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [{path: 'settings.tuning.nbr_cache_size', value: 7654321}],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeAttached();
  const search = page.getByRole('searchbox', {name: 'Search'});
  const results = page.getByRole('group', {name: 'Search results'});
  const tuning = results.getByRole('button').filter({hasText: 'Performance tuning'});
  await search.fill('timeout');
  await expect(tuning).toContainText('Buffers, timeouts');
  for (const query of ['Neighbor cache entries', 'settings.tuning.nbr_cache_size', '7654321']) {
    await search.fill(query);
    await expect(tuning).toContainText('Neighbor cache entries · 7654321');
  }
  await tuning.click();
  const shortcuts = page.getByRole('navigation', {name: 'System settings sections'});
  await expect(shortcuts.getByRole('button', {name: 'Tuning', exact: true})).toBeInViewport({ratio: 1});
  const field = page.getByLabel('Neighbor cache entries', {exact: true});
  await expect(field).toHaveValue('7654321');
  await expect(field).toBeInViewport({ratio: 1});
  await expect(field).not.toBeFocused();
});

test('finds capture controls and returns to their pending values without echoing paths', async ({page}) => {
  await page.setViewportSize({width: 390, height: 720});
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'captures.options.protocol_events', value: true},
      {path: 'captures.local.dir', value: '/var/tmp/branch-packets'},
      {path: 'captures.remote.tun_ttl', value: 42},
    ],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeAttached();
  const search = page.getByRole('searchbox', {name: 'Search'});
  const results = page.getByRole('group', {name: 'Search results'});
  const capture = results.getByRole('button').filter({hasText: 'Capture settings'});
  await search.fill('branch-packets');
  await expect(capture).toContainText('Local directory');
  await expect(capture).not.toContainText('branch-packets');
  for (const [query, label] of [
    ['captures.options.metadata', 'Session metadata blocks'],
    ['Flow statistics', 'Flow statistics blocks'],
    ['captures.options.transport', 'Transport security blocks'],
    ['protocol lifecycle', 'Protocol lifecycle events'],
  ] as const) {
    await search.fill(query);
    await expect(capture).toContainText(label);
  }
  await expect(capture.locator('.pending-badge')).toHaveText('Pending');
  await capture.click();
  const editor = page.getByRole('dialog', {name: 'Edit Capture settings'});
  const events = editor.getByLabel('Protocol lifecycle events');
  await expect(events).toHaveValue('true');
  await expect(events).toBeInViewport({ratio: 1});
  const target = editor.locator('[data-jump-target]');
  await expect(target).toHaveText('Protocol lifecycle events');
  await expect(target).toBeInViewport({ratio: 1});
  await expect(events).not.toBeFocused();
  await page.keyboard.press('Escape');
  await search.clear();
  await page.getByRole('button', {name: 'Review draft · 3'}).click();
  await page.getByRole('button', {name: 'Edit captures.remote.tun_ttl'}).click();
  const ttl = editor.getByLabel('Tunnel TTL');
  await expect(ttl).toHaveValue('42');
  await expect(target).toHaveText('Tunnel TTL');
  await expect(target).toBeInViewport({ratio: 1});
  await expect(ttl).toBeInViewport({ratio: 1});
});

test('finds profile phases and policies by their visible option names', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'tls_profiles.[0].ocsp_mode', value: 2},
      {path: 'tls_profiles.[0].failed_certcheck_override_timeout_type', value: 1},
    ],
  }, true);
  await page.goto('/');
  await selectObjectCategory(page, 'Profiles and routing');
  await expect(page.getByRole('button', {name: /^detect detection /i})).toContainText('Pre-read');
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  for (const [label, choice] of [
    ['Detection phase', 'Pre-read'],
    ['OCSP certificate checks', 'Full chain'],
    ['OCSP stapling policy', 'Strict'],
    ['Override timeout behavior', 'Idle expiry'],
  ] as const) {
    await search.fill(choice);
    const results = page.getByRole('group', {name: 'Search results'});
    await results.getByRole('button').filter({hasText: `${label}: ${choice}`}).click();
    const control = page.getByRole('dialog').getByLabel(label, {exact: true});
    await expect(control.locator('option:checked')).toHaveText(choice);
    await page.keyboard.press('Escape');
  }
});

test('uses the editor wording for inverted profile switches in search', async ({page}) => {
  await page.setViewportSize({width: 390, height: 720});
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'tls_profiles.[0].align_crypto_params', value: true},
      {path: 'tls_profiles.[0].left_disable_reuse', value: true},
      {path: 'tls_profiles.[0].alpn_block', value: true},
    ],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  for (const [query, label, choice] of [
    ['align_crypto_params', 'Mirror upstream TLS parameters', 'Enabled'],
    ['left_disable_reuse', 'Downstream session reuse', 'Disabled'],
    ['upstream session reuse', 'Upstream session reuse', 'Allowed'],
    ['ALPN negotiation', 'ALPN negotiation', 'Blocked'],
    ['Allow self-signed certificates', 'Allow self-signed certificates', 'Rejected'],
  ] as const) {
    await search.fill(query);
    const results = page.getByRole('group', {name: 'Search results'});
    const result = results.getByRole('button').filter({hasText: label});
    await expect(result).toContainText(`${label}: ${choice}`);
    await result.click();
    const control = page.getByRole('dialog').getByLabel(label, {exact: true});
    await expect(control.locator('option:checked')).toHaveText(choice);
    await expect(control).toBeInViewport({ratio: 1});
    await page.keyboard.press('Escape');
  }
});

test('reveals matching profile timeouts and pending capture limits from search', async ({page}) => {
  await page.setViewportSize({width: 390, height: 720});
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'content_profiles.[0].write_limit_client', value: 514321},
      {path: 'tls_profiles.[0].redirect_warning_ports', value: [44443, 443]},
      {path: 'content_profiles.[0].write_limit_server', value: 652345},
    ],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  const search = page.getByRole('searchbox', {name: 'Search'});
  for (const [query, label, value] of [
    ['handshake timeout', 'Handshake timeout', '10000'],
    ['443', 'Certificate warning port 2', '443'],
    ['514321', 'Client capture limit (bytes)', '514321'],
    ['server capture limit', 'Server capture limit (bytes)', '652345'],
  ] as const) {
    await search.fill(query);
    const results = page.getByRole('group', {name: 'Search results'});
    const result = results.getByRole('button').filter({hasText: label});
    await expect(result).toContainText(`${label}: ${value}`);
    await result.click();
    const field = page.getByRole('dialog').getByLabel(label, {exact: true});
    await expect(field).toHaveValue(value);
    await expect(field).toBeInViewport({ratio: 1});
    await page.keyboard.press('Escape');
  }
});

test('searches the complete readable configuration without unsafe markup', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'tls_ca.[0].name', value: 'branch-ca'},
      {path: 'detection_signatures.[0].engine', value: 'pending-http-engine'},
      {path: 'routing.[0].rewrite_sni', value: 'pending-sni.example'},
      {path: 'routing.[0].rewrite_sni_to', value: 'target-sni.example'},
      {path: 'tls_profiles.[0].client_cert_action', value: 'empty_client_cert'},
      {path: 'content_profiles.[0].write_format', value: 'smcap'},
      {path: 'ssh_profiles.[0].hostkey_policy', value: 'accept-new'},
      {path: 'script_profiles.[0].type', value: 1},
      {path: 'settings.nameservers', value: ['pending-resolver.example']},
      {path: 'settings.tuning.host_io_batch', value: 7654321},
      {path: 'captures.remote.gre_format', value: 'pcapng'},
      {path: 'settings.webhook.url', value: 'never-index-this.example'},
    ],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  const search = page.getByRole('searchbox', {name: 'Search'});

  await search.fill('10.0.0.0/24');
  await expect(page.getByRole('heading', {name: 'Search results'})).toBeVisible();
  const results = page.getByRole('group', {name: 'Search results'});
  await expect(results.getByRole('button')).toHaveCount(1);
  await expect(results.getByText('office', {exact: true})).toBeVisible();
  await expect(results.getByRole('button')).toContainText('▦ CIDR · 10.0.0.0/24');
  await results.getByRole('button').click();
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toBeVisible();
  await page.keyboard.press('Escape');

  for (const [query, profileName, field] of [
    ['pending-sni.example', 'main', 'Rewrite SNI match'],
    ['target-sni.example', 'main', 'Rewrite SNI target'],
    ['empty_client_cert', 'inspect', 'Client certificate action'],
    ['smcap', 'capture', 'Capture format'],
    ['accept-new', 'default-ssh', 'Upstream host-key policy'],
    ['go', 'audit', 'Runtime'],
  ] as const) {
    await search.fill(query);
    const profileResult = results.getByRole('button').filter({hasText: 'Profile'});
    await expect(profileResult).toHaveCount(1);
    await expect(profileResult).toContainText(profileName);
    await expect(profileResult).toContainText(`${field}: ${query}`);
  }

  await search.fill('default-ssh');
  await expect(page.locator('.search-view').getByRole('status').filter({hasText: /^2 matches$/})).toBeVisible();
  await expect(results.getByText('Policy', {exact: true})).toBeVisible();
  await expect(results.getByText('Profile', {exact: true})).toBeVisible();
  const kind = page.getByRole('combobox', {name: 'Filter results by kind'});
  await kind.selectOption('Profile');
  await expect(results.getByRole('button')).toHaveCount(1);
  await expect(results.getByText('Profile', {exact: true})).toBeVisible();
  await kind.selectOption('Policy');
  await expect(results.getByText('Policy', {exact: true})).toBeVisible();

  await search.fill('pending-http-engine');
  const signatureResult = results.getByRole('button').filter({hasText: 'Signature'});
  await expect(signatureResult).toContainText('http/request');
  await signatureResult.click();
  await expect(page.getByRole('dialog', {name: 'Edit http/request'})).toBeVisible();
  await page.keyboard.press('Escape');

  await search.fill('certificate authority');
  const authorityResult = results.getByRole('button').filter({hasText: 'Certificate authority'});
  await expect(authorityResult).toContainText('branch-ca');
  await expect(authorityResult).toContainText('/etc/smithproxy/default-ca.pem');
  await authorityResult.click();
  await expect(page.getByRole('dialog', {name: 'Edit branch-ca'})).toBeVisible();
  await page.keyboard.press('Escape');

  await search.fill('content rule');
  const contentRuleResults = results.getByRole('button').filter({
    has: page.getByText('Content rule', {exact: true}),
  });
  await expect(results.getByRole('button').filter({hasText: 'Profile'})).toContainText('Content rules: 2');
  await expect(contentRuleResults).toHaveCount(2);
  await contentRuleResults.first().click();
  await expect(page.getByRole('dialog', {name: 'Edit Content rule 1'})).toBeVisible();
  await page.keyboard.press('Escape');

  await search.fill('syslog');
  const systemResult = results.getByRole('button').filter({hasText: 'Logging and payloads'});
  await expect(systemResult).toBeVisible();
  await systemResult.click();
  await expect(page.getByRole('dialog', {name: 'Edit System settings'})).toBeVisible();
  await expect(page.getByRole('group', {name: 'Logging and payloads'})).toBeInViewport();
  await expect(page.getByText('Webhook URL must be an HTTP or HTTPS URL', {exact: false})).not.toBeVisible();
  await page.keyboard.press('Escape');

  for (const [query, task] of [
    ['pending-resolver.example', 'Name resolution'],
    ['7654321', 'Performance tuning'],
  ] as const) {
    await search.fill(query);
    await expect(results.getByRole('button').filter({hasText: task})).toHaveCount(1);
  }

  await search.fill('remote capture');
  const captureResult = results.getByRole('button').filter({hasText: 'Capture settings'});
  await expect(captureResult).toBeVisible();
  await captureResult.click();
  await expect(page.getByRole('dialog', {name: 'Edit Capture settings'})).toBeVisible();
  await page.keyboard.press('Escape');

  await search.fill('pcapng');
  await expect(results.getByRole('button').filter({hasText: 'Capture settings'})).toHaveCount(1);

  await search.fill('never-index-this.example');
  await expect(results.getByRole('button').filter({hasText: 'Webhook integration'})).toHaveCount(1);

  await search.fill('<script>');
  await expect(page.getByRole('heading', {name: 'No matches'})).toBeVisible();
  await expect(page.locator('smithproxy-gui script')).toHaveCount(0);
  await page.keyboard.press('Escape');
  await expect(page.getByRole('heading', {name: 'Dashboard', level: 1})).toBeVisible();
});

test('finds pending structural creates without indexing legacy redaction sentinels', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialStructuralOperations: [{
      op: 'create', local_id: 'search-address', client_id: 'search-address',
      collection: 'address_objects', position: {last: true},
      fields: {name: 'pending-branch', type: 'cidr', value: '198.51.100.0/24'},
    }, {
      op: 'create', local_id: 'search-ca', client_id: 'search-ca',
      collection: 'tls_ca', position: {last: true},
      fields: {name: 'pending-ca', path: '[redacted:replace]'},
    }, {
      op: 'create', local_id: 'search-script', client_id: 'search-script',
      collection: 'script_profiles', position: {last: true},
      fields: {name: 'pending-script', type: 0, 'script-file': '[redacted:replace]'},
    }, {
      op: 'create', local_id: 'search-tls', client_id: 'search-tls',
      collection: 'tls_profiles', position: {last: true},
      fields: {name: 'pending-tls', sni_filter_bypass: '[redacted:replace:1]'},
    }, {
      op: 'create', local_id: 'search-ssh', client_id: 'search-ssh',
      collection: 'ssh_profiles', position: {last: true},
      fields: {name: 'pending-ssh', host_key: '[redacted:replace]'},
    }, {
      op: 'create', local_id: 'search-rule', client_id: 'search-rule',
      collection: 'content_profiles.content_rules', parent_id: 'content-0', position: {last: true},
      fields: {
        match: '[redacted:replace]', replace: '[redacted:replace]',
        fill_length: false, replace_each_nth: 4,
      },
    }, {
      op: 'create', local_id: 'search-signature', client_id: 'search-signature',
      collection: 'starttls_signatures', position: {last: true},
      fields: {
        cat: 'mail', name: 'pending-starttls', side: 'server', severity: 3,
        group: 'mail', enables: 'tls', engine: 'builtin',
      },
    }, {
      op: 'create', local_id: 'search-signature-flow', client_id: 'search-signature-flow',
      collection: 'starttls_signatures.flow', parent_id: 'search-signature', position: {last: true},
      fields: {
        side: 'r', type: 'regex', bytes_start: 0, bytes_max: 64,
        signature: '[redacted:replace]',
      },
    }],
  }, true);
  await page.goto('/');
  const search = page.getByRole('searchbox', {name: 'Search'});
  const results = page.getByRole('group', {name: 'Search results'});

  await search.fill('pending-branch');
  const address = results.getByRole('button').filter({hasText: 'pending-branch'});
  await expect(address).toContainText('Address');
  await expect(address).toContainText('▦ CIDR');
  await expect(address).toContainText('pending draft');
  await address.click();
  let editor = page.getByRole('dialog', {name: 'Create address object'});
  await expect(editor.getByLabel('Name')).toHaveValue('pending-branch');
  await editor.getByRole('button', {name: 'Cancel'}).click();

  await search.fill('pending-script');
  const script = results.getByRole('button').filter({hasText: 'pending-script'});
  await expect(script).toContainText('Profile');
  await script.click();
  editor = page.getByRole('dialog', {name: 'Create profile'});
  await expect(editor.getByLabel('Name')).toHaveValue('pending-script');
  await editor.getByRole('button', {name: 'Cancel'}).click();

  await search.fill('pending rule');
  const rule = results.getByRole('button').filter({hasText: 'capture · pending rule'});
  await expect(rule).toContainText('Empty match · pending draft');
  await rule.click();
  editor = page.getByRole('dialog', {name: 'Create content rule'});
  await expect(editor.getByLabel('Replace every Nth match')).toHaveValue('4');
  await editor.getByRole('button', {name: 'Cancel'}).click();

  await search.fill('pending-starttls');
  const signature = results.getByRole('button').filter({hasText: 'pending-starttls'});
  await expect(signature).toContainText('Signature');
  await signature.click();
  editor = page.getByRole('dialog', {name: 'Create signature'});
  await expect(editor.getByLabel('Name')).toHaveValue('pending-starttls');
  await editor.getByRole('button', {name: 'Cancel'}).click();

  for (const secret of [
    'PRIVATE-CA-PATH', 'PRIVATE-MODULE-PATH', 'PRIVATE-SNI-BYPASS', 'PRIVATE-HOST-KEY',
    'PRIVATE-CONTENT-MATCH', 'PRIVATE-CONTENT-REPLACE', 'PRIVATE-SIGNATURE-EXPRESSION',
    '[redacted:replace]',
  ]) {
    await search.fill(secret);
    await expect(page.getByRole('heading', {name: 'No matches'})).toBeVisible();
  }
});

test('declares the Saslik appearance contract and remains usable on mobile', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.setViewportSize({width: 390, height: 844});
  await page.goto('/');

  await expect(page.locator('link[data-saslik-theme]')).toHaveAttribute('href', '/saslik-theme.css');
  await expect(page.locator('script[data-app="smithproxy-gui"]')).toHaveAttribute('src', '/saslik-theme.js');
  const titleBox = await page.getByRole('heading', {level: 1, name: 'Dashboard'}).boundingBox();
  const refreshBox = await page.getByRole('button', {name: 'Refresh configuration'}).boundingBox();
  expect(titleBox).not.toBeNull();
  expect(refreshBox).not.toBeNull();
  expect(Math.abs(titleBox!.y - refreshBox!.y)).toBeLessThan(6);
  await expect(page.getByRole('region', {name: 'Configuration workspace'})).toHaveCount(0);
  await expect.poll(() => page.evaluate(() =>
    document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  const statusbar = page.getByRole('contentinfo', {name: 'System status'});
  await expect(statusbar).not.toContainText('Alerts:');
  await expect(statusbar).toContainText('Config: Ready');
  await expect(statusbar.getByText('Config: Ready')).toBeInViewport({ratio: 1});
  await expect.poll(() => statusbar.evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
  const search = page.getByRole('searchbox', {name: 'Search'});
  await expect(search).toBeVisible();
  await search.fill('office');
  await expect(page.getByRole('heading', {name: 'Search results'})).toBeVisible();
  await page.keyboard.press('Escape');

  await page.setViewportSize({width: 1280, height: 800});
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  await page.setViewportSize({width: 390, height: 844});
  const interfaceSummary = page.getByRole('region', {name: 'Network interfaces'});
  await expect(interfaceSummary).toBeVisible();
  await expect.poll(() => interfaceSummary.evaluate(element =>
    element.scrollWidth <= element.clientWidth)).toBe(true);
  await expect.poll(() => page.evaluate(() =>
    document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  await expect(page.getByRole('searchbox', {name: 'Filter object list'})).toBeVisible();
  const objectCategories = page.getByRole('group', {name: 'Object categories', exact: true});
  await expect(objectCategories).toBeVisible();
  await objectCategories.getByRole('button', {name: 'Address objects'}).click();
  await expect(page.getByRole('heading', {level: 1, name: 'Address objects'})).toBeVisible();
  await expect.poll(() => page.evaluate(() =>
    document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('button', {name: /Policy 1 office/i}).click();
  const editor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(editor).toBeVisible();
  await expect(editor).toHaveCSS('left', '0px');
  await expect.poll(() => editor.evaluate(element => element.scrollWidth <= element.clientWidth)).toBe(true);
  await editor.getByRole('button', {name: 'office', exact: true}).click();
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toHaveCSS('left', '0px');
});

test('confines an embedded application to its explicit workspace mount', async ({page}) => {
  await page.setViewportSize({width: 1440, height: 1100});
  const requests: string[] = [];
  page.on('request', request => {
    const path = new URL(request.url()).pathname;
    if (path.includes('/api/v1/') || path.endsWith('/healthz')) requests.push(path);
  });
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.locator('smithproxy-gui').evaluate(element => element.remove());
  requests.length = 0;
  await page.evaluate(() => {
    history.replaceState({}, '', '/saslik/tools/');
    const application = document.createElement('smithproxy-gui');
    application.setAttribute('mode', 'embedded');
    application.setAttribute('base-path', '/ws001/smithproxy-gui/');
    application.setAttribute('api-base', '/ws001/smithproxy-gui/api/v1/');
    document.body.append(application);
  });

  await expect(page.getByText('Management: Online')).toBeVisible();
  await expect.poll(() => requests).toEqual(expect.arrayContaining([
    '/ws001/smithproxy-gui/api/v1/capabilities',
    '/ws001/smithproxy-gui/api/v1/auth/session',
    '/ws001/smithproxy-gui/api/v1/status',
    '/ws001/smithproxy-gui/api/v1/config/snapshot',
    '/ws001/smithproxy-gui/api/v1/config/draft',
  ]));
  expect(requests.every(path => path.startsWith('/ws001/smithproxy-gui/api/v1/'))).toBe(true);
  await expect(page.locator('smithproxy-gui')).toHaveAttribute('mode', 'embedded');
  await expect.poll(() => page.locator('smithproxy-gui').evaluate(element => {
    const shell = element.shadowRoot?.querySelector<HTMLElement>('.shell');
    return shell ? Math.round(shell.getBoundingClientRect().height) : 0;
  })).toBe(860);
});

test('fails closed before requesting an unsafe embedded mount', async ({page}) => {
  const requests: string[] = [];
  page.on('request', request => {
    const path = new URL(request.url()).pathname;
    if (path.includes('/api/v1/')) requests.push(path);
  });
  await page.goto('/');
  await page.locator('smithproxy-gui').evaluate(element => element.remove());
  requests.length = 0;
  await page.evaluate(() => {
    const application = document.createElement('smithproxy-gui');
    application.setAttribute('mode', 'embedded');
    application.setAttribute('base-path', '/ws001/%2e%2e/admin');
    application.setAttribute('api-base', '/ws001/%2e%2e/admin/api/v1');
    document.body.append(application);
  });

  await expect(page.getByText('Management: Offline')).toBeVisible();
  await expect(page.getByText(/Smithproxy: Unknown/i)).toHaveAttribute(
    'title', /unsafe path characters/i,
  );
  expect(requests).toEqual([]);
});

test.describe('Saslik visual regression', () => {
  test.skip(
    process.env.PLAYWRIGHT_SKIP_VISUAL_REGRESSION === '1' ||
      process.env.PLAYWRIGHT_VISUAL_BASELINE === undefined,
    'Pixel baselines run separately in the pinned visual-test container.',
  );
  test.beforeEach(({}, testInfo) => {
    const baseline = process.env.PLAYWRIGHT_VISUAL_BASELINE;
    if (baseline) testInfo.snapshotSuffix = baseline;
  });

  for (const theme of Object.keys(saslikVisualThemes) as SaslikVisualTheme[]) {
    test(`${theme} preserves dashboard and nested editor geometry`, async ({page, browserName}) => {
      test.skip(browserName !== 'chromium', 'Canonical pixel baselines use Chromium; behavior runs in every browser.');
      await page.setViewportSize({width: 1440, height: 900});
      await page.emulateMedia({reducedMotion: 'reduce'});
      await page.addInitScript(() => { Date.now = () => 1_800_000_000_000; });
      await mockSystemApi(page, {smithproxy: 'ready', sessionMix: true, now: 1_800_000_000_000}, true, false);
      await page.goto('/');
      await expect(page.getByText('Config: Ready')).toBeVisible();
      await applySaslikVisualTheme(page, theme);

      await expect(page).toHaveScreenshot(`${theme}-dashboard.png`, {
        animations: 'disabled', caret: 'hide', maxDiffPixelRatio: 0.001,
        mask: [page.getByRole('contentinfo', {name: 'System status'})],
      });

      await page.getByRole('button', {name: 'System', exact: true}).click();
      await page.getByRole('button', {name: 'System settings', exact: true}).click();
      await expect(page.getByRole('heading', {name: 'Traffic admission'})).toBeVisible();
      await expect(page).toHaveScreenshot(`${theme}-system-settings.png`, {
        animations: 'disabled', caret: 'hide', maxDiffPixelRatio: 0.001,
        mask: [page.getByRole('contentinfo', {name: 'System status'})],
      });

      await page.getByRole('button', {name: 'Policy', exact: true}).click();
      await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
      await page.getByRole('dialog', {name: 'Edit Policy 1'})
        .getByRole('button', {name: 'office', exact: true}).click();
      await expect(page.getByRole('dialog', {name: 'Edit office'})).toBeVisible();
      await expect(page).toHaveScreenshot(`${theme}-nested-editors.png`, {
        animations: 'disabled', caret: 'hide', maxDiffPixelRatio: 0.001,
        mask: [page.getByRole('contentinfo', {name: 'System status'})],
      });
    });
  }

  for (const theme of ['petroleum-dark', 'petroleum-light'] as const) {
    test(`${theme} preserves the mobile policy layout`, async ({page, browserName}) => {
      test.skip(browserName !== 'chromium', 'Canonical pixel baselines use Chromium; behavior runs in every browser.');
      await page.setViewportSize({width: 390, height: 844});
      await page.emulateMedia({reducedMotion: 'reduce'});
      await page.addInitScript(() => { Date.now = () => 1_800_000_000_000; });
      await mockSystemApi(page, {smithproxy: 'ready', now: 1_800_000_000_000}, true, false);
      await page.goto('/');
      await expect(page.getByText('Config: Ready')).toHaveText('Config: Ready');
      await applySaslikVisualTheme(page, theme);
      await page.getByRole('button', {name: 'Policy', exact: true}).click();
      await expect(page.getByRole('heading', {name: 'Policies'})).toBeVisible();
      await expect(page.getByRole('group', {name: 'Policies'}).getByRole('button')).toHaveCount(1);
      const policyActionWidth = await page.getByRole('button', {name: 'New policy'}).evaluate(
        element => element.getBoundingClientRect().width,
      );
      expect(policyActionWidth).toBeGreaterThan(300);
      await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
      const mobileMonitoring = page.getByRole('group', {name: 'Monitoring categories'});
      await expect(mobileMonitoring.getByRole('button', {name: 'Health', exact: true})).toBeVisible();
      await expect(mobileMonitoring.getByRole('button', {name: 'Traffic', exact: true})).toBeVisible();
      await page.getByRole('button', {name: 'Policy', exact: true}).click();

      await expect(page).toHaveScreenshot(`${theme}-mobile-policy.png`, {
        animations: 'disabled', caret: 'hide', maxDiffPixelRatio: 0.001,
        mask: [page.getByRole('contentinfo', {name: 'System status'})],
      });
    });
  }
});

test('meets automated WCAG rules across primary and nested views', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeVisible();
  await expectNoWcagViolations(page);

  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(page.getByRole('heading', {name: 'Policies'})).toBeVisible();
  await expectNoWcagViolations(page);

  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Health', exact: true}).click();
  await page.getByRole('group', {name: 'Data collection diagnostics'}).locator('summary').click();
  await expect(page.getByRole('table', {name: 'Data freshness'})).toBeVisible();
  await expectNoWcagViolations(page);

  await page.getByRole('button', {name: 'Policy', exact: true}).click();

  await page.getByRole('button', {name: /Policy 1 office internet accept/i}).click();
  const policyEditor = page.getByRole('dialog', {name: 'Edit Policy 1'});
  await expect(policyEditor).toBeVisible();
  await expectNoWcagViolations(page);

  await policyEditor.getByRole('button', {name: 'office', exact: true}).click();
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toBeVisible();
  await expectNoWcagViolations(page);

  await page.setViewportSize({width: 390, height: 844});
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toHaveCSS('left', '0px');
  await expectNoWcagViolations(page);
});

test('starts a new configuration search at the top after browsing a long result list', async ({page}) => {
  await page.setViewportSize({width: 390, height: 640});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  const rows = page.getByRole('group', {name: 'Search results'}).getByRole('button');
  // WebKit rounds the table's fractional height in IntersectionObserver.
  // Compare the entire row directly with the scrolling panel instead.
  const lastRowInView = () => rows.last().evaluate(row => {
    const bounds = row.getBoundingClientRect();
    const panel = row.closest('.search-view')!.getBoundingClientRect();
    return bounds.top >= panel.top && bounds.bottom <= panel.bottom;
  });
  await search.fill('a');
  await rows.last().scrollIntoViewIfNeeded();
  await expect(rows.first()).not.toBeInViewport();
  await search.fill('e');
  await expect(rows.first()).toBeInViewport({ratio: 1});
  await expect(search).toBeFocused();
  await search.press('Home');
  expect(await search.evaluate(input => (input as HTMLInputElement).selectionStart)).toBe(0);
  await search.press('ArrowDown');
  await page.keyboard.press('End');
  await expect(rows.last()).toBeFocused();
  await expect.poll(lastRowInView).toBe(true);
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.goBack();
  await expect(rows.last()).toBeFocused();
  await expect.poll(lastRowInView).toBe(true);
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(rows.last()).toBeFocused();
  await expect.poll(lastRowInView).toBe(true);
  await page.keyboard.press('Home');
  await expect(rows.first()).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(search).toHaveValue('');
  await expect(search).toBeFocused();
});

test('keeps long address names readable across search and mobile editing', async ({page}) => {
  const name = 'branch'.padEnd(60, 'x') + 'east';
  await page.setViewportSize({width: 320, height: 640});
  await mockSystemApi(page, {smithproxy: 'ready', unusedPrimitives: true, unusedAddressName: name}, true);
  await page.goto('/');
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  await search.fill(name);
  const row = page.getByRole('group', {name: 'Search results'}).getByRole('button', {name: new RegExp(name)});
  // Compare fractional CSS coordinates directly to avoid WebKit intersection rounding.
  await expect.poll(() => row.evaluate(el => {
    const bounds = el.getBoundingClientRect();
    const panel = el.closest('.search-view')!.getBoundingClientRect();
    return bounds.left >= panel.left && bounds.right <= panel.right &&
      bounds.top >= panel.top && bounds.bottom <= panel.bottom && el.scrollWidth <= el.clientWidth;
  })).toBe(true);
  await row.press('Enter');
  const dialog = page.getByRole('dialog', {name: `Edit ${name}`});
  await expect(dialog).toBeVisible();
  const heading = dialog.getByRole('heading', {name, exact: true});
  expect(await heading.evaluate(el => el.scrollHeight <= el.clientHeight && el.scrollWidth <= el.clientWidth)).toBe(true);
  for (const width of [320, 390, 540, 768, 1280]) {
    await page.setViewportSize({width, height: 640});
    await expect.poll(() => dialog.evaluate(el => {
      const bounds = el.getBoundingClientRect();
      const body = el.querySelector('.drawer-body')!;
      return bounds.left >= 0 && bounds.right <= innerWidth && body.scrollWidth <= body.clientWidth;
    }), String(width)).toBe(true);
    await expect(dialog.getByRole('button', {name: 'Save to draft'})).toBeInViewport({ratio: 1});
  }
  await page.setViewportSize({width: 320, height: 640});
  await page.keyboard.press('Escape');
  await expect(row).toBeFocused();
});

test('navigates configuration matches by keyboard and resumes at the opened result', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  const rows = page.getByRole('group', {name: 'Search results'}).getByRole('button');
  await search.fill('office');
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText('Source: office');
  await expect(rows.last()).toContainText('10.0.0.0/24');
  await search.press('ArrowDown');
  await expect(rows.first()).toBeFocused();
  await page.keyboard.press('ArrowDown');
  await expect(rows.last()).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(rows.last()).toBeFocused();
  await page.keyboard.press('ArrowUp');
  await expect(rows.first()).toBeFocused();
  await page.keyboard.press('ArrowUp');
  await expect(search).toBeFocused();
  await search.fill('x'.repeat(128));
  const panel = page.locator('.search-view');
  await expect(panel.getByRole('heading', {name: 'No matches'})).toBeVisible();
  await expect(panel.getByRole('heading')).toHaveCount(1);
  expect(await panel.evaluate(el => el.scrollWidth <= el.clientWidth && el.scrollHeight <= el.clientHeight)).toBe(true);
  await search.press('ArrowDown');
  await expect(search).toBeFocused();
});

test('keeps the active page for blank searches and restores it when the last word is removed', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const policies = page.getByRole('heading', {name: 'Policies', exact: true});
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  await search.fill('   ');
  await expect(policies).toBeVisible();
  await expect(search).toHaveValue('');
  await search.fill('  office ');
  await expect(page.getByRole('group', {name: 'Search results'})).toBeVisible();
  await search.fill(' ');
  await expect(policies).toBeVisible();
  await expect(search).toBeFocused();
  await expect(search).toHaveValue('');
});

test('leaves configuration search when navigating and returns to the latest section', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  const results = page.getByRole('group', {name: 'Search results'});
  await search.fill('office');
  await expect(results).toBeVisible();
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(search).toHaveValue('');
  await search.fill('10.0.0.0/24');
  await results.getByRole('button').click();
  await expect(page.getByRole('dialog', {name: 'Edit office'})).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(results).toBeVisible();
  await expect(search).toHaveValue('10.0.0.0/24');
  await page.keyboard.press('Escape');
  await expect(page.getByRole('heading', {name: 'Policies', exact: true})).toBeVisible();
  await expect(search).toHaveValue('');
});

test('keeps mobile navigation in bounds when switching expanded groups', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');

  const nav = page.getByRole('navigation', {name: 'Primary navigation'});
  const primary = nav.locator('.nav-item > button');
  const positions = () => primary.evaluateAll(buttons => buttons.map(button => {
    const {x, y} = button.getBoundingClientRect();
    return [x, y];
  }));
  await expect(nav).toBeVisible();
  const initial = await positions();
  const paths = await primary.locator('svg[aria-hidden="true"] path').evaluateAll(
    icons => icons.map(icon => icon.getAttribute('d')),
  );
  expect(paths).toHaveLength(initial.length);
  expect(new Set(paths).size).toBe(initial.length);
  for (const section of ['Objects', 'Monitoring', 'Network', 'Logs', 'System']) {
    await nav.getByRole('button', {name: section, exact: true}).click();
    const group = nav.getByRole('group');
    await expect(nav.locator('button[aria-expanded="true"]')).toHaveCount(1);
    await expect(group).toHaveCount(1);
    await expect(group.locator('.nav-label').first()).toBeVisible();
    await expect(group).toBeInViewport({ratio: 1});
    expect(await positions()).toEqual(initial);
    await expect(primary.last()).toBeInViewport({ratio: 1});
  }
  await nav.getByRole('button', {name: 'Policy', exact: true}).click();
  await expect(nav.getByRole('group')).toHaveCount(0);
  expect(await positions()).toEqual(initial);
});

test('limits discard confirmation to the reviewed draft version and visit', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [
      {path: 'policy.[0].action', value: 'reject'},
      {path: 'address_objects.[0].value', value: '10.5.0.0/16'},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 2'}).click();
  const discard = page.getByRole('button', {name: 'Discard draft', exact: true});
  const confirm = page.getByRole('button', {name: /Confirm discard/});
  await discard.click();
  await expect(confirm).toBeVisible();
  await page.getByRole('button', {name: 'Remove policy.[0].action from draft'}).click();
  await expect(page.getByText(/Version \d+ · 1 pending operation$/)).toBeVisible();
  await expect(discard).toBeVisible();

  await discard.click();
  await page.getByRole('button', {name: 'Cancel discard'}).click();
  await expect(discard).toBeFocused();
  await discard.click();
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  await page.getByRole('navigation').getByRole('button', {name: 'Draft', exact: true}).click();
  await expect(discard).toBeVisible();
  await discard.click();
  await confirm.click();
  await expect(page.getByText('No pending changes')).toBeVisible();
  await expect(discard).toHaveCount(0);
});

test('keeps draft values and actions inside the review table at tablet widths', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [{path: 'address_objects.[0].value', value: '192.0.2.1/32'}],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Review draft · 1'}).click();
  const table = page.getByRole('table', {name: 'Pending draft changes'});
  const remove = table.getByRole('button', {name: 'Remove address_objects.[0].value from draft'});
  for (const width of [621, 768, 901, 1024, 390]) {
    await page.setViewportSize({width, height: 900});
    const bounds = await table.boundingBox();
    expect(bounds!.x + bounds!.width, String(width)).toBeLessThanOrEqual(width);
    await expect(remove, String(width)).toBeInViewport({ratio: 0.99});
    expect(await table.evaluate(element => element.scrollWidth - element.clientWidth), String(width)).toBe(0);
    await expect(table.getByText('192.0.2.1/32', {exact: false}).last()).toBeVisible();
  }
});

test('shows readable tablet navigation labels without overlapping counts', async ({page}) => {
  await page.setViewportSize({width: 768, height: 900});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const nav = page.getByRole('navigation', {name: 'Primary navigation'});
  for (const section of ['Network', 'Objects', 'Monitoring', 'Logs', 'System']) {
    await nav.getByRole('button', {name: section, exact: true}).click();
    const labels = nav.locator('button:visible .nav-label');
    await expect(labels.first()).toBeVisible();
    expect(await labels.evaluateAll(items => items.filter(item =>
      !item.clientWidth || item.scrollWidth > item.clientWidth,
    ).map(item => item.textContent))).toEqual([]);
    await expect(nav.locator('.nav-count:visible, .nav-badge:visible')).toHaveCount(0);
  }
});

test('keeps object values and usage visible across compact and wide inventories', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const address = page.getByRole('group', {name: 'Address objects'}).getByRole('button').first();
  const port = page.getByRole('group', {name: 'Port objects'}).getByRole('button').first();
  for (const width of [390, 621, 768, 901, 1280]) {
    await page.setViewportSize({width, height: 900});
    await expect(address.getByText('10.0.0.0/24', {exact: true})).toBeVisible();
    await expect(address.getByText(/^Uses: 1$/)).toBeVisible();
    await expect(port.getByText('443', {exact: true})).toBeVisible();
    for (const row of [address, port]) {
      expect(await row.evaluate(node => node.scrollWidth - node.clientWidth), String(width)).toBe(0);
    }
  }
});

test('keeps standalone sign out alongside draft and startup actions', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {
    smithproxy: 'ready', gatewayMode: 'standalone', gatewayAuthenticated: true,
    gatewayAdministrator: 'operations-administrator-west', unsavedConfig: true, configSaveReady: true,
    initialDraftChanges: [{path: 'policy.[0].action', value: 'reject'}],
  }, true);
  await page.goto('/');
  const topbar = page.locator('.topbar');
  const signOut = topbar.getByRole('button', {name: 'Sign out', exact: true});
  await expect(signOut).toHaveAccessibleDescription('Signed in as operations-administrator-west');
  await expect(signOut.locator('small')).toHaveText('operations-administrator-west');
  const nav = page.getByRole('navigation', {name: 'Primary navigation'});
  await nav.getByRole('button', {name: 'Monitoring', exact: true}).click();
  const heading = topbar.getByRole('heading', {name: 'Monitoring'});
  await expect(heading).toBeVisible();
  for (const width of [320, 390, 360, 621, 768, 901, 1024, 1152, 1280]) {
    await page.setViewportSize({width, height: 844});
    expect(await heading.evaluate(node => node.clientWidth >= node.scrollWidth), String(width)).toBe(true);
    await expect(signOut).toBeInViewport({ratio: 1});
    const overflow = await topbar.evaluate(bar => ({
      x: bar.scrollWidth - bar.clientWidth, y: bar.scrollHeight - bar.clientHeight,
    }));
    expect(overflow, String(width)).toEqual({x: 0, y: 0});
    await expect(topbar.getByRole('button', {name: /Review draft/})).toBeInViewport();
    await expect(topbar.getByRole('button', {name: 'Save startup'})).toBeInViewport();
  }
});

test('shows why a policy matched and restores the result after editing', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  const results = page.getByRole('group', {name: 'Search results'});
  const policy = results.getByRole('button', {name: /Policy 1/});
  for (const [query, context] of [
    ['OFFICE', 'Source: office'],
    ['internet', 'Destination: internet'],
    ['https', 'Destination port: https'],
    ['inspect', 'TLS profile: inspect'],
  ]) {
    await search.fill(query);
    await expect(policy).toContainText(context);
    expect(await results.evaluate(node => node.scrollWidth - node.clientWidth)).toBe(0);
  }
  await policy.click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(search).toHaveValue('inspect');
  await expect(policy).toBeFocused();
});

test('keeps interface role paths stable after removing the preceding rule', async ({page}) => {
  const state: MockState = {
    smithproxy: 'ready', commitReady: true, secondInterfaceRole: true,
    structuralCollections: ['settings.interfaces'], draftMutationBatches: [],
    initialStructuralOperations: [{
      op: 'delete', local_id: 'remove-lan', collection: 'settings.interfaces', entity_id: 'interface-role-0',
    }],
  };
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  await page.getByRole('button', {name: 'View rule 1 for Outside'}).click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  const role = editor.getByLabel('Assigned role', {exact: true});
  await expect(role).toHaveValue('Outside');
  await role.fill('External');
  await editor.getByRole('button', {name: 'Save to draft'}).click();
  await expect.poll(() => state.draftMutationBatches).toEqual([[
    {path: 'settings.interfaces.[1].role', value: 'External'},
  ]]);
});

test('finds administratively down interfaces even when other flags remain set', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', loopbackFlags: 0x8}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  const live = page.getByRole('table', {name: 'Observed network interfaces'});
  await page.getByRole('searchbox', {name: 'Interface, role, link or address'}).fill('Down');
  await expect(live).toContainText('Down · Loopback');
  const heading = page.getByRole('region', {name: 'Network interfaces'}).locator('.runtime-heading').first();
  await expect(heading).toContainText(/Sampled \d{2}:\d{2}:\d{2}/);
  await expect(heading.locator('time')).toHaveAttribute('datetime', /Z$/);
  await expect(live).not.toContainText('lan0');
  await live.getByText('Down · Loopback').click();
  await expect(live.getByText('Link flags 0x0008')).toBeVisible();
});

test('separates administrative state from uplink text in the interface inventory', async ({page}) => {
  await page.setViewportSize({width: 390, height: 844});
  const state = {smithproxy: 'ready' as const, uplinkFlags: 0};
  await mockSystemApi(page, state, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  const live = page.getByRole('table', {name: 'Observed network interfaces'});
  const search = page.getByRole('searchbox', {name: 'Interface, role, link or address'});
  const status = page.getByRole('combobox', {name: 'Admin state', exact: true});
  await search.fill('up');
  await expect(live).toContainText('Default-route uplink');
  await expect(status).toBeVisible();
  await status.selectOption('up');
  await expect(live).not.toContainText('wan0');
  await expect(live).toContainText('lan0');
  await status.selectOption('down');
  await expect(live).toContainText('wan0');
  await expect(live).not.toContainText('lan0');
  state.uplinkFlags = 69699;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(live).toContainText('No matching interfaces');
  await expect(status).toHaveValue('down');
  await page.getByRole('button', {name: 'Clear filters'}).press('Enter');
  await expect(search).toBeFocused();
  await expect(search).toHaveValue('');
  await expect(status).toHaveCount(0);
  await expect(live.locator('tbody tr')).toHaveCount(3);
});

test('filters observed interfaces without hiding configured role rules', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', secondInterfaceRole: true}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  const live = page.getByRole('table', {name: 'Observed network interfaces'});
  const filter = page.getByRole('searchbox', {name: 'Interface, role, link or address'});
  const rows = live.locator('tbody tr');
  await expect(rows).toHaveCount(3);
  for (const query of ['loopback', 'HOST', 'IPv6 · host']) {
    await filter.fill(query);
    await expect(rows).toHaveCount(1);
    await expect(rows.first()).toContainText('127.0.0.1/8');
  }
  for (const query of ['Lower up', 'global']) {
    await filter.fill(query);
    await expect(rows).toHaveCount(2);
    await expect(live).toContainText('lan0');
    await expect(live).toContainText('wan0');
  }
  await filter.fill('0X11043');
  await expect(rows).toHaveCount(2);
  await expect(live.getByText('Link flags 0x11043').first()).toBeVisible();
  await filter.fill('0x0000');
  await expect(rows).toHaveCount(1);
  await expect(live.getByText('2001:db8::2 · 0x0000')).toBeVisible();
  for (const query of ['wan0', 'OUTSIDE', 'uplink', '2001:DB8::2/64']) {
    await filter.fill(query);
    await expect(rows).toHaveCount(1);
    await expect(rows.first()).toContainText('wan0');
  }
  await expect(live.getByText('Link flags', {exact: false})).toBeHidden();
  await live.locator('summary').click();
  await expect(live.getByText('2001:db8::2 · 0x0000')).toBeVisible();
  await page.setViewportSize({width: 320, height: 800});
  expect(await live.evaluate(node => node.scrollWidth <= node.parentElement!.clientWidth)).toBe(true);
  await filter.fill('lan0');
  await expect(live.locator('details')).not.toHaveAttribute('open');
  await filter.fill('unknown');
  await expect(live).toContainText('No matching interfaces');
  await expect(page.getByRole('table', {name: 'Configured interface roles'})).toContainText('Inside');
  await page.getByRole('button', {name: 'Clear filters', exact: true}).press('Enter');
  await expect(filter).toBeFocused();
  await expect(rows).toHaveCount(3);
});

test('previews ordered draft interface roles separately from observed assignments', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', secondInterfaceRole: true,
    initialDraftChanges: [
      {path: 'settings.interfaces.[1].role', value: 'External'},
      {path: 'settings.interfaces.[1].match_type', value: 'if_address'},
      {path: 'settings.interfaces.[1].match', value: '198.51.100.0/24'},
    ],
    initialStructuralOperations: [
      {op: 'delete', local_id: 'remove-lan', collection: 'settings.interfaces', entity_id: 'interface-role-0'},
      {op: 'create', local_id: 'add-dmz', client_id: 'dmz', collection: 'settings.interfaces',
        position: {first: true}, fields: {description: 'DMZ link', match_type: 'if_name', match: 'dmz0', role: 'DMZ'}},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Interfaces', exact: true}).click();
  const live = page.getByRole('table', {name: 'Observed network interfaces'});
  await expect(live).toContainText('Outside');
  await expect(live).not.toContainText('External');
  const rules = page.getByRole('table', {name: 'Configured interface roles'});
  await expect(rules.getByRole('row').nth(1).getByRole('cell')).toHaveText(['1', 'DMZ link', 'if_name', 'dmz0', 'DMZ']);
  await expect(rules.getByRole('row').nth(2).getByRole('cell')).toHaveText([
    '2', 'WAN', 'if_address', '198.51.100.0/24', 'External',
  ]);
  await expect(rules).not.toContainText('Inside');
  await page.setViewportSize({width: 390, height: 844});
  expect(await rules.evaluate(node => node.scrollWidth - node.clientWidth)).toBe(0);
  await expect(rules.getByText('External')).toBeVisible();
  await expect(page.getByText('Draft preview', {exact: true})).toBeVisible();
  await expect(page.getByRole('button', {name: 'New role rule'})).toHaveCount(0);
  const pending = rules.getByRole('button', {name: 'View rule 1 for DMZ'});
  await pending.click();
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  const roles = editor.getByLabel('Assigned role', {exact: true});
  await expect(roles.first()).toHaveValue('DMZ');
  await expect(roles.first()).toBeInViewport({ratio: 0.99});
  await page.keyboard.press('Escape');
  await expect(pending).toBeFocused();
  await rules.getByRole('button', {name: 'View rule 2 for External'}).click();
  await expect(roles.last()).toBeInViewport({ratio: 0.99});
  await expect(editor.getByLabel('Assigned role', {exact: true}).last()).toHaveValue('External');
  await expect(editor.getByRole('button', {name: 'Move External role up'})).toBeVisible();
});

test('suggests the same draft roles in new and existing policies without changing selectors', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', secondInterfaceRole: true, commitReady: true, structuralDraftsReady: true,
    initialDraftChanges: [{path: 'settings.interfaces.[1].role', value: 'External'}],
    initialStructuralOperations: [
      {op: 'delete', local_id: 'remove-lan', collection: 'settings.interfaces', entity_id: 'interface-role-0'},
      {op: 'create', local_id: 'add-dmz', client_id: 'dmz', collection: 'settings.interfaces',
        position: {first: true}, fields: {description: 'DMZ link', match_type: 'if_name', match: 'dmz0', role: 'DMZ'}},
    ],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  for (const create of [false, true]) {
    const name = create ? 'New policy' : /Policy 1 office internet accept/i;
    await page.getByRole('button', {name}).click();
    const editor = page.getByRole('dialog', {name: create ? 'Create policy' : 'Edit Policy 1'});
    for (const direction of ['Ingress', 'Egress']) {
      const field = editor.getByLabel(`${direction} interface role`);
      const options = await field.evaluate(input =>
        Array.from((input as HTMLInputElement).list?.options ?? [], option => option.value));
      expect(options).toEqual(['DMZ', 'External']);
    }
    await expect(editor.getByLabel('Egress interface role')).toHaveValue(create ? '' : 'Outside');
    await page.keyboard.press('Escape');
    await expect(editor).toBeHidden();
  }
});

test('opens matching interface rules by draft priority when roles repeat', async ({page}) => {
  await page.setViewportSize({width: 390, height: 720});
  await mockSystemApi(page, {
    smithproxy: 'ready', secondInterfaceRole: true,
    initialStructuralOperations: [
      {op: 'create', local_id: 'edge', client_id: 'edge', collection: 'settings.interfaces',
        position: {first: true}, fields: {description: 'Backup', match_type: 'if_name', match: 'wan1', role: 'Outside'}},
    ],
  }, true);
  await page.goto('/');
  await expect(page.getByText('Config: Ready')).toBeAttached();
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  await search.fill('outside');
  const results = page.getByRole('group', {name: 'Search results'});
  const rules = results.getByRole('button').filter({hasText: 'Interface roles'});
  await expect(rules).toHaveCount(2);
  await expect(rules.first()).toContainText('Rule 1 · if_name wan1 → Outside · Backup');
  await expect(rules.first().locator('.pending-badge')).toHaveText('Pending');
  await expect(rules.last()).toContainText('Rule 3 · if_name wan0 → Outside · WAN');
  await expect(rules.last().locator('.pending-badge')).toHaveCount(0);
  const editor = page.getByRole('dialog', {name: 'Edit System settings'});
  for (const [result, index] of [[rules.last(), 2], [rules.first(), 0]] as const) {
    await result.click();
    const role = editor.getByLabel('Assigned role', {exact: true}).nth(index);
    await expect(role).toHaveValue('Outside');
    await expect(role).toBeInViewport({ratio: 1});
    await page.keyboard.press('Escape');
    await expect(result).toBeFocused();
  }
  await search.fill('wan0');
  await expect(rules).toHaveCount(1);
  await expect(rules).toContainText('Rule 3');
});

test('finds interface roles in staged selectors and new policies by direction', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready', structuralDraftsReady: true, commitReady: true,
    initialDraftChanges: [
      {path: 'settings.interfaces.[0].role', value: 'BranchLAN'},
      {path: 'policy.[0].ingress_role', value: 'BranchLAN'},
    ],
    initialStructuralOperations: [{
      op: 'create', local_id: 'branch', client_id: 'branch', collection: 'policy', position: {last: true},
      fields: {
        name: 'Outbound', disabled: false, proto: 'tcp', src: ['office'], sport: [],
        dst: ['internet'], dport: ['https'], features: [], action: 'accept', nat: '',
        ingress_role: '', egress_role: 'BranchLAN', routing: '', tls_profile: '', ssh_profile: '',
        detection_profile: '', content_profile: '', alg_dns_profile: '', script_profile: '',
      },
    }],
  }, true);
  await page.goto('/');
  const search = page.getByRole('searchbox', {name: 'Search', exact: true});
  await search.fill('branchlan');
  const results = page.getByRole('group', {name: 'Search results'});
  await expect(results.getByText('Interface roles', {exact: true})).toBeVisible();
  await expect(results.getByRole('button', {name: /Policy 1/})).toContainText('Ingress: BranchLAN');
  await expect(results.getByRole('button', {name: /Outbound/})).toContainText('Egress: BranchLAN');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const filter = page.getByRole('searchbox', {name: 'Filter policy list'});
  const policies = page.getByRole('group', {name: 'Policies'});
  await filter.fill('BRANCHLAN');
  await expect(policies.getByRole('button')).toHaveCount(2);
  await expect(policies.getByText('Ingress: BranchLAN')).toBeVisible();
  await expect(policies.getByText('Egress: BranchLAN')).toBeVisible();
  await filter.fill('Outside');
  await expect(policies.getByRole('button')).toHaveCount(1);
  await expect(policies.getByText('Egress: Outside')).toBeVisible();
  await filter.clear();
  await expect(policies.getByText('Egress: Outside')).toHaveCount(0);
});

test('filters by every assigned policy profile beyond the two visible labels', async ({page}) => {
  await mockSystemApi(page, {
    smithproxy: 'ready',
    initialDraftChanges: [{path: 'policy.[0].alg_dns_profile', value: 'branch-resolver'}],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Policy', exact: true}).click();
  const query = page.getByRole('searchbox', {name: 'Filter policy list'});
  const policy = page.getByRole('group', {name: 'Policies'}).getByRole('button', {name: /Policy 1/});
  await expect(policy).toContainText('TLS inspect · Content capture · +5');
  for (const [needle, label] of [
    ['default-ssh', 'SSH default-ssh'], ['BRANCH-resolver', 'DNS branch-resolver'],
    ['audit', 'Script audit'], ['main', 'Route main'], ['detect', 'Detect detect'],
  ]) {
    await query.fill(needle);
    await expect(policy).toContainText(label);
  }
  await query.fill('+5');
  await expect(policy).toHaveCount(0);
  await query.clear();
  await expect(policy).toContainText('TLS inspect · Content capture · +5');
});

test('keeps listener workload in view when neighborhood details arrive late', async ({page}) => {
  await page.setViewportSize({width: 390, height: 640});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.route('**/api/v1/network/neighbors/summary', async route => {
    const now = Date.now();
    const entries = Array.from({length: 8}, (_, index) => ({
      hostname: `client-${index}.example`, tags: 'office', last_seen_unix_seconds: Math.floor(now / 1000),
      samples: [{relative_days: 0, observations: 1, bytes_up: 100, bytes_down: 200, labels: []}],
    }));
    await route.fulfill({json: {
      state: 'ready', detail: 'Current neighborhood aggregates', checked_at_unix_ms: now,
      last_success_at_unix_ms: now, hosts_total: 8, active_today: 8, active_week: 8,
      tagged_hosts: 8, observations: 8, bytes_up: 800, bytes_down: 1600, entries,
    }});
  });
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  await page.route('**/assets/neighbors-*.js', async route => {
    await pending;
    await route.continue();
  });
  await page.goto('/');
  const workload = page.getByRole('region', {name: 'Listener workload'});
  const heading = workload.getByRole('heading');
  try {
    await page.getByRole('button', {name: /Workers/u}).click();
    await expect(page.getByText('Loading endpoints…')).toBeVisible();
    await expect(workload).toBeFocused();
    await expect(heading).toBeInViewport({ratio: 1});
  } finally {
    release();
  }
  await expect(page.getByText('client-7.example')).toBeVisible();
  await expect(workload).toBeFocused();
  await expect(heading).toBeInViewport({ratio: 1});
});

test('keeps interface selection and neighbor filters across network views', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  let downloads = 0;
  await page.route('**/assets/neighbors-*.js', async route => {
    downloads++;
    await pending;
    await route.continue();
  });
  await page.goto('/');
  const interfaces = page.getByRole('button', {name: 'Interfaces', exact: true});
  const neighbors = page.getByRole('button', {name: 'Neighborhood', exact: true});
  const response = page.waitForResponse('**/assets/neighbors-*.js');
  try {
    await page.getByRole('button', {name: 'Network', exact: true}).click();
    await expect(page.getByText('Loading endpoints…')).toBeVisible();
    await interfaces.click();
  } finally {
    release();
  }
  await response;
  await expect(interfaces).toHaveAttribute('aria-current', 'page');
  await neighbors.click();
  const search = page.getByRole('searchbox', {name: 'Endpoint, tag or label'});
  await search.fill('office');
  await interfaces.click();
  await neighbors.click();
  await expect(search).toHaveValue('office');
  await expect(page.getByText('workstation.example')).toBeVisible();
  expect(downloads).toBe(1);
});

test('loads neighbor details on demand and keeps totals when the module fails', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  let downloads = 0;
  await page.route('**/assets/neighbors-*.js', route => {
    downloads++;
    return route.abort();
  });
  await page.goto('/');
  const network = page.getByRole('button', {name: 'Network', exact: true});
  await expect(network).toBeVisible();
  expect(downloads).toBe(0);
  await network.click();
  const panel = page.getByRole('region', {name: 'Neighborhood activity'});
  await expect(panel).toContainText('8 known endpoints');
  await expect(panel.getByRole('alert')).toContainText('Could not load endpoint details');
  await expect(panel.getByRole('table')).toHaveCount(0);
  expect(downloads).toBe(1);
});

test('pages neighborhood endpoints and searches all activity before slicing the results', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.route('**/api/v1/network/neighbors/summary', route => {
    const now = Date.now();
    const entries = Array.from({length: 103}, (_, index) => {
      const days = index === 102 ? 7 : index % 2 ? 6 : 0;
      return {
        hostname: `client-${index}.example`, tags: 'office',
        last_seen_unix_seconds: Math.floor(now / 1000) - days * 86400,
        samples: [{relative_days: days, observations: 3, bytes_up: 1000 + index * 1000, bytes_down: 2000,
          labels: [index >= 101 ? 'video' : 'browser']}],
      };
    });
    return route.fulfill({json: {
      state: 'ready', detail: 'Current neighborhood aggregates', checked_at_unix_ms: now,
      last_success_at_unix_ms: now, hosts_total: 103, active_today: 51, active_week: 102,
      tagged_hosts: 103, observations: 309, bytes_up: 5356000, bytes_down: 206000, entries,
    }});
  });
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Neighborhood', exact: true}).click();
  const panel = page.getByRole('region', {name: 'Neighborhood activity'});
  const rows = panel.locator('tbody tr');
  const next = panel.getByRole('button', {name: 'Next'});
  const previous = panel.getByRole('button', {name: 'Previous'});
  await expect(rows).toHaveCount(50);
  await expect(panel.getByRole('status')).toHaveText('1–50 of 103 endpoints');
  await page.setViewportSize({width: 320, height: 800});
  await rows.last().evaluate(node => node.scrollIntoView({block: 'end'}));
  await expect(rows.last()).toBeInViewport({ratio: 0.99});
  await expect(next).toBeInViewport({ratio: 0.99});
  await next.click();
  await expect(rows.first()).toContainText('client-50.example');
  await expect(rows.first()).toBeInViewport({ratio: 0.99});
  await page.setViewportSize({width: 640, height: 360});
  await next.press('Enter');
  await expect(rows).toHaveCount(3);
  await expect(next).toBeDisabled();
  const range = panel.getByRole('status');
  await expect(range).toBeFocused();
  await expect(range).toBeInViewport({ratio: 1});
  await expect(rows.first().locator('td').first()).toBeInViewport();
  await page.keyboard.press('Tab');
  await expect(previous).toBeFocused();
  await previous.press('Enter');
  await expect(previous).toBeFocused();
  await expect(previous).toBeInViewport({ratio: 1});
  await previous.press('Enter');
  await expect(range).toBeFocused();
  await expect(range).toHaveText('1–50 of 103 endpoints');
  await page.setViewportSize({width: 320, height: 800});
  await next.click();
  const order = panel.getByLabel('Order by');
  await order.selectOption('traffic');
  await expect(previous).toBeDisabled();
  await expect(rows.first()).toContainText('client-102.example');
  const activity = panel.getByLabel('Endpoint activity');
  await activity.selectOption('today');
  await expect(panel.getByRole('status')).toHaveText('1–50 of 51 matching endpoints');
  await expect(previous).toBeDisabled();
  await expect(rows.first()).toContainText('client-100.example');
  await panel.getByRole('searchbox').fill('VIDEO');
  await expect(panel).toContainText('No matching endpoints');
  await activity.selectOption('week');
  await expect(panel.getByRole('status')).toHaveText('1 matching endpoint');
  await expect(rows.first()).toContainText('client-101.example');
  await expect(panel).toContainText('103 known endpoints');
  await activity.selectOption('all');
  await expect(rows).toHaveCount(2);
  await panel.getByRole('button', {name: 'Clear filters'}).press('Enter');
  await expect(panel.getByRole('searchbox')).toBeFocused();
  await expect(rows.first()).toContainText('client-102.example');
  await order.selectOption('upload');
  await expect(panel.getByRole('columnheader', {name: 'Upload'})).toHaveCount(1);
  await rows.first().locator('summary').click();
  await expect(rows.first()).toContainText('Download 2.00 kB');
  await expect(rows.first()).toContainText('Traffic 105 kB');
  await order.selectOption('download');
  await expect(rows.first().locator('summary')).toHaveText('2.00 kB');
  await expect(rows.first().locator('details')).not.toHaveAttribute('open');
  await order.selectOption('reported');
  await expect(rows.first()).toContainText('client-0.example');
});

test('filters neighborhood details independently of aggregate host counts', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  await page.getByRole('button', {name: 'Neighborhood', exact: true}).click();
  const neighbors = page.getByRole('region', {name: 'Neighborhood activity'});
  await expect(neighbors).toContainText('workstation.example');
  await expect(neighbors.locator('.runtime-heading time')).toBeVisible();
  await expect(neighbors.getByLabel('Endpoint activity')).toContainText('Active in last 7 days');
  await page.setViewportSize({width: 390, height: 800});
  const table = neighbors.getByRole('table');
  await expect(table.getByText('workstation.example')).toBeInViewport();
  expect(await table.evaluate(node => node.scrollWidth <= node.parentElement!.clientWidth)).toBe(true);
  await table.locator('summary').click();
  await expect(table.getByText('Upload 1.00 kB')).toBeVisible();
  await expect(table.getByText('Download 2.00 kB')).toBeVisible();
  const filter = neighbors.getByRole('searchbox', {name: 'Endpoint, tag or label'});
  for (const value of ['workstation', 'OFFICE', 'browser']) {
    await filter.fill(value);
    await expect(neighbors).toContainText('workstation.example');
  }
  await filter.fill('absent');
  await expect(neighbors).toContainText('No matching endpoints');
  await expect(neighbors).toContainText('8 known endpoints');
  await neighbors.getByRole('button', {name: 'Clear filters'}).click();
  await expect(filter).not.toBeFocused();
  await expect(neighbors).toContainText('workstation.example');
});

test('withholds neighborhood and TLS counters until the first successful sample', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.route('**/api/v1/network/neighbors/summary', route => route.fulfill({status: 503}));
  await page.route('**/api/v1/tls/cache/summary', route => route.fulfill({status: 503}));
  await page.goto('/');
  await page.getByRole('button', {name: 'Network', exact: true}).click();
  const neighbors = page.getByRole('region', {name: 'Neighborhood activity'});
  await expect(neighbors).toContainText('No successful');
  await expect(neighbors).not.toContainText('0 known endpoints');
  await expect(neighbors.getByRole('table')).toHaveCount(0);

  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'TLS cache', exact: true}).click();
  const cache = page.getByRole('region', {name: 'TLS interception cache'});
  await expect(cache).toContainText('No successful');
  await expect(cache).not.toContainText('Cached certificates');
});

test('keeps session sorting and inspection reachable at narrow widths', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  const summary = page.getByRole('table', {name: 'Session traffic by transport'});
  const inspect = table.getByRole('button', {name: /^Inspect session \[2001/});
  for (const width of [320, 390, 768, 1024, 1280]) {
    await page.setViewportSize({width, height: 800});
    for (const name of ['Transport', 'Sessions', 'Transferred']) {
      const header = summary.getByRole('columnheader', {name, exact: true});
      const label = header.locator('span:visible');
      await expect(label).toBeVisible();
      expect(await label.evaluate(el => el.getClientRects().length), name).toBe(1);
    }
    await expect(table.getByRole('button', {name: 'Rate'})).toBeVisible();
    await inspect.click();
    const details = table.getByRole('group', {name: 'Session details'});
    await expect(details.getByText('Upload', {exact: true})).toBeInViewport({ratio: 1});
    await expect(table.getByRole('button', {name: /^Hide session/})).toBeInViewport();
    await expect(table.getByText('[2001:db8::53]:53').first()).toBeInViewport();
    const timestamps = details.locator('time');
    await expect(timestamps).toHaveCount(2);
    for (const timestamp of await timestamps.all()) {
      const expected = await timestamp.evaluate(element => {
        const date = new Date(element.getAttribute('datetime')!);
        return [date.toLocaleDateString(), date.toLocaleTimeString()];
      });
      await expect(timestamp.locator('span')).toHaveText(expected);
    }
    if (width === 390) await expect(details.getByText('Source endpoint')).toBeHidden();
    for (const view of [table, summary]) {
      expect(await view.evaluate(node => node.scrollWidth <= node.parentElement!.clientWidth)).toBe(true);
    }
    await table.getByRole('button', {name: /^Hide session/}).click();
  }
});

for (const missing of ['activity', 'connections']) {
  test(`keeps independent session data visible without ${missing}`, async ({page}) => {
    await mockSystemApi(page, {smithproxy: 'ready'}, true);
    const path = missing === 'activity' ? 'sessions/activity' : 'sessions';
    await page.route('**/api/v1/' + path, route => route.fulfill({status: 503}));
    await page.goto('/');
    await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
    await page.getByRole('button', {name: 'Sessions', exact: true}).click();
    const region = page.getByRole('region', {name: 'Session activity'});
    await expect(region).toContainText('No successful');
    await expect(region.getByRole('table', {name: 'Observed proxy sessions'}))
      .toHaveCount(missing === 'activity' ? 1 : 0);
    await expect(region.getByRole('table', {name: 'Session traffic by transport'}))
      .toHaveCount(missing === 'connections' ? 1 : 0);
  });
}

test('reveals matching classifications and LORED status in compact session rows', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {
    smithproxy: 'ready', sessionClassifications: ['Web browsing', 'Cloud storage'],
  }, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  const filter = page.getByRole('searchbox', {name: 'Filter observed sessions'});
  const applications = table.locator('td[data-label="Application"]');
  await expect(applications.first()).toHaveText('HTTPS · Web browsing');
  await filter.fill('STORAGE');
  await expect(applications).toHaveText(['HTTPS · Cloud storage']);
  await table.getByRole('button', {name: /Inspect session/}).click();
  const details = table.getByRole('group', {name: 'Session details'});
  await expect(details).toContainText('Web browsing · Cloud storage');
  await table.getByRole('button', {name: /Hide session/}).click();
  await filter.fill('classified');
  await expect(applications).toHaveText(['HTTPS · LORED: classified', 'DNS · LORED: classified']);
  await filter.clear();
  await expect(applications).toHaveText(['HTTPS · Web browsing', 'DNS']);
});

test('finds a long destination in a full sample and follows it through a refresh', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  const host = 'region.'.repeat(30) + 'service.example';
  let reversed = false;
  await page.route('**/api/v1/sessions', route => {
    const now = Date.now();
    const entries = Array.from({length: 512}, (_, index) => ({
      id: `session-${index}`, source_address: '192.0.2.10', source_port: String(40000 + index),
      destination_address: host, destination_port: String(50000 + index),
      protocol: 'tls', policy: 'Policy 1', active: true,
      speed_up: 100, speed_down: index, bytes_up: 1000, bytes_down: index,
      first_seen_at_unix_ms: now - 10000, last_seen_at_unix_ms: now, closed_at_unix_ms: null,
    }));
    return route.fulfill({json: {
      state: 'ready', detail: 'Current live sessions', checked_at_unix_ms: now,
      last_success_at_unix_ms: now, closed_retention_seconds: 300,
      entries: reversed ? entries.reverse() : entries,
    }});
  });
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  const filter = page.getByRole('searchbox', {name: 'Filter observed sessions'});
  const rows = table.locator('tbody tr');
  await expect(rows).toHaveCount(512);
  await expect(page.getByRole('combobox', {name: 'Filter sessions by exact policy'})).toHaveCount(0);
  const destination = await rows.last().locator('code').last().innerText();
  await filter.fill(destination);
  await expect(filter).toHaveValue(destination);
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('192.0.2.10:40511');
  for (const width of [320, 768, 1230, 1280, 1440]) {
    await page.setViewportSize({width, height: 800});
    const endpoint = rows.first().locator('code').last();
    await expect(endpoint).toHaveText(destination);
    expect(await table.evaluate(el => el.scrollWidth <= el.parentElement!.clientWidth), String(width)).toBe(true);
    if (width >= 1280) {
      const source = rows.first().locator('code').first();
      expect(await source.evaluate(el => el.clientHeight <= parseFloat(getComputedStyle(el).fontSize) * 2)).toBe(true);
    }
  }
  reversed = true;
  const refreshed = page.waitForResponse('**/api/v1/sessions');
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await refreshed;
  await expect(rows).toHaveCount(1);
  await filter.fill('');
  await expect(rows).toHaveCount(512);
  await expect(rows.first()).toContainText(destination);
});

test('finds a connection by copying either displayed endpoint into the filter', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Monitoring', exact: true}).click();
  await page.getByRole('button', {name: 'Sessions', exact: true}).click();
  const table = page.getByRole('table', {name: 'Observed proxy sessions'});
  const filter = page.getByRole('searchbox', {name: 'Filter observed sessions'});
  await expect(table.locator('tbody tr')).toHaveCount(2);
  const endpoints = await table.locator('tbody code').allTextContents();
  expect(endpoints).toHaveLength(4);
  for (const endpoint of endpoints) {
    await filter.fill(endpoint);
    await expect(table.locator('tbody tr')).toHaveCount(1);
    await expect(table.getByText(endpoint, {exact: true})).toBeVisible();
  }
  await filter.fill('192.0.2.10:443');
  await expect(table).toContainText('No sessions match');
});

for (const draft of [false, true]) {
  test(`keeps pending GUI restart and sign out reachable with ${draft ? 'draft and startup actions' : 'saved configuration'}`, async ({page}) => {
    await mockSystemApi(page, {
      smithproxy: 'ready', gatewayMode: 'standalone', gatewayAuthenticated: true,
      gatewayAdministrator: 'regional-operations-administrator', unsavedConfig: draft, configSaveReady: true,
      initialDraftChanges: draft ? [{path: 'policy.[0].action', value: 'reject'}] : [],
    }, true);
    await page.route('**/api/v1/config/gui', route => route.fulfill({json: {
      state: 'ready', schema_version: 1, restart_required: true,
      backend: {bind_address: '127.0.0.1', port: 18082, base_path: '/'},
      smithproxy: null, gateway: null,
    }}));
    await page.goto('/');
    const header = page.locator('.topbar');
    const restart = header.getByRole('button', {name: 'GUI restart pending'});
    await expect(restart).toBeVisible();
    for (const width of [320, 390, 360, 621, 768, 901, 1024, 1121, 1200, 1280, 1321]) {
      await page.setViewportSize({width, height: 844});
      await expect(restart).toBeInViewport({ratio: 1});
      const title = header.getByRole('heading', {name: 'Dashboard'});
      await expect(title).toBeVisible();
      expect(await title.evaluate(node => node.clientWidth >= node.scrollWidth), String(width)).toBe(true);
      await expect(header.getByRole('button', {name: 'Sign out'})).toBeInViewport({ratio: 1});
      if (draft) {
        await expect(header.getByRole('button', {name: /Review draft/})).toBeInViewport({ratio: 1});
        await expect(header.getByRole('button', {name: 'Save startup'})).toBeInViewport({ratio: 1});
      }
      expect(await header.evaluate(bar =>
        bar.scrollWidth <= bar.clientWidth && bar.scrollHeight <= bar.clientHeight), String(width)).toBe(true);
    }
  });
}

test('reveals the active category when navigation moves above the workspace', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const nav = page.getByRole('navigation', {name: 'Primary navigation'});
  await nav.getByRole('button', {name: 'System', exact: true}).click();
  const active = nav.getByRole('button', {name: 'Administrators', exact: true});
  await active.click();
  await page.setViewportSize({width: 390, height: 800});
  await expect(active).toBeInViewport({ratio: 1});
  await nav.getByRole('button', {name: 'System settings', exact: true}).click();
  await expect(nav.getByRole('button', {name: 'System settings', exact: true})).toBeInViewport({ratio: 1});
});

test('distinguishes the signed-in identity from an empty administrator list', async ({page}) => {
  const identity = 'ops-'.padEnd(64, 'x');
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {
    smithproxy: 'ready', gatewayMode: 'standalone', gatewayAuthenticated: true,
    gatewayAdministrator: identity,
  }, false);
  await page.route('**/api/v1/admin/administrators', route => route.fulfill({json: {
    state: 'ready', revision: `sha256:${'2'.repeat(64)}`, content_hash: `sha256:${'a'.repeat(64)}`,
    restart_required: false, administrators: [],
  }}));
  await page.goto('/');
  await page.getByRole('button', {name: 'System', exact: true}).click();
  await page.getByRole('button', {name: 'Administrators', exact: true}).click();
  const accounts = page.locator('[data-system-section="administrators"]').filter({
    has: page.getByRole('heading', {name: 'Configured accounts'}),
  });
  await expect(accounts).toContainText('Signed in as ' + identity);
  await expect(accounts).toContainText('No administrator accounts are configured.');
  await expect(accounts.getByRole('listitem')).toHaveCount(0);
  expect(await accounts.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
  await accounts.getByRole('button', {name: 'Add administrator'}).click();
  await expect(accounts.getByLabel('Administrator name')).toHaveValue('');
});

test('distinguishes unavailable logs from an empty recent history', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', disabledMonitoringFeatures: ['events', 'audit']});
  await page.goto('/');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  const logs = page.locator('.logs-content');
  await expect(logs).toContainText('Operational events are not available for this management session.');
  await expect(logs.getByRole('searchbox')).toHaveCount(0);
  await page.getByRole('button', {name: 'Management audit'}).click();
  await expect(logs).toContainText('Management audit is not available for this management session.');
  await expect(logs).not.toContainText('No management mutation');
  await expect(logs.getByRole('searchbox')).toHaveCount(0);
});

test('reports an audit read failure separately from an empty result', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'});
  const endpoint = '**/api/v1/audit/recent';
  await page.route(endpoint, route => route.fulfill({status: 503}));
  await page.goto('/');
  const openAudit = async () => {
    await page.getByRole('button', {name: 'Logs', exact: true}).click();
    await page.getByRole('button', {name: 'Management audit'}).click();
  };
  await openAudit();
  const logs = page.locator('.logs-content');
  await expect(logs).toContainText('Unavailable');
  await expect(logs).not.toContainText('No management mutation');
  await expect(logs.getByRole('searchbox')).toHaveCount(0);
  await page.route(endpoint, route => route.fulfill({json: {
    source: 'gui-core', actor_available: false, entries: [],
  }}));
  await page.reload();
  await openAudit();
  await expect(logs).toContainText('No recent audit records.');
  await expect(logs).not.toContainText('Unavailable');
});

for (const history of [
  {
    endpoint: 'audit', filter: 'Outcome', value: 'conflict', message: 'No recent audit records.',
    empty: {source: 'gui-core', actor_available: false, entries: []},
  },
  {
    endpoint: 'events', filter: 'Severity', value: 'attention', message: 'No recent operational events.',
    empty: {source: 'gui-core', smithproxy_events_available: false, events: []},
  },
]) {
  test(`keeps active ${history.endpoint} filters editable when a refresh empties the history`, async ({page}) => {
    await mockSystemApi(page, {smithproxy: 'ready'}, true);
    await page.goto('/');
    await page.getByRole('button', {name: 'Logs', exact: true}).click();
    if (history.endpoint === 'audit') {
      await page.getByRole('button', {name: 'Management audit'}).click();
    }
    const logs = page.locator('.logs-content');
    const filter = logs.getByRole('combobox', {name: history.filter});
    await filter.selectOption(history.value);
    let unavailable = false;
    await page.route(`**/api/v1/${history.endpoint}/recent`, route => route.fulfill(
      unavailable ? {status: 503} : {json: history.empty},
    ));
    const refresh = () => page.evaluate(() => window.dispatchEvent(new Event('online')));
    await refresh();
    await expect(logs).toContainText(history.message);
    await expect(filter).toHaveValue(history.value);

    unavailable = true;
    await refresh();
    await expect(logs).toContainText('Unavailable');
    await expect(logs).not.toContainText(history.message);
    await expect(logs).toContainText('Last successful update');
    await expect(filter).toHaveValue(history.value);

    unavailable = false;
    await refresh();
    await expect(logs).toContainText(history.message);
    await expect(logs).not.toContainText('Unavailable');
    await logs.getByRole('button', {name: 'Clear filters'}).press('Enter');
    await expect(filter).toHaveCount(0);
    await expect(logs).toBeFocused();
    await expect(logs).toContainText(history.message);
  });
}

test('finds audit records by authentication method without matching partial method names', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'});
  const entries = ['gateway', 'session', 'none'].map((authentication, index) => ({
    id: `audit-${index + 1}`, occurred_at_unix_ms: Date.now(),
    request_id: `abc-${index + 1}`, operation: 'api.mutation', outcome: 'rejected',
    authentication, actor: null, target_count: 0, targets: [], targets_truncated: false,
  }));
  await page.route('**/api/v1/audit/recent', route => route.fulfill({json: {
    source: 'gui-core', actor_available: false, entries,
  }}));
  await page.goto('/');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  await page.getByRole('button', {name: 'Management audit'}).click();
  const search = page.getByRole('searchbox', {name: /authentication method/});
  const rows = page.getByRole('list', {name: 'Management audit'}).getByRole('listitem');
  await expect(rows).toHaveCount(3);
  for (const entry of entries) {
    await search.fill(entry.authentication.toUpperCase());
    await expect(rows).toHaveCount(1);
    await expect(rows.getByText(entry.request_id)).toBeVisible();
  }
  await search.fill('gate');
  await expect(rows).toHaveCount(0);
});

test('limits broad audit searches without hiding specific matches', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'});
  const targets = Array.from({length: 32}, (_, i) => `policy.[${i}].action`);
  const prefix = 'policy.'.padEnd(500, 'x');
  targets[30] = prefix + '.[30].action';
  targets[31] = prefix + '.[31].action';
  await page.route('**/api/v1/audit/recent', route => route.fulfill({json: {
    source: 'gui-core', actor_available: false,
    entries: [{
      id: 'audit-3', occurred_at_unix_ms: Date.now(), request_id: 'ac12-9',
      operation: 'config.draft.commit', outcome: 'succeeded', authentication: 'gateway', actor: null,
      target_count: targets.length, targets, targets_truncated: false,
    }],
  }}));
  await page.goto('/');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  await page.getByRole('button', {name: 'Management audit'}).click();
  const audit = page.getByRole('list', {name: 'Management audit'});
  await expect(page.locator('.logs-content')).toContainText('Configuration committed');
  const search = page.getByRole('searchbox', {name: /Request ID/});
  await search.fill('policy');
  const paths = audit.locator('.audit-path:visible');
  await expect(paths).toHaveText(targets.slice(0, 3));
  await audit.getByText('29 more matching paths').click();
  await expect(paths).toHaveText(targets);
  await audit.getByText('29 more matching paths').click();
  await search.fill('[1');
  await expect(audit.getByText('29 more paths · 8 matches')).toBeVisible();
  await search.fill('[31]');
  await expect(paths).toHaveText([targets[31]!]);
  const copied = await paths.first().innerText();
  await search.fill(copied);
  await expect(search).toHaveValue(copied);
  await expect(paths).toHaveText([copied]);
  await expect(audit.getByText('31 more paths')).toBeVisible();
  await expect(audit).not.toContainText('omitted');
});

test('reveals matching audit paths and distinguishes omitted targets on mobile', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {smithproxy: 'ready'});
  const paths = ['policy.[0].' + 'source'.repeat(20), 'policy.[42].action'];
  await page.route('**/api/v1/audit/recent', route => route.fulfill({json: {
    source: 'gui-core', actor_available: false,
    entries: [{
      id: 'audit-2', occurred_at_unix_ms: Date.now(), request_id: 'ac12-8',
      operation: 'config.draft.commit', outcome: 'succeeded', authentication: 'gateway', actor: null,
      target_count: 5, targets: paths, targets_truncated: true,
    }],
  }}));
  await page.goto('/');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  await page.getByRole('button', {name: 'Management audit'}).click();
  const audit = page.getByRole('list', {name: 'Management audit'});
  await expect(audit.getByText('3 paths omitted')).toBeVisible();
  const first = audit.getByText(paths[0]!, {exact: true});
  const second = audit.getByText(paths[1]!, {exact: true});
  const more = audit.getByText('1 more path', {exact: true});
  await expect(first).toBeVisible();
  await expect.poll(() => first.evaluate(node => node.scrollWidth <= node.clientWidth)).toBe(true);
  await expect(second).toBeHidden();
  await more.focus();
  await page.keyboard.press('Enter');
  await expect(second).toBeVisible();
  await page.keyboard.press('Enter');
  await expect(second).toBeHidden();
  const search = page.getByRole('searchbox', {name: /Request ID/});
  await search.fill('POLICY.[42]');
  await expect(second).toBeVisible();
  await expect(first).toBeHidden();
  await more.click();
  await expect(first).toBeVisible();
  await expect(audit.getByText('ac12-8')).toBeHidden();
  await search.fill('policy.');
  await expect(more).toHaveCount(0);
  await expect(first).toBeVisible();
  await expect(second).toBeVisible();
  await expect(audit.getByText('3 paths omitted')).toBeVisible();
});

test('defers log views and keeps the selected audit tab while loading', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready', jobFailure: true}, true);
  let downloads = 0;
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  await page.route('**/assets/logs-view-*.js', async route => {
    downloads++;
    await pending;
    await route.continue();
  });
  await page.goto('/');
  await expect(page.locator('.logs-nav-item .nav-badge')).toHaveText('1');
  expect(downloads).toBe(0);
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  try {
    await expect(page.getByText('Loading logs…')).toBeVisible();
    await page.getByRole('button', {name: 'Management audit'}).click();
    await expect.poll(() => downloads).toBe(1);
  } finally {
    release();
  }
  await expect(page.locator('.logs-content')).toContainText('Management audit');
  await page.getByRole('button', {name: 'Operational events'}).click();
  await expect(page.getByRole('list', {name: 'Operational events'})).toBeVisible();
  expect(downloads).toBe(1);
});

test('distinguishes a missing log module from an empty log', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'});
  await page.route('**/assets/logs-view-*.js', route => route.abort());
  await page.goto('/');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  await expect(page.locator('.logs-content').getByRole('alert')).toContainText('Could not load log views');
  await page.getByRole('button', {name: 'Dashboard', exact: true}).click();
  await expect(page.locator('.logs-content')).toHaveCount(0);
});

test('combines audit method, outcome and path across pages', async ({page}) => {
  await mockSystemApi(page, {smithproxy: 'ready'});
  const entries = Array.from({length: 60}, (_, index) => ({
    id: `audit-${index + 1}`, occurred_at_unix_ms: Date.now() - 60000 + index,
    request_id: `abc-${index + 1}`, operation: 'config.draft.commit',
    outcome: index < 30 ? 'conflict' : 'succeeded',
    authentication: index % 2 ? 'gateway' : 'session', actor: null,
    target_count: 1, targets: [`policy.[${index}].action`], targets_truncated: false,
  }));
  await page.route('**/api/v1/audit/recent', route => route.fulfill({json: {
    source: 'gui-core', actor_available: false, entries,
  }}));
  await page.goto('/');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  await page.getByRole('button', {name: 'Management audit'}).click();
  const logs = page.locator('.logs-content');
  const method = logs.getByRole('combobox', {name: 'Authentication', exact: true});
  const outcome = logs.getByRole('combobox', {name: 'Outcome', exact: true});
  const search = logs.getByRole('searchbox');
  const rows = logs.getByRole('listitem');
  const pages = logs.getByRole('group', {name: 'Audit pages'});

  await pages.getByRole('button', {name: 'Older'}).click();
  await method.selectOption('session');
  await expect(pages).toContainText('1–25 of 30');
  await outcome.selectOption('conflict');
  await expect(rows).toHaveCount(15);
  await search.fill('policy.[2].action');
  await expect(rows).toHaveCount(1);
  await expect(method).toHaveValue('session');
  await expect(outcome).toHaveValue('conflict');
  for (const width of [1280, 768, 390, 320]) {
    await page.setViewportSize({width, height: 800});
    await expect(method).toBeInViewport({ratio: 1});
    const methodBox = await method.boundingBox();
    const outcomeBox = await outcome.boundingBox();
    expect(methodBox?.y, String(width)).toBe(outcomeBox?.y);
    expect(await logs.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  }
  await method.selectOption('gateway');
  await expect(logs).toContainText('No audit records match the current filters.');
  await logs.getByRole('button', {name: 'Clear filters'}).press('Enter');
  await expect(search).toBeFocused();
  await expect(method).toHaveValue('all');
  await expect(outcome).toHaveValue('all');
  await expect(pages).toContainText('1–25 of 60');
});

for (const initialCount of [23, 24, 25]) {
  test(`keeps the last audit detail when a page of ${initialCount} records overflows`, async ({page}) => {
    await mockSystemApi(page, {smithproxy: 'ready'});
    const entries = Array.from({length: 27}, (_, index) => ({
      id: `audit-${index + 1}`, occurred_at_unix_ms: Date.now() - 60000 + index,
      request_id: `abc-${index + 1}`, operation: 'config.draft.commit',
      outcome: 'succeeded', authentication: 'gateway', actor: null,
      target_count: 1, targets: [`policy.[${index}].action`], targets_truncated: false,
    }));
    let count = initialCount;
    await page.route('**/api/v1/audit/recent', route => route.fulfill({json: {
      source: 'gui-core', actor_available: false, entries: entries.slice(0, count),
    }}));
    await page.goto('/');
    await page.getByRole('button', {name: 'Logs', exact: true}).click();
    await page.getByRole('button', {name: 'Management audit'}).click();
    const rows = page.getByRole('list', {name: 'Management audit'}).getByRole('listitem');
    await expect(rows).toHaveCount(initialCount);
    const summary = rows.last().locator('summary');
    await summary.press('Enter');
    await expect(rows.last().locator('dl')).toBeInViewport({ratio: 1});
    const pages = page.getByRole('group', {name: 'Audit pages'});
    if (initialCount === 24) {
      count++;
      await page.evaluate(() => window.dispatchEvent(new Event('online')));
      await expect(rows).toHaveCount(25);
      await expect(pages).toHaveCount(0);
      await expect(summary).toBeFocused();
    }
    count = 26;
    await page.evaluate(() => window.dispatchEvent(new Event('online')));
    await expect(pages).toContainText(`${27 - initialCount}–26 of 26`);
    await expect(rows.last().getByText('abc-1')).toBeInViewport();
    await expect(summary).toBeFocused();
    await pages.getByRole('button', {name: 'Newer'}).click();
    await expect(rows.first()).toContainText('policy.[25].action');

    // Closing the detail before the next refresh resumes following the newest records.
    await summary.press('Enter');
    await summary.press('Enter');
    count++;
    await page.evaluate(() => window.dispatchEvent(new Event('online')));
    await expect(pages).toContainText('1–25 of 27');
    await expect(rows.first()).toContainText('policy.[26].action');
  });
}

test('pages audit history newest first and searches beyond the visible page', async ({page}) => {
  await page.setViewportSize({width: 390, height: 800});
  await mockSystemApi(page, {smithproxy: 'ready'});
  const entries = Array.from({length: 52}, (_, index) => ({
    id: `audit-${index + 1}`, occurred_at_unix_ms: Date.now() - 60000 + index,
    request_id: `abc-${index + 1}`, operation: 'config.draft.commit',
    outcome: index < 26 ? 'conflict' : 'succeeded', authentication: 'gateway', actor: null,
    target_count: 1, targets: [`policy.[${index}].action`], targets_truncated: false,
  }));
  let unavailable = false;
  await page.route('**/api/v1/audit/recent', route => route.fulfill(unavailable ? {status: 503} : {
    json: {source: 'gui-core', actor_available: false, entries},
  }));
  await page.goto('/');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  await page.getByRole('button', {name: 'Management audit'}).click();
  const pages = page.getByRole('group', {name: 'Audit pages'});
  const rows = page.getByRole('list', {name: 'Management audit'}).getByRole('listitem');
  const older = pages.getByRole('button', {name: 'Older'});
  const newer = pages.getByRole('button', {name: 'Newer'});
  await expect(rows).toHaveCount(25);
  await expect(rows.first()).toContainText('policy.[51].action');
  const list = page.getByRole('list', {name: 'Management audit'});
  expect(await list.evaluate(el => el.scrollHeight <= el.clientHeight + 1)).toBe(true);
  const logs = page.locator('.logs-content');
  await logs.evaluate(el => { el.scrollTop = el.scrollHeight; });
  await expect(rows.last()).toBeInViewport({ratio: 0.9});
  await expect(newer).toBeDisabled();
  await expect(older).toBeInViewport();
  await older.click();
  await expect(pages).toContainText('26–50 of 52');
  await expect(rows.first()).toBeInViewport({ratio: 0.9});
  await older.press('Enter');
  await expect(rows).toHaveCount(2);
  await expect(older).toBeDisabled();
  const range = pages.getByRole('status');
  await expect(range).toBeFocused();
  await expect(range).toHaveText('51–52 of 52');
  await page.setViewportSize({width: 640, height: 360});
  await newer.press('Enter');
  await expect(newer).toBeInViewport({ratio: 1});
  await expect(rows.first()).toBeInViewport();
  await older.press('Enter');
  await expect(range).toBeFocused();
  await expect(range).toBeInViewport({ratio: 1});
  await page.setViewportSize({width: 390, height: 800});
  await page.keyboard.press('Tab');
  await expect(rows.first().locator('summary')).toBeFocused();
  await newer.press('Enter');
  await expect(newer).toBeFocused();
  await newer.press('Enter');
  await expect(range).toBeFocused();
  await expect(range).toHaveText('1–25 of 52');
  await page.keyboard.press('Tab');
  await expect(older).toBeFocused();
  await older.press('Enter');
  await page.getByRole('combobox', {name: 'Outcome'}).selectOption('conflict');
  await expect(pages).toContainText('1–25 of 26');
  await expect(rows.first()).toContainText('policy.[25].action');
  await page.getByRole('searchbox', {name: /Request ID/}).fill('[0]');
  await expect(pages).toHaveCount(0);
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText('policy.[0].action');
  await page.getByRole('button', {name: 'Clear filters'}).click();
  await expect(pages).toContainText('1–25 of 52');
  expect(await pages.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);

  // A new audit record must not displace the last row while it is being read.
  await older.click();
  await rows.last().locator('summary').click();
  await expect(rows.last().getByText('abc-3')).toBeVisible();
  unavailable = true;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(range).toContainText('Cached');
  await expect(range).toBeInViewport();
  await expect(rows.last().getByText('abc-3')).toBeVisible();

  unavailable = false;
  entries.push({...entries[51], id: 'audit-53', request_id: 'abc-53',
    occurred_at_unix_ms: Date.now(), targets: ['policy.[52].action']});
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(range).not.toContainText('Cached');
  await expect(pages).toContainText('27–51 of 53');
  await expect(rows.last().getByText('abc-3')).toBeVisible();
  await older.click();
  await expect(pages).toContainText('52–53 of 53');
  await expect(rows.first()).toContainText('policy.[1].action');
  await newer.click();
  await expect(pages).toContainText('27–51 of 53');
  const latest = pages.getByRole('button', {name: 'Latest'});
  await page.setViewportSize({width: 320, height: 640});
  await expect(latest).toBeInViewport();
  expect(await pages.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  unavailable = true;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(range).toContainText('Cached');
  const buttonTops = await pages.getByRole('button').evaluateAll(buttons =>
    buttons.map(button => button.getBoundingClientRect().top));
  expect(new Set(buttonTops).size).toBe(1);
  expect(await pages.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  unavailable = false;
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(range).not.toContainText('Cached');
  await newer.click();
  await expect(pages).toContainText('2–26 of 53');
  await expect(latest).toHaveCount(0);
  await older.click();
  await latest.press('Enter');
  await expect(range).toBeFocused();
  await expect(range).toHaveText('1–25 of 53');
  await expect(latest).toHaveCount(0);
  await expect(rows.first()).toContainText('policy.[52].action');
  await older.click();
  entries.splice(0, 30);
  await page.evaluate(() => window.dispatchEvent(new Event('online')));
  await expect(pages).toHaveCount(0);
  await expect(rows.first()).toContainText('policy.[52].action');
});

test('keeps the oldest operational event reachable on short screens', async ({page}) => {
  await page.setViewportSize({width: 390, height: 600});
  await mockSystemApi(page, {smithproxy: 'ready', jobFailure: true}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Logs', exact: true}).click();
  const list = page.getByRole('list', {name: 'Operational events'});
  await expect(list.getByRole('listitem')).toHaveCount(2);
  await list.locator('summary').first().click();
  expect(await list.evaluate(el => el.scrollHeight <= el.clientHeight + 1)).toBe(true);
  const logs = page.locator('.logs-content');
  await logs.evaluate(el => { el.scrollTop = el.scrollHeight; });
  await expect(list.getByRole('listitem').last()).toBeInViewport({ratio: 0.9});
  const oldest = list.getByRole('listitem').last();
  await oldest.locator('summary').press('Enter');
  await expect(oldest.locator('dl')).toBeInViewport({ratio: 1});
  await expect(oldest.locator('summary')).toBeFocused();
  await page.getByRole('button', {name: 'Management audit'}).click();
  await expect(logs.getByRole('heading', {name: 'Management audit'})).toBeInViewport();
});

test('opens system pages at the top after reading a long settings page', async ({page}) => {
  await page.setViewportSize({width: 390, height: 640});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  const select = (name: string) => page.getByRole('button', {name, exact: true}).click();
  await select('System');
  await select('Administrators');
  await expect(page.getByRole('heading', {name: 'Configured accounts'})).toBeVisible();
  await select('System settings');
  const panel = page.locator('.content:has(.system-grid)');
  const title = panel.locator('.section-head h2').first();
  await panel.evaluate(el => { el.scrollTop = el.scrollHeight; });
  await expect(title).not.toBeInViewport();
  await select('Administrators');
  await expect(title).toBeInViewport();
  await panel.evaluate(el => { el.scrollTop = el.scrollHeight; });
  await select('System settings');
  await expect(title).toBeInViewport();
});

test('reveals the object filters when switching to another long category', async ({page}) => {
  await page.setViewportSize({width: 390, height: 640});
  await mockSystemApi(page, {smithproxy: 'ready'}, true);
  await page.goto('/');
  await page.getByRole('button', {name: 'Objects', exact: true}).click();
  const panel = page.locator('.content:has(.object-section)');
  const search = page.getByRole('searchbox', {name: 'Filter object list'});
  await panel.evaluate(el => { el.scrollTop = el.scrollHeight; });
  await expect(search).not.toBeInViewport();
  const categories = page.getByRole('group', {name: 'Object categories', exact: true});
  await categories.getByRole('button', {name: 'Profiles and routing'}).click();
  await expect(search).toBeInViewport();
});

test('requires a fresh resource file after leaving the startup editor', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  await page.route('**/api/v1/config/archive', route => route.fulfill({json: {
    state: 'ready', content_hash: revision, resources: [],
  }}));
  await page.goto('/');
  const select = (name: string) => page.getByRole('button', {name, exact: true}).click();
  const open = async () => {
    await select('System');
    await page.getByText('Add or replace resource', {exact: true}).click();
  };
  await open();
  const path = page.getByLabel('Managed resource path');
  const picker = page.getByLabel('Managed resource file');
  const add = page.getByRole('button', {name: 'Add resource', exact: true});
  const file = {name: 'notice.html', mimeType: 'text/html', buffer: Buffer.from('notice')};
  const executable = page.getByLabel('Store this resource as executable');
  await executable.check();
  await path.fill('templates/notice.html');
  await picker.setInputFiles(file);
  await expect(add).toBeEnabled();
  await select('System settings');
  await select('Startup & backups');
  await expect(picker).toHaveValue(/notice.html$/);
  await expect(add).toBeEnabled();
  await expect(executable).toBeChecked();
  await select('Dashboard');
  await open();
  await expect(picker).toHaveValue('');
  await expect(path).toHaveValue('templates/notice.html');
  await expect(executable).not.toBeChecked();
  await expect(add).toBeDisabled();
  await picker.setInputFiles(file);
  await expect(add).toBeEnabled();
});

test('prepares an exact startup resource path without retargeting a selected file', async ({page}) => {
  const revision = `sha256:${'2'.repeat(64)}`;
  await mockSystemApi(page, {
    smithproxy: 'ready', configSaveReady: true,
    configRevision: revision, savedConfigRevision: revision,
  }, true);
  const first = 'templates/branch notice.html';
  const second = 'templates/head office.html ';
  let available = [first, second];
  const writes: string[] = [];
  await page.route('**/api/v1/config/archive', route => route.fulfill({json: {
    state: 'ready', content_hash: revision,
    resources: available.map(path => ({path, size: 15, executable: path === second})),
  }}));
  await page.route('**/api/v1/config/archive/resource/write?*', route => {
    writes.push(new URL(route.request().url()).searchParams.get('path')!);
    return route.fulfill({json: {state: 'written', restart_required: true, content_hash: revision}});
  });
  await page.setViewportSize({width: 320, height: 800});
  await page.goto('/');
  const button = (name: string) => page.getByRole('button', {name, exact: true});
  await button('System').click();
  const picker = page.getByLabel('Managed resource file');
  const path = page.getByLabel('Managed resource path');
  const executable = page.getByLabel('Store this resource as executable');
  const replace = button('Replace resource');
  const file = {name: 'notice.html', mimeType: 'text/html', buffer: Buffer.from('new notice')};
  await button('Remove ' + first).click();
  await button('Use path ' + first).click();
  await expect(button('Confirm removal of ' + first)).toHaveCount(0);
  await expect(path).toHaveValue(first);
  await expect(picker).toBeFocused();
  await expect(picker).toBeInViewport();
  await picker.setInputFiles(file);
  await executable.check();
  await button('Use path ' + first).click();
  await expect(replace).toBeEnabled();
  await button('Use path ' + second.trim()).click();
  await expect(path).toHaveValue(second);
  await expect(page.getByText('Replacing "templates/head office.html " · 15 B · executable')).toBeVisible();
  await expect(picker).toHaveValue('');
  await expect(executable).not.toBeChecked();
  await expect(replace).toBeDisabled();
  await picker.setInputFiles(file);
  await executable.check();
  await button('Remove ' + first).click();
  await expect(button('Confirm removal of ' + first)).toBeVisible();
  await path.fill(first);
  await expect(button('Confirm removal of ' + first)).toHaveCount(0);
  await path.fill(second);
  await expect(picker).toHaveValue(/notice.html$/);
  await expect(executable).toBeChecked();
  await button('Remove ' + first).click();
  await expect(button('Confirm removal of ' + first)).toBeVisible();
  await page.route('**/api/v1/config/archive', route => route.fulfill({status: 404}), {times: 1});
  await button('Refresh resources').click();
  await expect(page.getByRole('alert')).toContainText('Could not load startup resources. System API returned HTTP 404.');
  await expect(picker).toHaveCount(0);
  await button('Refresh resources').click();
  await expect(button('Remove ' + first)).toBeVisible();
  await expect(button('Confirm removal of ' + first)).toHaveCount(0);
  await button('Use path ' + second.trim()).click();
  await expect(executable).not.toBeChecked();
  await expect(picker).toHaveValue('');
  await expect(replace).toBeDisabled();

  available = [first, second.trim()];
  await button('Refresh resources').click();
  await expect(page.getByText(/New path ends in whitespace/)).toBeVisible();
  await expect(path).toHaveValue(second);
  await expect(button('Add resource')).toBeDisabled();
  available = [first, second];
  await button('Refresh resources').click();
  await expect(replace).toBeDisabled();
  expect(writes).toEqual([]);
  await picker.setInputFiles(file);
  await replace.click();
  await expect.poll(() => writes).toEqual([second]);
});
