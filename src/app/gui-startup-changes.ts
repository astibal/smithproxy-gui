import type {GuiBootstrapConfiguration, GuiConfiguration} from '../api/system-client';

const rotation = {
  credentialEnabled: 'Credential enabled',
  bootstrapFreshnessSeconds: 'Bootstrap freshness (seconds)',
  rotationSeconds: 'Rotation interval (seconds)',
  overlapSeconds: 'Credential overlap (seconds)',
};

// Only fields published by the editor belong here. Do not compare runtime
// telemetry or cached inputs from disabled sections.
const sections = {
  backend: {
    label: 'Listener',
    fields: {bindAddress: 'Bind address', port: 'Backend port', basePath: 'Public frontend base path'},
  },
  frontend: {
    label: 'Frontend assets',
    fields: {assetRoot: 'Frontend asset root'},
  },
  smithproxy: {
    label: 'Smithproxy core connection',
    fields: {
      apiUrl: 'Smithproxy API URL',
      caCert: 'API CA certificate',
      apiTokenFile: 'Current GUI API credential file',
      previousApiTokenFile: 'Previous GUI API credential file',
      cliSocket: 'CLI broker Unix socket',
      ...rotation,
    },
  },
  gateway: {
    label: 'Browser gateway',
    fields: {secretFile: 'Gateway credential file', previousSecretFile: 'Previous gateway credential file', ...rotation},
  },
} satisfies {
  [K in keyof GuiBootstrapConfiguration]: {
    label: string;
    fields: Record<keyof NonNullable<GuiBootstrapConfiguration[K]>, string>;
  };
};

type Section = Record<string, string | boolean | number>;

function display(value: Section[string] | undefined): string {
  if (value === undefined) return 'Not configured';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (value === '' || Number.isNaN(value)) return 'Empty';
  return String(value);
}

function changedFields(section: string, labels: Record<string, string>, saved?: Section, draft?: Section) {
  return Object.entries(labels).flatMap(([key, label]) => {
    const before = saved?.[key];
    const after = draft?.[key];
    if (before === after) return [];
    // A removed section only exposes its toggle until the user enables it again.
    const target = draft ? `${section}.${key}` : section;
    return [{target, label, saved: display(before), draft: display(after)}];
  });
}

export function guiStartupChanges(
  saved: GuiConfiguration | GuiBootstrapConfiguration | undefined,
  draft: GuiBootstrapConfiguration,
) {
  if (!saved) return [];
  const changes = [];
  for (const key of Object.keys(sections) as Array<keyof GuiBootstrapConfiguration>) {
    if (saved[key] === draft[key]) continue;
    const {label, fields} = sections[key];
    const rows = changedFields(key, fields, saved[key], draft[key]);
    if (rows.length) changes.push({label, rows});
  }
  return changes;
}
