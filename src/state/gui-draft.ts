import type {GuiBootstrapConfiguration, GuiConfiguration} from '../api/system-client';

type OptionalSections = Pick<GuiBootstrapConfiguration, 'frontend' | 'smithproxy' | 'gateway'>;

export type EditableGuiConfiguration = GuiBootstrapConfiguration & {
  // Disabled sections stay in this edit only. The API serializes active sections by name.
  disabled?: Partial<OptionalSections>;
};

const guiSectionDefaults = {
  frontend: {
    assetRoot: '/usr/share/smithproxy-gui',
  },
  smithproxy: {
    apiUrl: 'https://127.0.0.1:55555',
    caCert: '/run/smithproxy-gui/api-ca.pem',
    apiTokenFile: '/run/smithproxy/gui-api.key',
    previousApiTokenFile: '/run/smithproxy/gui-api.previous.key',
    credentialEnabled: true,
    bootstrapFreshnessSeconds: 300,
    rotationSeconds: 86400,
    overlapSeconds: 3600,
    cliSocket: '/run/smithproxy-cli.sock',
  },
  gateway: {
    secretFile: '/run/smithproxy/gui-gateway.key',
    previousSecretFile: '/run/smithproxy/gui-gateway.previous.key',
    credentialEnabled: true,
    bootstrapFreshnessSeconds: 300,
    rotationSeconds: 86400,
    overlapSeconds: 3600,
  },
};

export function createGuiDraft(value: GuiConfiguration | undefined): EditableGuiConfiguration {
  const current = value?.state === 'ready' ? value : undefined;
  const smithproxy = current ? current.smithproxy : guiSectionDefaults.smithproxy;
  return {
    backend: current?.backend ? {...current.backend} : {
      bindAddress: '127.0.0.1', port: 18082, basePath: '/smithproxy-gui',
    },
    frontend: current?.frontend ? {...current.frontend} : undefined,
    smithproxy: smithproxy ? {...smithproxy} : undefined,
    gateway: current?.gateway ? {...current.gateway} : undefined,
  };
}

export function toggleSection(draft: EditableGuiConfiguration, section: keyof OptionalSections, enabled: boolean) {
  if (enabled) {
    const restored = draft.disabled?.[section] ?? guiSectionDefaults[section];
    return {...draft, [section]: {...restored}};
  }
  return {...draft, disabled: {...draft.disabled, [section]: draft[section]}, [section]: undefined};
}
