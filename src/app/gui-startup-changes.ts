import type {GuiBootstrapConfiguration, GuiConfiguration} from '../api/system-client';

const sections = {
  backend: 'Listener',
  frontend: 'Frontend assets',
  smithproxy: 'Smithproxy core connection',
  gateway: 'Browser gateway',
} satisfies Record<keyof GuiBootstrapConfiguration, string>;

type Section = Record<string, string | boolean | number>;

function sameSection(saved: Section | undefined, draft: Section | undefined): boolean {
  if (saved === draft) return true;
  if (!saved || !draft) return false;
  return Object.keys(saved).length === Object.keys(draft).length &&
    Object.keys(saved).every(key => saved[key] === draft[key]);
}

// Compare only persisted fields. Runtime telemetry and disabled editor sections
// must never turn a reverted edit into a pending publication.
export function guiStartupChanges(saved: GuiConfiguration | undefined, draft: GuiBootstrapConfiguration) {
  if (!saved) return [];
  const changes: string[] = [];
  for (const key of Object.keys(sections) as Array<keyof GuiBootstrapConfiguration>) {
    if (!sameSection(saved[key], draft[key])) changes.push(sections[key]);
  }
  return changes;
}
