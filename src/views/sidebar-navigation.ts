import {html, nothing, type TemplateResult} from 'lit';
import {
  logsNavigation,
  monitoringNavigation,
  networkNavigation,
  objectNavigation,
  systemNavigation,
  type ApplicationSection,
  type LogsView,
  type MonitoringView,
  type NetworkView,
  type ObjectKindFilter,
  type PrimaryNavigationItem,
  type SecurityObjectFilter,
  type SystemView,
} from '../app/navigation';

// Primary buttons collapse to icons on phones. Each section needs a distinct
// silhouette even without a label or a particular system font.
const iconPaths: Record<PrimaryNavigationItem, string> = {
  Dashboard: 'M3 3h7v10H3z M14 3h7v6h-7z M3 17h7v4H3z M14 13h7v8h-7z',
  Network: 'M9 3h6v5H9z M3 16h6v5H3z M15 16h6v5h-6z M12 8v4 M6 16v-4h12v4',
  Objects: 'M12 2 2 7l10 5 10-5z M2 12l10 5 10-5 M2 17l10 5 10-5',
  Policy: 'M12 2 4 5v6q0 7 8 11 8-4 8-11V5z M8.5 11.5l2.5 2.5 5-5',
  Draft: 'M4 16 17 3l4 4L8 20l-5 1z M14 6l4 4 M13 21h8',
  Monitoring: 'M2 12h5l3-9 4 18 3-9h5',
  Logs: 'M5 2h10l4 4v16H5z M14 2v5h5 M9 11h6 M9 15h6 M9 19h3',
  System: 'M3 6h4m4 0h10 M3 12h11m4 0h3 M3 18h4m4 0h10 M7 4h4v4H7z M14 10h4v4h-4z M7 16h4v4H7z',
};

const expandableItems = ['Network', 'Objects', 'Monitoring', 'Logs', 'System'] as const;
export type ExpandableNavigationItem = (typeof expandableItems)[number];

export interface SidebarNavigationViewModel {
  items: ReadonlyArray<PrimaryNavigationItem>;
  activeSection: ApplicationSection;
  compact: boolean;
  expanded: Readonly<Record<ExpandableNavigationItem, boolean>>;
  networkView: NetworkView;
  objectKindFilter: ObjectKindFilter;
  securityObjectFilter: SecurityObjectFilter;
  monitoringView: MonitoringView;
  logsView: LogsView;
  systemView: SystemView;
  badge(item: PrimaryNavigationItem): string | undefined;
  objectCount(category: (typeof objectNavigation)[number]): string | undefined;
  selectPrimary(item: PrimaryNavigationItem): void;
  selectNetwork(kind: NetworkView): void;
  selectObject(kind: ObjectKindFilter, securityFilter?: SecurityObjectFilter): void;
  selectMonitoring(kind: MonitoringView): void;
  selectLogs(kind: LogsView): void;
  selectSystem(kind: SystemView): void;
}

function isExpandable(item: PrimaryNavigationItem): item is ExpandableNavigationItem {
  return expandableItems.some(group => group === item);
}

/**
 * Renders the primary and secondary navigation from application-owned state.
 * The application remains responsible for selection side effects and loading.
 */
export function renderSidebarNavigation(model: SidebarNavigationViewModel): TemplateResult {
  return html`<aside class="sidebar">
    <div class="brand"><span class="brand-mark">S</span><span>Smithproxy</span></div>
    <nav aria-label="Primary navigation">
      ${model.items.map(item => {
        const expandable = isExpandable(item);
        // On small screens only the current section owns the second row.
        const expanded = expandable && model.expanded[item] &&
          (!model.compact || model.activeSection === item);
        const navigationClass = expandable ? `${item.toLowerCase()}-nav-item` : '';
        return html`
          <div class="nav-item ${navigationClass}">
            <button type="button"
              aria-current=${model.activeSection === item ? 'page' : nothing}
              aria-expanded=${expandable ? String(expanded) : nothing}
              title=${item} @click=${() => model.selectPrimary(item)}>
              <svg class="nav-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none"
                stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                <path d=${iconPaths[item]}></path>
              </svg>
              <span class="nav-label">${item}</span>
              ${expandable ? html`<span class="nav-expand" aria-hidden="true">›</span>` : nothing}
            </button>
            ${model.badge(item)
              ? html`<span class="nav-badge" aria-hidden="true">${model.badge(item)}</span>` : nothing}
            ${item === 'Network' ? html`
              <div class="object-subnav" role="group" aria-label="Network categories"
                ?hidden=${!expanded}>
                ${networkNavigation.map(category => html`<button type="button"
                  aria-label=${category.label} title=${category.label}
                  aria-current=${model.activeSection === 'Network' && model.networkView === category.kind
                    ? 'page' : nothing}
                  @click=${() => model.selectNetwork(category.kind)}>
                  <span class="nav-icon" aria-hidden="true">${category.icon}</span>
                  <span class="nav-label">${category.label}</span>
                </button>`)}
              </div>` : nothing}
            ${item === 'Objects' ? html`
              <div class="object-subnav" role="group" aria-label="Object categories"
                ?hidden=${!expanded}>
                ${objectNavigation.map(category => html`
                  <button type="button"
                    aria-current=${model.activeSection === 'Objects' &&
                      model.objectKindFilter === category.kind &&
                      (category.kind !== 'security' ||
                        model.securityObjectFilter === category.securityFilter ||
                        (category.securityFilter === 'signatures' &&
                          ['starttls', 'detection'].includes(model.securityObjectFilter)))
                      ? 'page' : nothing}
                    title=${category.label}
                    @click=${() => model.selectObject(category.kind, category.securityFilter)}>
                    <span class="nav-icon" aria-hidden="true">${category.icon}</span>
                    <span class="nav-label">${category.label}</span>
                    ${model.objectCount(category) !== undefined ? html`
                      <span class="nav-count" aria-hidden="true">${model.objectCount(category)}</span>
                    ` : nothing}
                  </button>
                `)}
              </div>
            ` : nothing}
            ${item === 'Monitoring' ? html`
              <div class="object-subnav" role="group" aria-label="Monitoring categories"
                ?hidden=${!expanded}>
                ${monitoringNavigation.map(category => html`<button type="button"
                  aria-label=${category.label} title=${category.label}
                  aria-current=${model.activeSection === 'Monitoring' && model.monitoringView === category.kind
                    ? 'page' : nothing}
                  @click=${() => model.selectMonitoring(category.kind)}>
                  <span class="nav-icon" aria-hidden="true">${category.icon}</span>
                  <span class="nav-label">${category.label}</span>
                </button>`)}
              </div>` : nothing}
            ${item === 'Logs' ? html`
              <div class="object-subnav" role="group" aria-label="Log categories"
                ?hidden=${!expanded}>
                ${logsNavigation.map(category => html`<button type="button"
                  aria-label=${category.label} title=${category.label}
                  aria-current=${model.activeSection === 'Logs' && model.logsView === category.kind
                    ? 'page' : nothing}
                  @click=${() => model.selectLogs(category.kind)}>
                  <span class="nav-icon" aria-hidden="true">${category.icon}</span>
                  <span class="nav-label">${category.label}</span>
                </button>`)}
              </div>` : nothing}
            ${item === 'System' ? html`
              <div class="object-subnav" role="group" aria-label="System categories"
                ?hidden=${!expanded}>
                ${systemNavigation.map(category => html`<button type="button"
                  aria-label=${category.label} title=${category.label}
                  aria-current=${model.activeSection === 'System' && model.systemView === category.kind
                    ? 'page' : nothing}
                  @click=${() => model.selectSystem(category.kind)}>
                  <span class="nav-icon" aria-hidden="true">${category.icon}</span>
                  <span class="nav-label">${category.label}</span>
                </button>`)}
              </div>` : nothing}
          </div>
        `;
      })}
    </nav>
  </aside>`;
}
