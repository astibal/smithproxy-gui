import {html, nothing, type TemplateResult} from 'lit';
import {
  logsNavigation,
  monitoringNavigation,
  navigationIcons,
  networkNavigation,
  objectNavigation,
  systemNavigation,
  type LogsView,
  type MonitoringView,
  type NetworkView,
  type ObjectKindFilter,
  type PrimaryNavigationItem,
  type SecurityObjectFilter,
  type SystemView,
} from '../app/navigation';

type ExpandableNavigationItem = 'Network' | 'Objects' | 'Policy' | 'Monitoring' | 'Logs' | 'System';

export interface SidebarNavigationViewModel {
  items: ReadonlyArray<PrimaryNavigationItem>;
  activeSection: string;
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
  selectPolicyRules(): void;
  selectNetwork(kind: NetworkView): void;
  selectObject(kind: ObjectKindFilter, securityFilter?: SecurityObjectFilter): void;
  selectMonitoring(kind: MonitoringView): void;
  selectLogs(kind: LogsView): void;
  selectSystem(kind: SystemView): void;
}

const expandableItems: ReadonlyArray<ExpandableNavigationItem> = [
  'Network', 'Objects', 'Policy', 'Monitoring', 'Logs', 'System',
];

function isExpandable(item: PrimaryNavigationItem): item is ExpandableNavigationItem {
  return expandableItems.includes(item as ExpandableNavigationItem);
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
        const navigationClass = expandable ? `${item.toLowerCase()}-nav-item` : '';
        return html`
          <div class="nav-item ${navigationClass}">
            <button type="button" class=${expandable ? `${item.toLowerCase()}-nav-toggle` : nothing}
              aria-current=${model.activeSection === item ? 'page' : nothing}
              aria-expanded=${expandable ? String(model.expanded[item]) : nothing}
              title=${item} @click=${() => model.selectPrimary(item)}>
              <span class="nav-icon" aria-hidden="true">${navigationIcons[item] ?? '·'}</span>
              <span class="nav-label">${item}</span>
              ${expandable ? html`<span class="nav-expand" aria-hidden="true">›</span>` : nothing}
            </button>
            ${model.badge(item)
              ? html`<span class="nav-badge" aria-hidden="true">${model.badge(item)}</span>` : nothing}
            ${item === 'Network' ? html`
              <div class="object-subnav" role="group" aria-label="Network categories"
                ?hidden=${!model.expanded.Network}>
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
                ?hidden=${!model.expanded.Objects}>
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
            ${item === 'Policy' ? html`
              <div class="object-subnav" role="group" aria-label="Policy categories"
                ?hidden=${!model.expanded.Policy}>
                <button type="button" aria-label="Policy rules"
                  aria-current=${model.activeSection === 'Policy' ? 'page' : nothing}
                  @click=${() => model.selectPolicyRules()}>
                  <span class="nav-icon" aria-hidden="true">≣</span>
                  <span class="nav-label">Rules</span>
                </button>
              </div>
            ` : nothing}
            ${item === 'Monitoring' ? html`
              <div class="object-subnav" role="group" aria-label="Monitoring categories"
                ?hidden=${!model.expanded.Monitoring}>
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
                ?hidden=${!model.expanded.Logs}>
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
                ?hidden=${!model.expanded.System}>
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
