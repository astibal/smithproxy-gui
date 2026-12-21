// One on-demand bundle for the two management pages. Keep the login form
// in the entry module so it never waits on these authenticated editors.
export {renderAdministratorView} from './administrator-view';
export {createGuiDraft} from '../state/gui-draft';
export {renderGuiConfigurationCard} from './gui-configuration-view';
export {guiStartupChanges} from '../app/gui-startup-changes';
