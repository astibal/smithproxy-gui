import {administratorKeyLimit, administratorKeyLength, type AdministratorInventory} from '../api/system-client';

export interface AdministratorEditor {
  mode: 'create' | 'password';
  name: string;
  password: string;
  confirmation: string;
}

export interface AdministratorKeysEditor {
  name: string;
  authorizedKeys: string;
}

// Preview and submission must agree on whitespace, blank lines and key order.
export function reviewAdministratorKeys(editor: AdministratorKeysEditor, inventory: AdministratorInventory) {
  const account = inventory.administrators.find(item => item.name === editor.name);
  const keys: string[] = [];
  let error = '';
  for (const [index, raw] of editor.authorizedKeys.split(/\r?\n/u).entries()) {
    const key = raw.trim();
    if (!key) continue;

    if (key.length > administratorKeyLength) {
      error = `Line ${index + 1} exceeds ${administratorKeyLength} characters.`;
      break;
    }
    if (keys.length === administratorKeyLimit) {
      error = `Too many keys. Keep at most ${administratorKeyLimit}.`;
      break;
    }
    keys.push(key);
  }

  if (!account) error = 'Account unavailable. Cancel and refresh the account list.';
  const saved = account?.authorizedKeys ?? [];
  const changed = keys.length !== saved.length || keys.some((key, index) => key !== saved[index]);
  let status = 'No changes';
  if (changed) status = keys.length ? 'Unsaved changes' : 'All SSH keys will be removed';
  const summary = error || `${keys.length} of ${administratorKeyLimit} keys · ${status}`;
  return {keys, error, summary, canSave: changed && !error};
}

export interface AdministratorFilters {
  query: string;
  status: 'all' | 'enabled' | 'disabled';
}

export const defaultAdministratorFilters: AdministratorFilters = {query: '', status: 'all'};
