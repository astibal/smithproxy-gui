import {describe, expect, it} from 'vitest';
import type {DraftScalar} from '../api/draft-client';
import {ConfigFixtureClient} from './persistent-values.fixture';
import {profileMatch} from './profile-search';

const {profiles} = await new ConfigFixtureClient().loadSnapshot();

function search(type: string, query: string, draft: Record<string, DraftScalar> = {}) {
  const profile = profiles.find(item => item.type === type);
  if (!profile) throw new Error(`Missing profile fixture: ${type}`);
  return profileMatch(profile, query, field => draft[field]);
}

describe('profile search', () => {
  it('prefers the exact port in a reordered draft list', () => {
    const draft = {redirect_warning_ports: [44443, 443]};
    expect(search('tls', '443', draft)?.detail).toBe('tls · Certificate warning port 2: 443');
    expect(search('tls', '44443', {redirect_warning_ports: []})).toBeUndefined();
  });

  it('prefers the exact target over a partial SNI match', () => {
    const draft = {rewrite_sni: 'old.example.net', rewrite_sni_to: 'example.net'};
    expect(search('routing', 'example.net', draft)?.label).toBe('Rewrite SNI target');
    expect(search('routing', 'old.example', draft)?.label).toBe('Rewrite SNI match');
  });

  it('uses the projected name and ignores incompatible draft types', () => {
    const draft = {name: 'new-route', dnat_address: [123], dnat_port: ['branch-port']};
    expect(search('routing', 'internet', draft)?.name).toBe('new-route');
    expect(search('routing', 'branch-port', draft)?.label).toBe('Destination ports');
    expect(search('routing', 'main', draft)).toBeUndefined();
  });

  it('only searches explicitly listed fields', () => {
    expect(search('content', 'tcp.port')).toBeUndefined();
    expect(search('content', 'hidden-filter', {rules_session_filter: 'hidden-filter'})).toBeUndefined();
  });

  it('keeps phase labels and short queries distinct', () => {
    expect(search('detection', 'post-read', {mode: 2})?.detail).toBe('detection · Detection phase: Post-read');
    expect(search('tls', 'go')).toBeUndefined();
  });
});
