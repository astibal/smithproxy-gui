import type {AuditEntry, OperationalEvent} from '../api/system-client';

export interface EventFilters {
  category: 'all' | OperationalEvent['category'];
  severity: 'all' | 'attention' | OperationalEvent['severity'];
  query: string;
}

export const defaultEventFilters: EventFilters = {category: 'all', severity: 'all', query: ''};

export function needsAttention(event: OperationalEvent): boolean {
  return event.severity === 'warning' || event.severity === 'error';
}

export interface AuditFilters {
  firstRecordId?: string | undefined;
  exactRequest?: boolean;
  authentication: 'all' | AuditEntry['authentication'];
  outcome: 'all' | AuditEntry['outcome'];
  query: string;
}

export const defaultAuditFilters: AuditFilters = {authentication: 'all', outcome: 'all', query: ''};
