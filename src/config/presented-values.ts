import type {ConfigScalar} from '../api/models';
import type {DraftScalar} from '../api/draft-client';

export function presentedValue<T extends ConfigScalar>(pending: DraftScalar | undefined, liveValue: T): T {
  return pending !== undefined && !Array.isArray(pending) && typeof pending === typeof liveValue
    ? pending as T
    : liveValue;
}

export function presentedListValue<T extends string | number>(
  pending: DraftScalar | undefined, liveValue: ReadonlyArray<T>, itemType: 'string' | 'number',
): ReadonlyArray<T> {
  return Array.isArray(pending) && pending.every(item => typeof item === itemType)
    ? pending as ReadonlyArray<T>
    : liveValue;
}
