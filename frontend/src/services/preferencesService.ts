import type { ExplanationLanguage, UserPreferences } from '@/types/scan.types';

export const PREFERENCES_STORAGE_KEY = 'scamshield.preferences.v1';

const VALID_LANGUAGES: ReadonlyArray<ExplanationLanguage> = ['en', 'hi', 'hinglish'];

function getSafeStorage(): Storage | null {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      return window.localStorage;
    }
  } catch {
    return null;
  }
  return null;
}

export function createDefaultPreferences(): UserPreferences {
  return {
    schemaVersion: 1,
    explanationLanguage: 'en',
    enableVirusTotalByDefault: true,
    updatedAt: new Date(0).toISOString(),
  };
}

function isValidPreferences(value: unknown): value is UserPreferences {
  if (!value || typeof value !== 'object') return false;
  const candidate = value as Partial<UserPreferences>;
  return (
    candidate.schemaVersion === 1 &&
    typeof candidate.explanationLanguage === 'string' &&
    (VALID_LANGUAGES as readonly string[]).includes(candidate.explanationLanguage) &&
    typeof candidate.enableVirusTotalByDefault === 'boolean' &&
    typeof candidate.updatedAt === 'string'
  );
}

export function loadPreferences(storage: Storage | null = getSafeStorage()): {
  preferences: UserPreferences;
  recoveredFromError: boolean;
} {
  if (!storage) {
    return { preferences: createDefaultPreferences(), recoveredFromError: false };
  }

  try {
    const raw = storage.getItem(PREFERENCES_STORAGE_KEY);
    if (!raw) {
      return { preferences: createDefaultPreferences(), recoveredFromError: false };
    }

    const parsed: unknown = JSON.parse(raw);
    if (!isValidPreferences(parsed)) {
      storage.removeItem(PREFERENCES_STORAGE_KEY);
      return { preferences: createDefaultPreferences(), recoveredFromError: true };
    }

    return { preferences: parsed, recoveredFromError: false };
  } catch {
    try {
      storage.removeItem(PREFERENCES_STORAGE_KEY);
    } catch {
      // Ignore storage cleanup error
    }
    return { preferences: createDefaultPreferences(), recoveredFromError: true };
  }
}

export function savePreferences(
  updates: Partial<Pick<UserPreferences, 'explanationLanguage' | 'enableVirusTotalByDefault'>>,
  storage: Storage | null = getSafeStorage()
): { preferences: UserPreferences; storageError?: string } {
  const { preferences: current } = loadPreferences(storage);
  const next: UserPreferences = {
    schemaVersion: 1,
    explanationLanguage:
      updates.explanationLanguage && VALID_LANGUAGES.includes(updates.explanationLanguage)
        ? updates.explanationLanguage
        : current.explanationLanguage,
    enableVirusTotalByDefault:
      typeof updates.enableVirusTotalByDefault === 'boolean'
        ? updates.enableVirusTotalByDefault
        : current.enableVirusTotalByDefault,
    updatedAt: new Date().toISOString(),
  };

  if (!storage) {
    return { preferences: next, storageError: 'Browser localStorage is unavailable.' };
  }

  try {
    storage.setItem(PREFERENCES_STORAGE_KEY, JSON.stringify(next));
    return { preferences: next };
  } catch {
    return {
      preferences: next,
      storageError: 'Unable to save preferences to browser localStorage.',
    };
  }
}

export function clearPreferences(
  storage: Storage | null = getSafeStorage()
): UserPreferences {
  if (storage) {
    try {
      storage.removeItem(PREFERENCES_STORAGE_KEY);
    } catch {
      // Ignore storage error during reset
    }
  }
  return createDefaultPreferences();
}
