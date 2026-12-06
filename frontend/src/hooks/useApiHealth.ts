import { useCallback, useEffect, useState } from 'react';
import { fetchApiHealth, type ApiHealthState } from '@/services/healthService';

export function useApiHealth() {
  const [health, setHealth] = useState<ApiHealthState>({
    status: 'checking',
    message: 'Checking API health...',
    checkedAt: null,
  });

  const refresh = useCallback(async () => {
    setHealth((prev) => ({
      ...prev,
      status: 'checking',
      message: 'Checking API health...',
    }));

    try {
      const data = await fetchApiHealth();
      setHealth({
        status: data.success ? 'online' : 'offline',
        message: data.message,
        checkedAt: new Date().toISOString(),
      });
    } catch {
      setHealth({
        status: 'offline',
        message: 'Backend API unreachable — browser-local tools remain active',
        checkedAt: new Date().toISOString(),
      });
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return { health, refresh };
}
