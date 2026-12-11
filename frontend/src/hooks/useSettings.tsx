import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api } from "@/services/api";
import type { AppSettings } from "@/types";

interface SettingsContextValue {
  settings: AppSettings;
  refreshSettings: () => Promise<void>;
}

const DEFAULT_SETTINGS: AppSettings = {
  local_timezone: "UTC",
  allowed_monitor_dirs: [],
  effective_monitor_dirs: [],
  external_reputation_configured: false,
  max_upload_mb: 50,
};

const SettingsContext = createContext<SettingsContextValue>({
  settings: DEFAULT_SETTINGS,
  refreshSettings: async () => {},
});

export function SettingsProvider({ children }: { children: React.ReactNode }) {
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);

  const refreshSettings = useCallback(async () => {
    try {
      const data = await api.getSettings();
      setSettings(data);
    } catch {
      // Keep default settings if backend is starting
    }
  }, []);

  useEffect(() => {
    refreshSettings();
  }, [refreshSettings]);

  return (
    <SettingsContext.Provider value={{ settings, refreshSettings }}>
      {children}
    </SettingsContext.Provider>
  );
}

export function useSettings() {
  return useContext(SettingsContext);
}
