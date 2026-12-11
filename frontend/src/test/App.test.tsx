import { describe, expect, it, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AppRoutes } from "@/App";
import { SettingsProvider } from "@/hooks/useSettings";
import { ToastProvider } from "@/hooks/useToast";

function mockEmptyFetch() {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/api/health")) {
      return new Response(JSON.stringify({ status: "ok", service: "SentinelLog" }), { status: 200 });
    }
    if (url.includes("/api/settings")) {
      return new Response(
        JSON.stringify({
          local_timezone: "UTC",
          allowed_monitor_dirs: [],
          effective_monitor_dirs: [],
          external_reputation_configured: false,
          max_upload_mb: 50,
        }),
        { status: 200 }
      );
    }
    if (url.includes("/api/analytics/overview")) {
      return new Response(
        JSON.stringify({
          metrics: {
            total_events: 0,
            successful_logins: 0,
            failed_logins: 0,
            unique_source_ips: 0,
            active_alerts: 0,
            critical_alerts: 0,
          },
          auth_success_vs_failure: [
            { name: "Success", count: 0 },
            { name: "Failure", count: 0 },
          ],
          alert_severity_distribution: [],
          event_type_distribution: [],
          top_suspicious_ips: [],
          most_targeted_accounts: [],
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify([]), { status: 200 });
  });
}

describe("SentinelLog Frontend", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("renders navigation and empty dashboard state when database has no events", async () => {
    globalThis.fetch = mockEmptyFetch() as unknown as typeof fetch;

    render(
      <MemoryRouter initialEntries={["/"]}>
        <ToastProvider>
          <SettingsProvider>
            <AppRoutes />
          </SettingsProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    expect(screen.getByText("SentinelLog")).toBeInTheDocument();
    expect(screen.getByText("Log Ingestion")).toBeInTheDocument();
    expect(screen.getByText("Event Explorer")).toBeInTheDocument();
    expect(screen.getByText("Detection Alerts")).toBeInTheDocument();
    expect(screen.getByText("Investigations")).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText("No log data ingested yet")).toBeInTheDocument();
    });
  });

  it("renders Log Ingestion upload form", async () => {
    globalThis.fetch = mockEmptyFetch() as unknown as typeof fetch;

    render(
      <MemoryRouter initialEntries={["/ingestion"]}>
        <ToastProvider>
          <SettingsProvider>
            <AppRoutes />
          </SettingsProvider>
        </ToastProvider>
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("Upload Security Logs")).toBeInTheDocument();
      expect(screen.getByText("Upload & Process Logs")).toBeInTheDocument();
    });
  });
});
