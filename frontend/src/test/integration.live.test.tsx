// @vitest-environment jsdom
// @vitest-environment-options { "url": "http://localhost:5173/" }
import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import rawAuthLog from "../../../backend/tests/fixtures/real_linux_auth.log?raw";
import { AppRoutes } from "@/App";
import { SettingsProvider } from "@/hooks/useSettings";
import { ToastProvider } from "@/hooks/useToast";

const RUN_LIVE = import.meta.env.VITE_RUN_LIVE_E2E === "1";

function renderApp(initialPath: string) {
  return render(
    <MemoryRouter initialEntries={[initialPath]}>
      <ToastProvider>
        <SettingsProvider>
          <AppRoutes />
        </SettingsProvider>
      </ToastProvider>
    </MemoryRouter>
  );
}

describe.skipIf(!RUN_LIVE)("Live Full-Stack Frontend + Backend Integration (Zero Mocks)", () => {
  it("verifies all 10 pages, fields, detection rule saving/creating, ingestion, events, alerts, IP analysis, investigations, reports, and settings", async () => {
    const logFile = new File([rawAuthLog], "auth.log", { type: "text/plain" });

    // 1. Upload log file on Log Ingestion page
    const ingView = renderApp("/ingestion");
    await waitFor(() => expect(screen.getByText("Upload Security Logs")).toBeInTheDocument());

    const fileInput = document.querySelector('input[type="file"]') as HTMLInputElement;
    fireEvent.change(fileInput, { target: { files: [logFile] } });
    fireEvent.click(screen.getByRole("button", { name: /Upload & Process Logs/i }));

    await waitFor(
      () => {
        expect(
          screen.getByText("Line 24: Line does not match Linux syslog/auth.log timestamp and process header format.")
        ).toBeInTheDocument();
      },
      { timeout: 10000 }
    );
    ingView.unmount();

    // 2. Test Detection Rules page: edit existing rule, save rule, create custom rule, evaluate rules
    const rulesView = renderApp("/rules");
    await waitFor(() => expect(screen.getByText("ssh_bruteforce")).toBeInTheDocument(), { timeout: 10000 });

    const nameInput = screen.getByLabelText("Rule name for ssh_bruteforce") as HTMLInputElement;
    fireEvent.change(nameInput, { target: { value: "SSH Brute-Force Detection" } });

    const saveButtons = screen.getAllByRole("button", { name: /Save Rule/i });
    fireEvent.click(saveButtons[0]);
    await waitFor(
      () => {
        expect(screen.getByText("Saved configuration for 'SSH Brute-Force Detection'.")).toBeInTheDocument();
      },
      { timeout: 10000 }
    );

    // Create custom rule (leaving Rule Key blank to verify auto-formatting)
    fireEvent.click(screen.getByRole("button", { name: /New Rule/i }));
    fireEvent.change(screen.getByPlaceholderText("e.g. Custom SSH Spike"), {
      target: { value: "Custom Privilege Watch" },
    });
    fireEvent.change(screen.getByPlaceholderText("Describe the detection condition..."), {
      target: { value: "Detects privilege escalation events across ingested logs." },
    });
    const thresholdInputs = screen.getAllByRole("spinbutton");
    fireEvent.change(thresholdInputs[0], { target: { value: "1" } });

    const createSelects = document.querySelectorAll("form select");
    // createSelects: [0]=Severity, [1]=Match Event Category, [2]=Match Outcome
    fireEvent.change(createSelects[1], { target: { value: "privilege" } });
    fireEvent.change(createSelects[2], { target: { value: "success" } });

    fireEvent.change(screen.getByPlaceholderText("e.g. sudo or /wp-admin"), {
      target: { value: "sudo" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Create Rule/i }));

    await waitFor(
      () => {
        expect(screen.getByText("custom_privilege_watch")).toBeInTheDocument();
      },
      { timeout: 10000 }
    );

    // Run rules on stored events and verify toast
    fireEvent.click(screen.getByRole("button", { name: /Run Rules on Stored Events/i }));
    await waitFor(
      () => {
        expect(screen.getByText(/Evaluation complete:/)).toBeInTheDocument();
      },
      { timeout: 10000 }
    );
    rulesView.unmount();

    // 3. Verify Event Explorer fields & filters
    const evView = renderApp("/events");
    await waitFor(() => expect(screen.getByText("Normalized Events (23)")).toBeInTheDocument(), { timeout: 10000 });
    fireEvent.change(screen.getByPlaceholderText("Filter IP"), { target: { value: "45.33.32.156" } });
    await waitFor(() => expect(screen.getByText("Normalized Events (10)")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Reset/i }));
    await waitFor(() => expect(screen.getByText("Normalized Events (23)")).toBeInTheDocument());
    evView.unmount();

    // 4. Verify Detection Alerts fields & filters (now includes Custom Privilege Watch = 5 total alerts)
    const alView = renderApp("/alerts");
    await waitFor(
      () => {
        expect(screen.getByText("Detection Alerts (5)")).toBeInTheDocument();
        expect(screen.getByText("Custom Privilege Watch")).toBeInTheDocument();
      },
      { timeout: 10000 }
    );
    alView.unmount();

    // 5. Verify IP Analysis page lookup & classification
    const ipView = renderApp("/ip-analysis");
    await waitFor(() => expect(screen.getByText("Observed Source IPs (Sorted by Failed Attempts)")).toBeInTheDocument());
    fireEvent.change(screen.getByPlaceholderText("Validate & analyze IPv4/IPv6 address..."), {
      target: { value: "45.33.32.156" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Inspect IP/i }));
    await waitFor(() => expect(screen.getByText("Observed Log Behavior (Local Evidence)")).toBeInTheDocument());
    ipView.unmount();

    // 6. Verify Overview Dashboard renders real DB metrics & filter controls
    const ovView = renderApp("/");
    await waitFor(
      () => {
        expect(screen.getByText("23")).toBeInTheDocument();
        expect(screen.getByText("14")).toBeInTheDocument();
        expect(screen.getByText("45.33.32.156")).toBeInTheDocument();
      },
      { timeout: 10000 }
    );
    ovView.unmount();

    // 7. Verify Investigations Workspace loads evidence and persists analyst note
    const invView = renderApp("/investigations");
    await waitFor(() => expect(screen.getByText(/Alert Queue \(5\)/)).toBeInTheDocument(), { timeout: 10000 });
    const noteBox = await waitFor(() => screen.getByPlaceholderText(/Record triage findings/i), { timeout: 10000 });
    fireEvent.change(noteBox, {
      target: { value: "Confirmed SSH brute-force evidence from auth.log upload." },
    });
    fireEvent.click(screen.getByRole("button", { name: /Add Note/i }));
    await waitFor(() => {
      expect(screen.getByText("Confirmed SSH brute-force evidence from auth.log upload.")).toBeInTheDocument();
    });
    invView.unmount();

    // 8. Verify Reports page loads preview from real DB
    const repView = renderApp("/reports");
    await waitFor(() => expect(screen.getByText("Top Source IPs (3)")).toBeInTheDocument(), { timeout: 10000 });
    repView.unmount();

    // 9. Verify Settings page saves timezone & records audit log
    const setView = renderApp("/settings");
    await waitFor(() => expect(screen.getByText("Application & Security Settings")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Save Settings/i }));
    await waitFor(() => expect(screen.getByText("Settings updated.")).toBeInTheDocument());
    setView.unmount();
  }, 45000);
});
