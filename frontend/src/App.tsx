import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { SettingsProvider } from "@/hooks/useSettings";
import { ToastProvider } from "@/hooks/useToast";
import { AppLayout } from "@/layouts/AppLayout";
import { AlertsPage } from "@/pages/AlertsPage";
import { EventExplorerPage } from "@/pages/EventExplorerPage";
import { IngestionPage } from "@/pages/IngestionPage";
import { InvestigationsPage } from "@/pages/InvestigationsPage";
import { IpAnalysisPage } from "@/pages/IpAnalysisPage";
import { LiveMonitoringPage } from "@/pages/LiveMonitoringPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { ReportsPage } from "@/pages/ReportsPage";
import { RulesPage } from "@/pages/RulesPage";
import { SettingsPage } from "@/pages/SettingsPage";

export function AppRoutes() {
  return (
    <AppLayout>
      <Routes>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/ingestion" element={<IngestionPage />} />
        <Route path="/monitoring" element={<LiveMonitoringPage />} />
        <Route path="/events" element={<EventExplorerPage />} />
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/ip-analysis" element={<IpAnalysisPage />} />
        <Route path="/investigations" element={<InvestigationsPage />} />
        <Route path="/reports" element={<ReportsPage />} />
        <Route path="/rules" element={<RulesPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AppLayout>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <ToastProvider>
        <SettingsProvider>
          <AppRoutes />
        </SettingsProvider>
      </ToastProvider>
    </BrowserRouter>
  );
}
