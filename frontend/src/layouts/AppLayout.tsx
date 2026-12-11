import React, { useEffect, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  FileBarChart2,
  FolderSearch,
  Globe2,
  LayoutDashboard,
  Menu,
  Radio,
  SearchCheck,
  Settings,
  Shield,
  SlidersHorizontal,
  Upload,
  X,
} from "lucide-react";
import { api, getWebSocketUrl } from "@/services/api";
import { useSettings } from "@/hooks/useSettings";
import { useToast } from "@/hooks/useToast";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/ingestion", label: "Log Ingestion", icon: Upload },
  { to: "/monitoring", label: "Live Monitoring", icon: Radio },
  { to: "/events", label: "Event Explorer", icon: FolderSearch },
  { to: "/alerts", label: "Detection Alerts", icon: AlertTriangle },
  { to: "/ip-analysis", label: "IP Analysis", icon: Globe2 },
  { to: "/investigations", label: "Investigations", icon: SearchCheck },
  { to: "/reports", label: "Reports", icon: FileBarChart2 },
  { to: "/rules", label: "Detection Rules", icon: SlidersHorizontal },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function AppLayout({ children }: { children: React.ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [apiHealthy, setApiHealthy] = useState(true);
  const { settings } = useSettings();
  const { notify } = useToast();
  const location = useLocation();

  useEffect(() => {
    api
      .health()
      .then(() => setApiHealthy(true))
      .catch(() => setApiHealthy(false));
  }, [location.pathname]);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let alive = true;

    const connect = () => {
      try {
        ws = new WebSocket(getWebSocketUrl());
        ws.onopen = () => {
          if (alive) setWsConnected(true);
        };
        ws.onclose = () => {
          if (alive) {
            setWsConnected(false);
            reconnectTimer = window.setTimeout(connect, 4000);
          }
        };
        ws.onmessage = (evt) => {
          try {
            const payload = JSON.parse(evt.data);
            if (payload.type === "live_update" && payload.new_alerts_count > 0) {
              notify(
                `Live monitor triggered ${payload.new_alerts_count} alert(s) from ${payload.source_name}`,
                "info"
              );
            }
          } catch {
            // ignore non-json message
          }
        };
      } catch {
        setWsConnected(false);
      }
    };

    connect();
    return () => {
      alive = false;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (ws) ws.close();
    };
  }, [notify]);

  const currentNav = NAV_ITEMS.find((item) => item.to === location.pathname)?.label || "SentinelLog";

  return (
    <div className="flex min-h-screen bg-[#0B0F19] text-slate-100">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-800 bg-[#0D1322] transition-transform lg:static lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800 px-5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md bg-cyan-500/15 text-[#22D3EE]">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-wide text-white">SentinelLog</div>
              <div className="text-[11px] text-[#94A3B8]">SOC Security Analyzer</div>
            </div>
          </div>
          <button
            className="text-slate-400 hover:text-white lg:hidden"
            onClick={() => setMobileOpen(false)}
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                    isActive
                      ? "bg-cyan-500/15 text-[#22D3EE] border border-cyan-500/25"
                      : "text-[#94A3B8] hover:bg-slate-800/70 hover:text-slate-100"
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-slate-800 px-4 py-3 text-xs text-[#94A3B8]">
          <div className="flex items-center justify-between">
            <span>Display TZ</span>
            <span className="font-mono text-slate-200">{settings.local_timezone}</span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-slate-800 bg-[#0B0F19]/95 px-4 backdrop-blur lg:px-6">
          <div className="flex items-center gap-3">
            <button
              className="rounded-md border border-slate-800 p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
              onClick={() => setMobileOpen(true)}
            >
              <Menu className="h-5 w-5" />
            </button>
            <h1 className="text-base font-semibold text-slate-100">{currentNav}</h1>
          </div>

          <div className="flex items-center gap-3 text-xs">
            <div className="flex items-center gap-1.5 rounded-full border border-slate-800 bg-[#111827] px-3 py-1">
              <Activity className={`h-3.5 w-3.5 ${apiHealthy ? "text-emerald-400" : "text-red-400"}`} />
              <span className="text-slate-300">{apiHealthy ? "API Online" : "API Unreachable"}</span>
            </div>
            <div className="flex items-center gap-1.5 rounded-full border border-slate-800 bg-[#111827] px-3 py-1">
              <span
                className={`h-2 w-2 rounded-full ${wsConnected ? "bg-[#22D3EE]" : "bg-slate-500"}`}
              />
              <span className="text-slate-300">{wsConnected ? "WS Live" : "WS Disconnected"}</span>
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6">{children}</main>
      </div>
    </div>
  );
}
