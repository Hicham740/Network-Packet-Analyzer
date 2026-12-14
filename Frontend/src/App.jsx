import { useEffect, useRef, useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import BootScreen from "./components/BootScreen";
import ModeStrip from "./components/ModeStrip";
import Sidebar from "./components/Sidebar";
import StatusBar from "./components/StatusBar";
import Toasts from "./components/Toasts";
import TopBar from "./components/TopBar";
import About from "./pages/About";
import Dashboard from "./pages/Dashboard";
import Export from "./pages/Export";
import Settings from "./pages/Settings";
import Statistics from "./pages/Statistics";
import ThreatDetection from "./pages/ThreatDetection";
import { useCapture } from "./state/CaptureContext";

function readCollapsed() {
  try {
    return window.localStorage.getItem("npa.sidebarCollapsed") === "1";
  } catch {
    return false;
  }
}

export default function App() {
  const { loading } = useCapture();
  const [collapsed, setCollapsed] = useState(readCollapsed);
  const mainRef = useRef(null);
  const location = useLocation();

  useEffect(() => {
    try {
      window.localStorage.setItem("npa.sidebarCollapsed", collapsed ? "1" : "0");
    } catch {
      /* noop */
    }
  }, [collapsed]);

  useEffect(() => {
    mainRef.current?.scrollTo({ top: 0, behavior: "auto" });
  }, [location.pathname]);

  if (loading) return <BootScreen />;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-bg text-txt">
      <Sidebar collapsed={collapsed} />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar onToggleSidebar={() => setCollapsed((value) => !value)} />

        <main
          ref={mainRef}
          className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden p-3 lg:p-4"
        >
          <ModeStrip />
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/statistics" element={<Statistics />} />
            <Route path="/threat-detection" element={<ThreatDetection />} />
            {/* Supervised ML classification lives inside the Threat Detection page. */}
            <Route path="/ml-detection" element={<Navigate to="/threat-detection" replace />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="/export" element={<Export />} />
            <Route path="/about" element={<About />} />
            <Route path="*" element={<Dashboard />} />
          </Routes>
        </main>

        <StatusBar />
      </div>

      <Toasts />
    </div>
  );
}
