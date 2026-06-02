import { useState } from "react";
import Hub from "./pages/Hub.jsx";
import NetScopeApp from "./NetScopeApp.jsx";
import WebReconPage from "./pages/WebReconPage.jsx";
import OBBuilder from "./pages/OBBuilder.jsx";
import BreachScope from "./pages/BreachScope.jsx";
import BINChecker from "./pages/BINChecker.jsx";

export default function App() {
  const [page, setPage] = useState("hub");
  const nav = p => setPage(p);

  return (
    <>
      {page === "hub"         && <Hub onNavigate={nav} />}
      {page === "netscope"    && <NetScopeApp onBack={() => nav("hub")} />}
      {page === "recon"       && <WebReconPage onBack={() => nav("hub")} />}
      {page === "obbuilder"   && <OBBuilder onBack={() => nav("hub")} />}
      {page === "breachscope" && <BreachScope onBack={() => nav("hub")} />}
      {page === "bincheck"    && <BINChecker onBack={() => nav("hub")} />}
    </>
  );
}
