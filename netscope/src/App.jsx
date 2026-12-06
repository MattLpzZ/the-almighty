import { useState } from "react";
import { WorkspaceProvider } from "./context/WorkspaceContext.jsx";
import CommandCenter from "./CommandCenter.jsx";
import Disclaimer from "./components/Disclaimer.jsx";

export default function App() {
  const [accepted, setAccepted] = useState(false);

  return (
    <WorkspaceProvider>
      <Disclaimer onAccept={() => setAccepted(true)} />
      {accepted && <CommandCenter />}
    </WorkspaceProvider>
  );
}
