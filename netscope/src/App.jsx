import { WorkspaceProvider } from "./context/WorkspaceContext.jsx";
import CommandCenter from "./CommandCenter.jsx";

export default function App() {
  return (
    <WorkspaceProvider>
      <CommandCenter />
    </WorkspaceProvider>
  );
}
