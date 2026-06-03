import { useState } from "react";
import { WorkspaceProvider } from "./context/WorkspaceContext.jsx";
import OSShell        from "./OSShell.jsx";
import NetScopeApp    from "./NetScopeApp.jsx";
import WebReconPage   from "./pages/WebReconPage.jsx";
import OBBuilder      from "./pages/OBBuilder.jsx";
import BreachScope    from "./pages/BreachScope.jsx";
import BINChecker     from "./pages/BINChecker.jsx";
import MissionPanel   from "./pages/MissionPanel.jsx";
import MSFConsole     from "./pages/MSFConsole.jsx";
import ShellManager   from "./pages/ShellManager.jsx";
import DirFuzzer      from "./pages/DirFuzzer.jsx";
import VulnScanner    from "./pages/VulnScanner.jsx";
import SQLiTester     from "./pages/SQLiTester.jsx";
import BruteForce     from "./pages/BruteForce.jsx";
import PayloadGen     from "./pages/PayloadGen.jsx";
import XSSTester      from "./pages/XSSTester.jsx";
import SSRFChecker    from "./pages/SSRFChecker.jsx";
import JWTAnalyzer    from "./pages/JWTAnalyzer.jsx";
import HashCracker    from "./pages/HashCracker.jsx";
import EncoderDecoder from "./pages/EncoderDecoder.jsx";
import HTTPRepeater   from "./pages/HTTPRepeater.jsx";
import APIFuzzer      from "./pages/APIFuzzer.jsx";

const TOOLS = [
  { id: "mission",     C: MissionPanel   },
  { id: "netscope",    C: NetScopeApp    },
  { id: "recon",       C: WebReconPage   },
  { id: "obbuilder",   C: OBBuilder      },
  { id: "breachscope", C: BreachScope    },
  { id: "bincheck",    C: BINChecker     },
  { id: "msf",         C: MSFConsole     },
  { id: "shells",      C: ShellManager   },
  { id: "dirfuzzer",   C: DirFuzzer      },
  { id: "vulnscan",    C: VulnScanner    },
  { id: "sqli",        C: SQLiTester     },
  { id: "bruteforce",  C: BruteForce     },
  { id: "payloadgen",  C: PayloadGen     },
  { id: "xss",         C: XSSTester      },
  { id: "ssrf",        C: SSRFChecker    },
  { id: "jwt",         C: JWTAnalyzer    },
  { id: "hash",        C: HashCracker    },
  { id: "encoder",     C: EncoderDecoder },
  { id: "repeater",    C: HTTPRepeater   },
  { id: "apifuzz",     C: APIFuzzer      },
];

export default function App() {
  const [page, setPage] = useState("mission");
  const nav = p => setPage(p);

  return (
    <WorkspaceProvider onNavigate={nav}>
      <OSShell page={page} onNavigate={nav}>
        {TOOLS.map(({ id, C }) => (
          <div key={id} style={{
            display: page === id ? "flex" : "none",
            flexDirection: "column",
            height: "100%", width: "100%",
            overflow: "hidden",
          }}>
            <C onBack={() => nav("netscope")} />
          </div>
        ))}
      </OSShell>
    </WorkspaceProvider>
  );
}
