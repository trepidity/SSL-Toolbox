import type { EndpointProtocol, EndpointVerification } from "../lib/types";
import type { InspectTab, WorkbenchNavTarget } from "../lib/workbenchNav";
import { ConvertView, IdentifyView } from "./Bundle";
import { InspectCertView, InspectCsrView, InspectPfxView } from "./Inspect";
import { VerifyView } from "./Verify";

const VERIFY_PROTOCOLS: [EndpointProtocol, string][] = [
  ["https", "HTTPS (443)"],
  ["ldaps", "LDAPS (636)"],
  ["smtp", "SMTP STARTTLS (587)"],
  ["sqlServer", "SQL Server TDS (1433)"],
];

const INSPECT_TABS: [InspectTab, string][] = [
  ["cert", "Inspect Certificate"],
  ["csr", "Inspect CSR"],
  ["pfx", "Inspect PFX"],
  ["identify", "Identify File"],
  ["convert", "Convert Format"],
];

export function HostVerifyWorkbench({
  protocol,
  onProtocolChange,
  initialHost = "",
  initialPort,
  onVerified,
}: {
  protocol: EndpointProtocol;
  onProtocolChange: (protocol: EndpointProtocol) => void;
  initialHost?: string;
  initialPort?: number;
  onVerified: (result: EndpointVerification) => void;
}) {
  return (
    <div className="wb-single">
      <div className="wb-title-rail">
        <span className="wb-title-text">Independent Tool · Host Verify (TLS)</span>
        <span className="mono muted">Appends to ~/.ssl-toolbox/validation-log.jsonl</span>
      </div>

      <div className="wb-subtabs" role="tablist" aria-label="Verification protocol">
        {VERIFY_PROTOCOLS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={protocol === id}
            className={protocol === id ? "wb-tab is-active" : "wb-tab"}
            onClick={() => onProtocolChange(id)}
          >
            {label}
          </button>
        ))}
      </div>

      <div className="wb-col-body-fill">
        <VerifyView
          key={`${protocol}-${initialHost}-${initialPort}`}
          protocol={protocol}
          initialHost={initialHost}
          initialPort={initialPort}
          onVerified={onVerified}
        />
      </div>
    </div>
  );
}

export function InspectToolsWorkbench({
  activeTab,
  onTabChange,
  prefill,
}: {
  activeTab: InspectTab;
  onTabChange: (tab: InspectTab) => void;
  prefill: WorkbenchNavTarget | null;
}) {
  return (
    <div className="wb-single">
      <div className="wb-title-rail">
        <span className="wb-title-text">Independent Tool · Inspect, Paste &amp; Convert</span>
        <span className="mono muted">Stateless file &amp; pasted PEM inspection</span>
      </div>

      <div className="wb-subtabs" role="tablist" aria-label="Inspection and format tools">
        {INSPECT_TABS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={activeTab === id}
            className={activeTab === id ? "wb-tab is-active" : "wb-tab"}
            onClick={() => onTabChange(id)}
          >
            {label}
          </button>
        ))}
      </div>

      <div className="wb-scroll-body" style={{ padding: 16 }}>
        {activeTab === "cert" ? (
          <InspectCertView
            key={prefill?.certPath ?? "cert"}
            initialPath={prefill?.certPath ?? ""}
          />
        ) : null}
        {activeTab === "csr" ? (
          <InspectCsrView
            key={prefill?.csrPath ?? "csr"}
            initialPath={prefill?.csrPath ?? ""}
          />
        ) : null}
        {activeTab === "pfx" ? (
          <InspectPfxView
            key={prefill?.pfxPath ?? "pfx"}
            initialPath={prefill?.pfxPath ?? ""}
          />
        ) : null}
        {activeTab === "identify" ? (
          <IdentifyView
            key={prefill?.certPath ?? "identify"}
            initialInput={prefill?.certPath ?? ""}
          />
        ) : null}
        {activeTab === "convert" ? (
          <ConvertView
            key={prefill?.certPath ?? "convert"}
            initialInput={prefill?.certPath ?? ""}
          />
        ) : null}
      </div>
    </div>
  );
}
