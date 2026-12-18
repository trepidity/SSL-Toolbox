import { Badge, CopyButton, Empty } from "../components";
import type { CaRequestRecord } from "../lib/types";
import type { CaTab, WorkbenchNavTarget } from "../lib/workbenchNav";
import { CaCollectView, CaSubmitView } from "./Ca";
import { CaSearchView } from "./CaSearch";

function formatTimestamp(secs: number): string {
  if (!secs) return "—";
  const d = new Date(secs * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

export function CaHub({
  activeTab,
  onTabChange,
  caRequests,
  prefill,
  onNavigate,
  onChanged,
}: {
  activeTab: CaTab;
  onTabChange: (tab: CaTab) => void;
  caRequests: CaRequestRecord[];
  prefill: WorkbenchNavTarget | null;
  onNavigate: (target: WorkbenchNavTarget) => void;
  onChanged: () => void;
}) {
  return (
    <div className="wb-single">
      <div className="wb-title-rail">
        <span className="wb-title-text">Certificate Authority (Sectigo)</span>
        <span className="mono muted">{caRequests.length} tracked orders</span>
      </div>

      <div className="wb-subtabs" role="tablist" aria-label="CA tasks">
        {(
          [
            ["orders", `Submitted Orders (${caRequests.length})`],
            ["search", "Find Issued Cert"],
            ["submit", "Submit CSR"],
            ["collect", "Collect Signed Cert"],
          ] as [CaTab, string][]
        ).map(([id, label]) => (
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

      <div className="wb-scroll-body" style={{ padding: activeTab === "orders" ? 0 : 16 }}>
        {activeTab === "orders" ? (
          caRequests.length === 0 ? (
            <div style={{ padding: 20 }}>
              <Empty
                title="No CA submissions recorded yet"
                detail="Submit a CSR from here or from the CLI; returned order IDs are tracked automatically."
              />
            </div>
          ) : (
            <table className="wb-table">
              <thead>
                <tr>
                  <th>Request ID</th>
                  <th>Common Name</th>
                  <th>Profile</th>
                  <th>Submitted</th>
                  <th className="num">Action</th>
                </tr>
              </thead>
              <tbody>
                {caRequests.map((req) => (
                  <tr key={req.request_id}>
                    <td className="mono">
                      <span>{req.request_id}</span>
                    </td>
                    <td>
                      <div className="mono wb-cell-primary">{req.common_name || "—"}</div>
                      <div className="mono wb-cell-sub">{req.csr_path || req.description || "—"}</div>
                    </td>
                    <td>
                      <Badge tone="neutral">{req.profile || "Default"}</Badge>
                    </td>
                    <td className="mono">{formatTimestamp(req.timestamp_secs)}</td>
                    <td className="num">
                      <div className="wb-inline-actions">
                        <CopyButton text={req.request_id} label="Copy ID" />
                        <button
                          type="button"
                          className="primary"
                          onClick={() =>
                            onNavigate({
                              route: "ca",
                              caTab: "collect",
                              requestId: req.request_id,
                              outPath: req.csr_path
                                ? req.csr_path.replace(/\.csr$/i, ".crt")
                                : undefined,
                            })
                          }
                        >
                          Collect
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        ) : null}

        {activeTab === "search" ? <CaSearchView /> : null}
        {activeTab === "submit" ? (
          <CaSubmitView
            key={prefill?.csrPath ?? "submit"}
            initialCsr={prefill?.csrPath ?? ""}
            onSubmitted={onChanged}
          />
        ) : null}
        {activeTab === "collect" ? (
          <CaCollectView
            key={`${prefill?.requestId ?? ""}-${prefill?.outPath ?? ""}`}
            initialRequestId={prefill?.requestId ?? ""}
            initialOut={prefill?.outPath ?? ""}
            onCollected={onChanged}
          />
        ) : null}
      </div>
    </div>
  );
}
