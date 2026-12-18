import { useMemo, useState } from "react";
import { Badge, Empty } from "../components";
import type { ConfigRecord, WorkbenchInventory } from "../lib/types";
import type { WorkbenchNavTarget } from "../lib/workbenchNav";
import { EditConfigView } from "./ConfigEdit";

export function ConfigsWorkbench({
  inventory,
  initialPath = "",
  onSaved,
  onNavigate,
}: {
  inventory: WorkbenchInventory | null;
  initialPath?: string;
  onSaved: () => void;
  onNavigate: (target: WorkbenchNavTarget) => void;
}) {
  const configs = useMemo(() => inventory?.configs ?? [], [inventory]);
  const [selectedPath, setSelectedPath] = useState(initialPath);
  const [findText, setFindText] = useState("");

  const filtered = useMemo(() => {
    const q = findText.trim().toLowerCase();
    if (!q) return configs;
    return configs.filter(
      (cfg) =>
        cfg.name.toLowerCase().includes(q) ||
        cfg.path.toLowerCase().includes(q) ||
        (cfg.summary.commonName ?? "").toLowerCase().includes(q),
    );
  }, [configs, findText]);

  const activePath = useMemo(() => {
    if (selectedPath) return selectedPath;
    if (initialPath) return initialPath;
    return filtered[0]?.path ?? "";
  }, [selectedPath, initialPath, filtered]);

  const activeRecord: ConfigRecord | null = useMemo(
    () => configs.find((cfg) => cfg.path === activePath) ?? null,
    [configs, activePath],
  );

  return (
    <div className="wb-split">
      {/* Left: Config Collection */}
      <section className="wb-col wb-col-config-list" aria-label="OpenSSL configurations">
        <div className="wb-title-rail">
          <span className="wb-title-text">OpenSSL Configs (.cnf)</span>
          <span className="mono muted">{filtered.length}</span>
        </div>

        <div className="wb-filter-bar">
          <input
            type="text"
            className="wb-find-input"
            style={{ width: "100%" }}
            value={findText}
            placeholder="Find in .cnf configs…"
            aria-label="Find in OpenSSL configurations"
            onChange={(event) => setFindText(event.target.value)}
          />
        </div>

        <div className="wb-scroll-body">
          {filtered.length === 0 ? (
            <div style={{ padding: 16 }}>
              <Empty
                title="No OpenSSL configs in scope"
                detail="Create a new .cnf or extract one from an existing certificate."
              />
            </div>
          ) : (
            <div className="wb-list">
              {filtered.map((cfg) => {
                const isSel = cfg.path === activePath;
                return (
                  <button
                    key={cfg.path}
                    type="button"
                    className={isSel ? "wb-list-item is-selected" : "wb-list-item"}
                    onClick={() => setSelectedPath(cfg.path)}
                  >
                    <div className="wb-list-row">
                      <span className="mono wb-cell-primary">{cfg.name}</span>
                      {cfg.summary.warnings.length > 0 ? (
                        <Badge tone="warn">{cfg.summary.warnings.length} warn</Badge>
                      ) : (
                        <Badge tone="neutral">{cfg.summary.sans.length} SAN</Badge>
                      )}
                    </div>
                    <div className="mono wb-cell-sub">{cfg.summary.commonName ?? "No CN"}</div>
                    <div className="mono wb-cell-sub" title={cfg.directory}>
                      {cfg.directory}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        <div className="wb-action-rail">
          <span className="wb-state-word mono">
            {activeRecord ? `${activeRecord.summary.keySize ?? "—"} bits` : "Select config"}
          </span>
          <div className="wb-rail-actions">
            <button
              type="button"
              className="ghost"
              onClick={() => onNavigate({ route: "recipes", recipeTab: "configfrom" })}
            >
              From Cert…
            </button>
            <button
              type="button"
              className="primary"
              onClick={() => onNavigate({ route: "recipes", recipeTab: "newconfig" })}
            >
              + New Config
            </button>
          </div>
        </div>
      </section>

      {/* Right: Editor & Parsed Summary */}
      <section className="wb-col wb-col-flex" aria-label="OpenSSL config editor">
        <div className="wb-title-rail">
          <span className="wb-title-text">Config Editor &amp; Schema Summary</span>
          {activePath ? (
            <button
              type="button"
              className="wb-rail-btn"
              onClick={() =>
                onNavigate({
                  route: "recipes",
                  recipeTab: "csr",
                  configPath: activePath,
                })
              }
            >
              Generate CSR →
            </button>
          ) : null}
        </div>
        <div className="wb-scroll-body" style={{ padding: 16 }}>
          <EditConfigView initialPath={activePath} onSaved={onSaved} />
        </div>
      </section>
    </div>
  );
}
