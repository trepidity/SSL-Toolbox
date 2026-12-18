import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { useMemo, useState } from "react";
import { Badge, Empty } from "../components";
import { ContextMenu, type ContextMenuState } from "../components/ContextMenu";
import { ResizableSplit } from "../components/ResizableSplit";
import type { ConfigRecord, WorkbenchInventory } from "../lib/types";
import type { WorkbenchNavTarget } from "../lib/workbenchNav";
import { EditConfigView } from "./ConfigEdit";

export function ConfigsWorkbench({
  inventory,
  initialPath = "",
  dirtyPath,
  onDirtyChange,
  mayLeave,
  onSaved,
  onImportFiles,
  onNavigate,
}: {
  inventory: WorkbenchInventory | null;
  initialPath?: string;
  dirtyPath: string;
  onDirtyChange: (path: string) => void;
  mayLeave: () => boolean;
  onSaved: () => void;
  onImportFiles: () => void;
  onNavigate: (target: WorkbenchNavTarget) => void;
}) {
  const configs = useMemo(() => inventory?.configs ?? [], [inventory]);
  const [selectedPath, setSelectedPath] = useState(initialPath);
  const [findText, setFindText] = useState("");
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);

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

  const activePath = dirtyPath || selectedPath || configs[0]?.path || "";

  function selectPath(path: string) {
    if (path !== activePath && !mayLeave()) return false;
    setSelectedPath(path);
    return true;
  }

  const activeRecord: ConfigRecord | null = useMemo(
    () => configs.find((cfg) => cfg.path === activePath) ?? null,
    [configs, activePath],
  );

  return (
    <>
      <ResizableSplit
        storageKey="ssl-toolbox.config-list-width"
        side="left"
        defaultSize={260}
        minSize={190}
        maxSize={420}
        dividerLabel="Resize config list sidebar"
        first={
          <section className="wb-col" aria-label="OpenSSL configurations">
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

        <div
          className="wb-scroll-body"
          onContextMenu={(event) => {
            event.preventDefault();
            setContextMenu({
              x: event.clientX,
              y: event.clientY,
              entries: [
                { id: "imp-cnf", label: "Import existing .cnf…", onSelect: onImportFiles },
                {
                  id: "new-cnf",
                  label: "New OpenSSL config…",
                  onSelect: () => onNavigate({ route: "recipes", recipeTab: "newconfig" }),
                },
                {
                  id: "from-cert",
                  label: "Config from existing cert / CSR…",
                  onSelect: () => onNavigate({ route: "recipes", recipeTab: "configfrom" }),
                },
              ],
            });
          }}
        >
          {filtered.length === 0 ? (
            <div style={{ padding: 16 }}>
              <Empty
                title="No OpenSSL configs in scope"
                detail="Right-click to import an existing .cnf, create a new one, or extract one from a cert."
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
                    onClick={() => selectPath(cfg.path)}
                    onContextMenu={(event) => {
                      event.preventDefault();
                      event.stopPropagation();
                      if (!selectPath(cfg.path)) return;
                      setContextMenu({
                        x: event.clientX,
                        y: event.clientY,
                        entries: [
                          {
                            id: "gen-csr",
                            label: "Generate CSR from this config…",
                            onSelect: () =>
                              onNavigate({
                                route: "recipes",
                                recipeTab: "csr",
                                configPath: cfg.path,
                              }),
                          },
                          {
                            id: "copy-path",
                            label: "Copy .cnf path",
                            onSelect: () => void writeText(cfg.path),
                          },
                          { type: "divider", id: "div-cfg" },
                          { id: "imp-cnf-row", label: "Import existing .cnf…", onSelect: onImportFiles },
                        ],
                      });
                    }}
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
        }
        second={
          <section className="wb-col" aria-label="OpenSSL config editor">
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
            <div className="wb-col-body-fill">
              <EditConfigView key={activePath} initialPath={activePath} embedded onSaved={onSaved} onDirtyChange={onDirtyChange} />
            </div>
          </section>
        }
      />
      <ContextMenu menu={contextMenu} onClose={() => setContextMenu(null)} />
    </>
  );
}
