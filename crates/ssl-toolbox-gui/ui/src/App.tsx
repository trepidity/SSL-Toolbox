import { open } from "@tauri-apps/plugin-dialog";
import { useCallback, useEffect, useState } from "react";
import { CommandPalette } from "./components/CommandPalette";
import { ResizableSplit } from "./components/ResizableSplit";
import {
  importWorkbenchFiles,
  listActions,
  loadSession,
  loadWorkbench,
  removeImportedFiles,
  runOp,
} from "./lib/api";
import type {
  ActionInfo,
  CaRequestRecord,
  CredentialStatus,
  CsrDefaults,
  EndpointProtocol,
  JobRecord,
  WorkbenchInventory,
} from "./lib/types";
import type { CaTab, InspectTab, RecipeOpTab, WorkbenchNavTarget, WorkbenchRoute } from "./lib/workbenchNav";
import { CaHub } from "./views/CaHub";
import { ConfigsWorkbench } from "./views/ConfigsWorkbench";
import { HistoryView } from "./views/History";
import { KeysetsWorkbench } from "./views/KeysetsWorkbench";
import { RecipesWorkbench } from "./views/RecipesWorkbench";
import { SettingsView } from "./views/Settings";
import { HostVerifyWorkbench, InspectToolsWorkbench } from "./views/ToolsWorkbench";

const EMPTY_DEFAULTS: CsrDefaults = {
  country: "",
  state: "",
  locality: "",
  organization: "",
  org_unit: "",
  email: "",
};

function vaultChip(status: CredentialStatus | null): {
  label: string;
  tone: "ok" | "warn" | "danger" | "neutral";
} {
  if (!status) return { label: "CA: Local only", tone: "neutral" };
  if (status.problem) return { label: "CA: Misconfigured", tone: "danger" };
  if (status.activeSource === "environment") return { label: "Sectigo: Env", tone: "warn" };
  if (status.activeSource === "vault") return { label: "Sectigo: Unlocked", tone: "ok" };
  if (status.vaultPresent) return { label: "Sectigo: Locked", tone: "warn" };
  return { label: "Sectigo: Setup", tone: "neutral" };
}

export default function App() {
  const [route, setRoute] = useState<WorkbenchRoute>("keysets");
  const [caTab, setCaTab] = useState<CaTab>("orders");
  const [recipeTab, setRecipeTab] = useState<RecipeOpTab>("recipes");
  const [verifyProtocol, setVerifyProtocol] = useState<EndpointProtocol>("https");
  const [inspectTab, setInspectTab] = useState<InspectTab>("cert");
  const [selectedKeysetId, setSelectedKeysetId] = useState<string | null>(null);
  const [prefill, setPrefill] = useState<WorkbenchNavTarget | null>(null);

  const [defaults, setDefaults] = useState<CsrDefaults>(EMPTY_DEFAULTS);
  const [recentJobs, setRecentJobs] = useState<JobRecord[]>([]);
  const [caRequests, setCaRequests] = useState<CaRequestRecord[]>([]);
  const [importedFiles, setImportedFiles] = useState<string[]>([]);
  const [inventory, setInventory] = useState<WorkbenchInventory | null>(null);
  const [loadingInventory, setLoadingInventory] = useState(false);
  const [actions, setActions] = useState<ActionInfo[]>([]);
  const [vaultStatus, setVaultStatus] = useState<CredentialStatus | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const refreshSession = useCallback(async () => {
    try {
      const session = await loadSession();
      setDefaults(session.csrDefaults);
      setRecentJobs(session.recentJobs);
      setCaRequests(session.caRequests);
      setImportedFiles(session.importedFiles ?? []);
    } catch {
      /* First run with no state file is normal. */
    }
  }, []);

  const refreshInventory = useCallback(async (explicitRoot?: string, persist = false) => {
    setLoadingInventory(true);
    try {
      const next = await loadWorkbench(explicitRoot, persist);
      setInventory(next);
      setSelectedKeysetId((prev) => {
        if (prev && next.keysets.some((item) => item.id === prev)) return prev;
        return next.keysets[0]?.id ?? null;
      });
    } catch {
      /* Ignore unreadable initial cwd; user can pick a workspace folder. */
    } finally {
      setLoadingInventory(false);
    }
  }, []);

  const refreshVault = useCallback(async () => {
    try {
      const outcome = await runOp({ op: "caLoadSettings" });
      if (outcome.outcome === "caSettingsLoaded") {
        setVaultStatus(outcome.credentials);
      }
    } catch {
      setVaultStatus(null);
    }
  }, []);

  const refreshAll = useCallback(() => {
    void refreshSession();
    void refreshInventory();
  }, [refreshSession, refreshInventory]);

  useEffect(() => {
    void refreshSession();
    void refreshInventory();
    void refreshVault();
    listActions()
      .then(setActions)
      .catch(() => setActions([]));
  }, [refreshSession, refreshInventory, refreshVault]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((openState) => !openState);
        return;
      }
      if (
        event.key === "/" &&
        !paletteOpen &&
        !(event.target instanceof HTMLInputElement) &&
        !(event.target instanceof HTMLTextAreaElement) &&
        !(event.target instanceof HTMLSelectElement)
      ) {
        event.preventDefault();
        setPaletteOpen(true);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [paletteOpen]);

  async function pickWorkspaceFolder() {
    try {
      const picked = await open({
        multiple: false,
        directory: true,
        defaultPath: inventory?.root || undefined,
      });
      if (typeof picked === "string") {
        await refreshInventory(picked, true);
        setRoute("keysets");
      }
    } catch {
      /* Dialog cancellation or platform ACL error is non-fatal here. */
    }
  }

  async function pickImportFiles() {
    try {
      const picked = await open({
        multiple: true,
        directory: false,
        defaultPath: inventory?.root || undefined,
        filters: [
          {
            name: "SSL/TLS Artifacts",
            extensions: ["cnf", "conf", "key", "csr", "crt", "cer", "pem", "p7b", "p7c", "pfx", "p12"],
          },
        ],
      });
      const paths = Array.isArray(picked) ? picked : typeof picked === "string" ? [picked] : [];
      if (paths.length === 0) return;
      const next = await importWorkbenchFiles(paths);
      setInventory(next);
      await refreshSession();
      const firstImported = next.keysets.find((ks) =>
        Object.values(ks.artifacts).some((p) => p && paths.includes(p)),
      );
      if (firstImported) setSelectedKeysetId(firstImported.id);
    } catch {
      /* Dialog cancellation or unreadable file is non-fatal here. */
    }
  }

  async function unpinImportedPaths(paths: string[]) {
    if (paths.length === 0) return;
    try {
      const next = await removeImportedFiles(paths);
      setInventory(next);
      await refreshSession();
    } catch {
      /* Non-fatal */
    }
  }

  function navigateTo(target: WorkbenchNavTarget) {
    setPrefill(target);
    setRoute(target.route);
    if (target.keysetId) setSelectedKeysetId(target.keysetId);
    if (target.caTab) setCaTab(target.caTab);
    if (target.recipeTab) setRecipeTab(target.recipeTab);
    if (target.verifyProtocol) setVerifyProtocol(target.verifyProtocol);
    if (target.inspectTab) setInspectTab(target.inspectTab);
  }

  const vault = vaultChip(vaultStatus);

  return (
    <div className="wb-app">
      {/* Global Top Bar (48px) */}
      <header className="wb-topbar">
        <div className="wb-topbar-left">
          <div className="rail-brand-inline">
            <strong>SSL Toolbox</strong>
            <span>v2.1.4</span>
          </div>
          <button
            type="button"
            className="wb-root-chip mono"
            title={inventory?.root ?? "Choose workspace folder"}
            onClick={pickWorkspaceFolder}
          >
            <span>{inventory?.root ?? "Select workspace folder…"}</span>
            <span className="muted">▾</span>
          </button>
        </div>

        <button
          type="button"
          className="wb-search-trigger"
          onClick={() => setPaletteOpen(true)}
        >
          <span>Search keysets, .cnf files, CA orders, or run commands…</span>
          <kbd className="mono">⌘K</kbd>
        </button>

        <div className="wb-topbar-right">
          <button
            type="button"
            className="wb-vault-chip"
            onClick={() => setRoute("settings")}
            title="Certificate Authority settings & credential vault"
          >
            <span className={`wb-dot ${vault.tone}`} />
            <span className="mono">{vault.label}</span>
          </button>
        </div>
      </header>

      {/* Shell Body: Resizable Flat Side Rail + Dominant Outlet */}
      <ResizableSplit
        storageKey="ssl-toolbox.rail-width"
        side="left"
        defaultSize={232}
        minSize={180}
        maxSize={340}
        className="wb-shell"
        dividerLabel="Resize navigation sidebar"
        first={
          <nav className="rail" aria-label="Primary navigation">
            <div>
              <div className="rail-group">
                <div className="rail-group-label">Inventory</div>
                <button
                  type="button"
                  className="rail-item"
                  aria-current={route === "keysets"}
                  onClick={() => setRoute("keysets")}
                >
                  <span className="glyph">◆</span>
                  <span className="rail-label">Keysets &amp; Stores</span>
                  <span className="rail-count mono">{inventory?.keysets.length ?? 0}</span>
                </button>
                <button
                  type="button"
                  className="rail-item"
                  aria-current={route === "configs"}
                  onClick={() => setRoute("configs")}
                >
                  <span className="glyph">C</span>
                  <span className="rail-label">OpenSSL Configs</span>
                  <span className="rail-count mono">{inventory?.configs.length ?? 0}</span>
                </button>
                <button
                  type="button"
                  className="rail-item"
                  aria-current={route === "ca"}
                  onClick={() => setRoute("ca")}
                >
                  <span className="glyph">A</span>
                  <span className="rail-label">CA Orders (Sectigo)</span>
                  <span className="rail-count mono">{caRequests.length}</span>
                </button>
              </div>

              <div className="rail-group">
                <div className="rail-group-label">Workflows</div>
                <button
                  type="button"
                  className="rail-item"
                  aria-current={route === "recipes"}
                  onClick={() => setRoute("recipes")}
                >
                  <span className="glyph">»</span>
                  <span className="rail-label">Recipes &amp; Commands</span>
                </button>
              </div>

              <div className="rail-group">
                <div className="rail-group-label">Independent Tools</div>
                <button
                  type="button"
                  className="rail-item"
                  aria-current={route === "verify"}
                  onClick={() => setRoute("verify")}
                >
                  <span className="glyph">→</span>
                  <span className="rail-label">Host Verify (TLS)</span>
                </button>
                <button
                  type="button"
                  className="rail-item"
                  aria-current={route === "inspect"}
                  onClick={() => setRoute("inspect")}
                >
                  <span className="glyph">◦</span>
                  <span className="rail-label">Inspect / Paste PEM</span>
                </button>
              </div>
            </div>

            <div className="rail-bottom">
              <button
                type="button"
                className="rail-item"
                aria-current={route === "audit"}
                onClick={() => setRoute("audit")}
              >
                <span className="glyph">≡</span>
                <span className="rail-label">Validation Audit Log</span>
                <span className="rail-count mono">{recentJobs.length}</span>
              </button>
              <button
                type="button"
                className="rail-item"
                aria-current={route === "settings"}
                onClick={() => setRoute("settings")}
              >
                <span className="glyph">⚙</span>
                <span className="rail-label">Settings &amp; Vault</span>
              </button>
            </div>
          </nav>
        }
        second={
          <main className="wb-main">
            {route === "keysets" ? (
              <KeysetsWorkbench
                inventory={inventory}
                loading={loadingInventory}
                selectedId={selectedKeysetId}
                importedFiles={importedFiles}
                onSelect={setSelectedKeysetId}
                onNavigate={navigateTo}
                onChangeRoot={pickWorkspaceFolder}
                onImportFiles={pickImportFiles}
                onRemoveImported={unpinImportedPaths}
                onRefresh={() => void refreshInventory()}
              />
            ) : null}

            {route === "configs" ? (
              <ConfigsWorkbench
                inventory={inventory}
                initialPath={prefill?.configPath ?? ""}
                onSaved={refreshAll}
                onImportFiles={pickImportFiles}
                onNavigate={navigateTo}
              />
            ) : null}

            {route === "ca" ? (
              <CaHub
                activeTab={caTab}
                onTabChange={setCaTab}
                caRequests={caRequests}
                prefill={prefill}
                onNavigate={navigateTo}
                onChanged={refreshAll}
              />
            ) : null}

            {route === "recipes" ? (
              <RecipesWorkbench
                activeTab={recipeTab}
                onTabChange={setRecipeTab}
                defaults={defaults}
                prefill={prefill}
                onNavigate={navigateTo}
                onMutated={refreshAll}
              />
            ) : null}

            {route === "verify" ? (
              <HostVerifyWorkbench
                protocol={verifyProtocol}
                onProtocolChange={setVerifyProtocol}
                initialHost={prefill?.host ?? ""}
                onVerified={refreshAll}
              />
            ) : null}

            {route === "inspect" ? (
              <InspectToolsWorkbench
                activeTab={inspectTab}
                onTabChange={setInspectTab}
                prefill={prefill}
              />
            ) : null}

            {route === "audit" ? (
              <div className="wb-single">
                <div className="wb-title-rail">
                  <span className="wb-title-text">Validation Audit Log &amp; Job History</span>
                  <span className="mono muted">~/.ssl-toolbox/validation-log.jsonl</span>
                </div>
                <div className="wb-scroll-body" style={{ padding: 16 }}>
                  <HistoryView recentJobs={recentJobs} />
                </div>
              </div>
            ) : null}

            {route === "settings" ? (
              <div className="wb-single">
                <div className="wb-title-rail">
                  <span className="wb-title-text">CA Settings &amp; Credential Vault</span>
                  <span className="mono muted">~/.ssl-toolbox/credentials.vault</span>
                </div>
                <div className="wb-scroll-body" style={{ padding: 16 }}>
                  <SettingsView onChanged={() => void refreshVault()} />
                </div>
              </div>
            ) : null}
          </main>
        }
      />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        inventory={inventory}
        caRequests={caRequests}
        actions={actions}
        onSelect={navigateTo}
      />
    </div>
  );
}
