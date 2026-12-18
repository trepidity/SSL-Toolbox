import { useEffect, useMemo, useRef, useState } from "react";
import type { ActionInfo, CaRequestRecord, WorkbenchInventory } from "../lib/types";
import type { WorkbenchNavTarget } from "../lib/workbenchNav";

interface PaletteItem {
  id: string;
  category: string;
  title: string;
  subtitle: string;
  hint: string;
  target: WorkbenchNavTarget;
}

function actionToTarget(action: ActionInfo): WorkbenchNavTarget {
  switch (action.kind) {
    case "CreateKey":
      return { route: "recipes", recipeTab: "key" };
    case "Generate":
      return { route: "recipes", recipeTab: "csr" };
    case "NewConfig":
      return { route: "recipes", recipeTab: "newconfig" };
    case "ConfigFromExisting":
      return { route: "recipes", recipeTab: "configfrom" };
    case "CreatePfx":
      return { route: "recipes", recipeTab: "pfx" };
    case "CreateLegacyPfx":
      return { route: "recipes", recipeTab: "legacy" };
    case "ViewCert":
      return { route: "inspect", inspectTab: "cert" };
    case "ViewCsr":
      return { route: "inspect", inspectTab: "csr" };
    case "ViewPfx":
      return { route: "inspect", inspectTab: "pfx" };
    case "Identify":
      return { route: "inspect", inspectTab: "identify" };
    case "Convert":
      return { route: "inspect", inspectTab: "convert" };
    case "VerifyHttps":
      return { route: "verify", verifyProtocol: "https" };
    case "VerifyLdaps":
      return { route: "verify", verifyProtocol: "ldaps" };
    case "VerifySmtp":
      return { route: "verify", verifyProtocol: "smtp" };
    case "VerifySqlServer":
      return { route: "verify", verifyProtocol: "sqlServer" };
    case "CaSearch":
      return { route: "ca", caTab: "search" };
    case "CaSubmit":
      return { route: "ca", caTab: "submit" };
    case "CaProfiles":
      return { route: "ca", caTab: "submit" };
    case "CaSettings":
    case "CaCredentials":
      return { route: "settings" };
  }
}

export function CommandPalette({
  open,
  onClose,
  inventory,
  caRequests,
  actions,
  onSelect,
}: {
  open: boolean;
  onClose: () => void;
  inventory: WorkbenchInventory | null;
  caRequests: CaRequestRecord[];
  actions: ActionInfo[];
  onSelect: (target: WorkbenchNavTarget) => void;
}) {
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQuery("");
      setCursor(0);
      setTimeout(() => inputRef.current?.focus(), 0);
    }
  }, [open]);

  const items = useMemo(() => {
    const all: PaletteItem[] = [];

    for (const keyset of inventory?.keysets ?? []) {
      all.push({
        id: `ks-${keyset.id}`,
        category: "Keyset",
        title: keyset.commonName,
        subtitle: keyset.directory,
        hint: keyset.status,
        target: { route: "keysets", keysetId: keyset.id },
      });
    }

    for (const cfg of inventory?.configs ?? []) {
      all.push({
        id: `cfg-${cfg.path}`,
        category: "Config",
        title: cfg.name,
        subtitle: cfg.summary.commonName ? `${cfg.summary.commonName} · ${cfg.directory}` : cfg.directory,
        hint: ".cnf",
        target: { route: "configs", configPath: cfg.path },
      });
    }

    for (const req of caRequests) {
      all.push({
        id: `ca-${req.request_id}`,
        category: "CA Order",
        title: `${req.request_id}${req.common_name ? ` — ${req.common_name}` : ""}`,
        subtitle: req.csr_path || req.description || "Submitted CSR",
        hint: "collect",
        target: { route: "ca", caTab: "collect", requestId: req.request_id },
      });
    }

    for (const action of actions) {
      all.push({
        id: `act-${action.kind}`,
        category: "Command",
        title: action.title,
        subtitle: "Open tool / recipe",
        hint: action.alias,
        target: actionToTarget(action),
      });
    }

    const q = query.trim().toLowerCase();
    if (!q) return all.slice(0, 20);
    return all
      .filter(
        (item) =>
          item.title.toLowerCase().includes(q) ||
          item.subtitle.toLowerCase().includes(q) ||
          item.hint.toLowerCase().includes(q) ||
          item.category.toLowerCase().includes(q),
      )
      .slice(0, 25);
  }, [inventory, caRequests, actions, query]);

  if (!open) return null;

  function choose(item: PaletteItem) {
    onSelect(item.target);
    onClose();
  }

  function handleKeyDown(event: React.KeyboardEvent) {
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      setCursor((prev) => (items.length === 0 ? 0 : (prev + 1) % items.length));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setCursor((prev) => (items.length === 0 ? 0 : (prev - 1 + items.length) % items.length));
    } else if (event.key === "Enter" && items[cursor]) {
      event.preventDefault();
      choose(items[cursor]);
    }
  }

  return (
    <div
      className="wb-scrim"
      role="dialog"
      aria-modal="true"
      aria-label="Universal search and command palette"
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
      onKeyDown={handleKeyDown}
    >
      <div className="wb-palette">
        <div className="wb-palette-input-row">
          <span className="mono wb-palette-prompt">&gt;</span>
          <input
            ref={inputRef}
            type="text"
            value={query}
            aria-label="Search keysets, configs, CA orders, or commands"
            placeholder="Search keysets, .cnf files, CA orders, or type command alias (g, pfx, https)…"
            onChange={(event) => {
              setQuery(event.target.value);
              setCursor(0);
            }}
          />
          <button type="button" className="ghost" onClick={onClose}>
            Esc
          </button>
        </div>

        <div className="wb-palette-results">
          {items.length === 0 ? (
            <div className="wb-palette-empty muted small">
              No matching keysets, configs, CA orders, or commands.
            </div>
          ) : (
            items.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                className={idx === cursor ? "wb-palette-row is-active" : "wb-palette-row"}
                onMouseEnter={() => setCursor(idx)}
                onClick={() => choose(item)}
              >
                <span className="wb-palette-cat">{item.category}</span>
                <span className="wb-palette-main">
                  <span className="wb-palette-title">{item.title}</span>
                  <span className="wb-palette-sub mono">{item.subtitle}</span>
                </span>
                <span className="wb-palette-hint mono">{item.hint}</span>
              </button>
            ))
          )}
        </div>

        <div className="wb-palette-footer mono">
          <span>↑↓ move · ↩ open · esc close</span>
          <span>Scope: Keysets, Configs, CA Orders &amp; Ops</span>
        </div>
      </div>
    </div>
  );
}
