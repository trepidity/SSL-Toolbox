import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { useMemo, useState } from "react";
import { Badge, CopyButton, Empty, daysUntil } from "../components";
import {
  ContextMenu,
  type ContextMenuEntry,
  type ContextMenuState,
} from "../components/ContextMenu";
import { ResizableSplit } from "../components/ResizableSplit";
import type { KeysetRecord, KeysetStatus, WorkbenchInventory } from "../lib/types";
import { shellQuote, verifyCommand, type WorkbenchNavTarget } from "../lib/workbenchNav";

type KeysetFilter = "all" | "expiring" | "pending" | "attention";

function formatShortUtc(raw: string | null): string {
  if (!raw) return "—";
  const ms = Date.parse(raw);
  if (Number.isNaN(ms)) return raw;
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
}

function statusMeta(keyset: KeysetRecord): {
  label: string;
  tone: "ok" | "warn" | "danger" | "neutral";
  needsAttention: boolean;
  isExpiring: boolean;
} {
  if (keyset.metadataErrors.length) {
    return { label: "Unreadable", tone: "danger", needsAttention: true, isExpiring: false };
  }
  if (keyset.status === "spkiMismatch") {
    return { label: "SPKI Mismatch", tone: "danger", needsAttention: true, isExpiring: false };
  }
  const days = keyset.notAfter ? daysUntil(keyset.notAfter) : null;
  if (days !== null && days < 0) {
    return { label: "Expired", tone: "danger", needsAttention: true, isExpiring: true };
  }
  if (days !== null && days <= 30) {
    return { label: `Expiring ${days}d`, tone: "warn", needsAttention: true, isExpiring: true };
  }
  const meta: Record<KeysetStatus, { label: string; tone: "ok" | "warn" | "danger" | "neutral" }> = {
    complete: { label: "Complete", tone: "ok" },
    caPending: { label: "CA Pending", tone: "warn" },
    spkiMismatch: { label: "SPKI Mismatch", tone: "danger" },
    incomplete: { label: "Incomplete", tone: "neutral" },
    configOnly: { label: "Config Only", tone: "neutral" },
  };
  return {
    ...meta[keyset.status],
    needsAttention: keyset.status === "incomplete" || keyset.status === "caPending",
    isExpiring: false,
  };
}

function verifyTarget(keyset: KeysetRecord): WorkbenchNavTarget {
  return {
    route: "verify",
    verifyProtocol: keyset.linkedEndpoint?.protocol ?? "https",
    host: keyset.linkedEndpoint?.host ?? (keyset.hasCommonName ? keyset.commonName : ""),
    port: keyset.linkedEndpoint?.port,
  };
}

function hasIdentityErrors(keyset: KeysetRecord): boolean {
  return keyset.metadataErrors.length > 0 || keyset.csrCertSpkiMatch === false;
}

function buildRecommendedCli(keyset: KeysetRecord): string | null {
  const { artifacts } = keyset;
  const values = [keyset.directory, keyset.stem, ...Object.values(artifacts), keyset.caRequest?.request_id, keyset.linkedEndpoint?.host];
  if (values.some((value) => value && /[\u0000-\u001f\u007f]/.test(value))) return null;
  if (artifacts.cert && artifacts.key && !artifacts.pfx && !hasIdentityErrors(keyset)) {
    const out = `${keyset.directory}/${keyset.stem}.pfx`;
    const chainFlag = artifacts.chain ? ` --chain ${shellQuote(artifacts.chain)}` : "";
    return `ssl-toolbox pfx --key ${shellQuote(artifacts.key)} --cert ${shellQuote(artifacts.cert)}${chainFlag} --out ${shellQuote(out)}`;
  }
  if (keyset.caRequest && !artifacts.cert) {
    const out = `${keyset.directory}/${keyset.stem}.crt`;
    return `ssl-toolbox ca collect --id ${shellQuote(keyset.caRequest.request_id)} --format chain --out ${shellQuote(out)}`;
  }
  if (artifacts.config && !artifacts.csr) {
    const key = artifacts.key ?? `${keyset.directory}/${keyset.stem}.key`;
    const csr = `${keyset.directory}/${keyset.stem}.csr`;
    return `ssl-toolbox generate --conf ${shellQuote(artifacts.config)} --key ${shellQuote(key)} --csr ${shellQuote(csr)}`;
  }
  if (keyset.linkedEndpoint) {
    const { host, port, protocol } = keyset.linkedEndpoint;
    return verifyCommand(protocol, host, port);
  }
  if (artifacts.cert) {
    return `ssl-toolbox view-cert --input ${shellQuote(artifacts.cert)}`;
  }
  if (artifacts.config) {
    return `ssl-toolbox view-config --input ${shellQuote(artifacts.config)}`;
  }
  return "ssl-toolbox --help";
}

export function KeysetsWorkbench({
  inventory,
  loading,
  selectedId,
  importedFiles,
  onSelect,
  onNavigate,
  onChangeRoot,
  onImportFiles,
  onRemoveImported,
  onRefresh,
}: {
  inventory: WorkbenchInventory | null;
  loading: boolean;
  selectedId: string | null;
  importedFiles: string[];
  onSelect: (id: string) => void;
  onNavigate: (target: WorkbenchNavTarget) => void;
  onChangeRoot: () => void;
  onImportFiles: () => void;
  onRemoveImported: (paths: string[]) => void;
  onRefresh: () => void;
}) {
  const [filter, setFilter] = useState<KeysetFilter>("all");
  const [findText, setFindText] = useState("");
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);

  const keysets = useMemo(() => inventory?.keysets ?? [], [inventory]);

  const counts = useMemo(() => {
    let expiring = 0;
    let pending = 0;
    let attention = 0;
    for (const item of keysets) {
      const m = statusMeta(item);
      if (m.isExpiring) expiring += 1;
      if (item.status === "caPending") pending += 1;
      if (m.needsAttention) attention += 1;
    }
    return { all: keysets.length, expiring, pending, attention };
  }, [keysets]);

  const filtered = useMemo(() => {
    const q = findText.trim().toLowerCase();
    return keysets.filter((item) => {
      const m = statusMeta(item);
      if (filter === "expiring" && !m.isExpiring) return false;
      if (filter === "pending" && item.status !== "caPending") return false;
      if (filter === "attention" && !m.needsAttention) return false;
      if (!q) return true;
      return (
        item.commonName.toLowerCase().includes(q) ||
        item.stem.toLowerCase().includes(q) ||
        item.directory.toLowerCase().includes(q) ||
        item.sans.some((san) => san.toLowerCase().includes(q))
      );
    });
  }, [keysets, filter, findText]);

  const selected = useMemo(
    () =>
      filtered.find((item) => item.id === selectedId) ??
      keysets.find((item) => item.id === selectedId) ??
      filtered[0] ??
      null,
    [filtered, keysets, selectedId],
  );

  const recommendedCli = useMemo(() => selected && buildRecommendedCli(selected), [selected]);
  const primaryAction = useMemo(() => {
    if (!selected || hasIdentityErrors(selected)) return null;
    const { artifacts } = selected;
    if (artifacts.cert && artifacts.key && !artifacts.pfx) {
      return {
        label: "Build PFX",
        action: () =>
          onNavigate({
            route: "recipes",
            recipeTab: "pfx",
            keyPath: artifacts.key ?? undefined,
            certPath: artifacts.cert ?? undefined,
            chainPath: artifacts.chain ?? undefined,
            outPath: `${selected.directory}/${selected.stem}.pfx`,
          }),
      };
    }
    if (selected.caRequest && !artifacts.cert) {
      return {
        label: "Collect Cert",
        action: () =>
          onNavigate({
            route: "ca",
            caTab: "collect",
            requestId: selected.caRequest?.request_id,
            outPath: `${selected.directory}/${selected.stem}.crt`,
          }),
      };
    }
    if (artifacts.config && !artifacts.csr) {
      return {
        label: "Generate CSR",
        action: () =>
          onNavigate({
            route: "recipes",
            recipeTab: "csr",
            configPath: artifacts.config ?? undefined,
            keyPath: artifacts.key ?? `${selected.directory}/${selected.stem}.key`,
            csrPath: `${selected.directory}/${selected.stem}.csr`,
          }),
      };
    }
    if (artifacts.csr && !artifacts.cert) {
      return {
        label: "Submit CSR",
        action: () =>
          onNavigate({
            route: "ca",
            caTab: "submit",
            csrPath: artifacts.csr ?? undefined,
          }),
      };
    }
    if (artifacts.pfx) {
      return {
        label: "Inspect PFX",
        action: () =>
          onNavigate({
            route: "inspect",
            inspectTab: "pfx",
            pfxPath: artifacts.pfx ?? undefined,
          }),
      };
    }
    if (artifacts.cert) {
      return {
        label: "Inspect Cert",
        action: () =>
          onNavigate({
            route: "inspect",
            inspectTab: "cert",
            certPath: artifacts.cert ?? undefined,
          }),
      };
    }
    return {
      label: "Edit .cnf",
      action: () =>
        onNavigate({
          route: "configs",
          configPath: artifacts.config ?? undefined,
        }),
    };
  }, [selected, onNavigate]);

  function openAreaContextMenu(event: React.MouseEvent) {
    event.preventDefault();
    setContextMenu({
      x: event.clientX,
      y: event.clientY,
      entries: [
        {
          id: "import-files",
          label: "Import existing file(s)…",
          hint: ".crt .pfx .key .cnf",
          onSelect: onImportFiles,
        },
        {
          id: "open-folder",
          label: "Choose workspace folder…",
          onSelect: onChangeRoot,
        },
        { type: "divider", id: "div-1" },
        {
          id: "new-config",
          label: "New OpenSSL config…",
          onSelect: () => onNavigate({ route: "recipes", recipeTab: "newconfig" }),
        },
        {
          id: "config-from-cert",
          label: "Config from existing cert / CSR…",
          onSelect: () => onNavigate({ route: "recipes", recipeTab: "configfrom" }),
        },
        { type: "divider", id: "div-2" },
        {
          id: "rescan",
          label: "Rescan workspace",
          onSelect: onRefresh,
        },
      ],
    });
  }

  function openRowContextMenu(event: React.MouseEvent, item: KeysetRecord) {
    event.preventDefault();
    event.stopPropagation();
    onSelect(item.id);
    const { artifacts } = item;
    const itemPaths = Object.values(artifacts).filter((p): p is string => Boolean(p));
    const pinnedPaths = itemPaths.filter((p) => importedFiles.includes(p));

    const entries: ContextMenuEntry[] = [];
    if (artifacts.config) {
      entries.push({
        id: "edit-cnf",
        label: "Edit OpenSSL config (.cnf)",
        onSelect: () => onNavigate({ route: "configs", configPath: artifacts.config! }),
      });
    } else if (artifacts.cert || artifacts.csr) {
      entries.push({
        id: "extract-cnf",
        label: "Generate .cnf from cert / CSR…",
        onSelect: () =>
          onNavigate({
            route: "recipes",
            recipeTab: "configfrom",
            certPath: artifacts.cert ?? artifacts.csr ?? undefined,
            outPath: `${item.directory}/${item.stem}.cnf`,
          }),
      });
    }

    if (artifacts.cert) {
      entries.push({
        id: "inspect-cert",
        label: "Inspect certificate",
        onSelect: () => onNavigate({ route: "inspect", inspectTab: "cert", certPath: artifacts.cert! }),
      });
    }
    if (artifacts.csr) {
      entries.push({
        id: "inspect-csr",
        label: "Inspect CSR",
        onSelect: () => onNavigate({ route: "inspect", inspectTab: "csr", csrPath: artifacts.csr! }),
      });
    }
    if (artifacts.pfx || artifacts.legacyPfx) {
      entries.push({
        id: "inspect-pfx",
        label: "Inspect PFX bundle",
        onSelect: () =>
          onNavigate({
            route: "inspect",
            inspectTab: "pfx",
            pfxPath: (artifacts.pfx ?? artifacts.legacyPfx)!,
          }),
      });
    }
    if (artifacts.cert && artifacts.key && !artifacts.pfx && !hasIdentityErrors(item)) {
      entries.push({
        id: "build-pfx",
        label: "Build PFX bundle…",
        onSelect: () =>
          onNavigate({
            route: "recipes",
            recipeTab: "pfx",
            keyPath: artifacts.key ?? undefined,
            certPath: artifacts.cert ?? undefined,
            chainPath: artifacts.chain ?? undefined,
            outPath: `${item.directory}/${item.stem}.pfx`,
          }),
      });
    }
    entries.push({
      id: "verify-host",
      label: "Verify linked host (TLS)",
      onSelect: () => onNavigate(verifyTarget(item)),
    });
    entries.push({ type: "divider", id: "div-row-1" });
    entries.push({
      id: "import-more",
      label: "Import existing file(s)…",
      onSelect: onImportFiles,
    });
    entries.push({
      id: "copy-cn",
      label: "Copy Common Name",
      onSelect: () => void writeText(item.commonName),
    });
    const cli = buildRecommendedCli(item);
    if (cli) entries.push({
      id: "copy-cli",
      label: "Copy Equivalent CLI",
      onSelect: () => void writeText(cli),
    });
    if (pinnedPaths.length > 0) {
      entries.push({ type: "divider", id: "div-row-2" });
      entries.push({
        id: "unpin",
        label: "Remove imported item from workbench",
        danger: true,
        onSelect: () => onRemoveImported(pinnedPaths),
      });
    }

    setContextMenu({ x: event.clientX, y: event.clientY, entries });
  }

  return (
    <>
      <ResizableSplit
        storageKey="ssl-toolbox.keyset-inspector-width"
        side="right"
        defaultSize={410}
        minSize={320}
        maxSize={680}
        dividerLabel="Resize keyset inspector"
        first={
          <section className="wb-col" aria-label="Keysets and keystores collection">
        <div className="wb-title-rail">
          <span className="wb-title-text">Keysets &amp; Stores</span>
          <div className="wb-title-meta">
            <span className="mono">{filtered.length} shown</span>
            <button type="button" className="wb-rail-btn" onClick={onRefresh} disabled={loading}>
              {loading ? "Scanning…" : "Rescan"}
            </button>
          </div>
        </div>

        <div className="wb-filter-bar">
          <div className="wb-filter-chips" role="tablist" aria-label="Filter keysets">
            {(
              [
                ["all", `All (${counts.all})`],
                ["expiring", `Expiring ≤30d (${counts.expiring})`],
                ["pending", `CA Pending (${counts.pending})`],
                ["attention", `Action Needed (${counts.attention})`],
              ] as [KeysetFilter, string][]
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={filter === id}
                className={filter === id ? "wb-chip is-active" : "wb-chip"}
                onClick={() => setFilter(id)}
              >
                {label}
              </button>
            ))}
          </div>
          <input
            type="text"
            className="wb-find-input"
            value={findText}
            placeholder="Find in results…"
            aria-label="Find in keyset results"
            onChange={(event) => setFindText(event.target.value)}
          />
        </div>

        <div className="wb-scroll-body" onContextMenu={openAreaContextMenu}>
          {filtered.length === 0 ? (
            <div style={{ padding: 20 }}>
              <Empty
                title={keysets.length === 0 ? "No certificate artifacts found" : "No matching keysets"}
                detail={
                  keysets.length === 0
                    ? "Right-click or use Import Existing / Change Folder to load .cnf, .key, .csr, .crt, or .pfx files."
                    : "Clear the search filter or switch tabs to see other keysets."
                }
              />
            </div>
          ) : (
            <table className="wb-table">
              <thead>
                <tr>
                  <th>Common Name / Folder</th>
                  <th>Artifacts</th>
                  <th>State</th>
                  <th className="num">Expires (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((item) => {
                  const isSel = selected?.id === item.id;
                  const meta = statusMeta(item);
                  const arts: [string, boolean][] = [
                    ["CNF", Boolean(item.artifacts.config)],
                    ["KEY", Boolean(item.artifacts.key)],
                    ["CSR", Boolean(item.artifacts.csr)],
                    ["CRT", Boolean(item.artifacts.cert)],
                    ["PFX", Boolean(item.artifacts.pfx || item.artifacts.legacyPfx)],
                  ];
                  return (
                    <tr
                      key={item.id}
                      className={isSel ? "is-selected" : undefined}
                      onClick={() => onSelect(item.id)}
                      onContextMenu={(event) => openRowContextMenu(event, item)}
                    >
                      <td>
                        <div className="wb-cell-primary mono">{item.commonName}</div>
                        <div className="wb-cell-sub mono" title={item.directory}>
                          {item.directory}
                        </div>
                      </td>
                      <td>
                        <div className="wb-matrix">
                          {arts.map(([label, present]) => (
                            <span
                              key={label}
                              className={present ? "wb-mat-tag is-on" : "wb-mat-tag"}
                            >
                              {label}
                            </span>
                          ))}
                        </div>
                      </td>
                      <td>
                        <Badge tone={meta.tone}>{meta.label}</Badge>
                      </td>
                      <td className="num mono">
                        <div>{formatShortUtc(item.notAfter)}</div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        <div className="wb-action-rail">
          <span className="wb-state-word mono" title={inventory?.root ?? ""}>
            {inventory
              ? `${inventory.totalFiles} files${inventory.truncated ? " (capped at 200)" : ""}`
              : "Not scanned"}
          </span>
          <div className="wb-rail-actions">
            <button type="button" className="ghost" onClick={onImportFiles}>
              Import Existing…
            </button>
            <button type="button" className="ghost" onClick={onChangeRoot}>
              Change Folder…
            </button>
            <button
              type="button"
              className="primary"
              onClick={() => onNavigate({ route: "recipes", recipeTab: "newconfig" })}
            >
              + New Keyset
            </button>
          </div>
        </div>
      </section>
        }
        second={
          <aside className="wb-col wb-col-inspector" aria-label="Selected keyset inspector">
        <div className="wb-title-rail">
          <span className="wb-title-text">Keyset Inspector</span>
          {selected?.csrCertSpkiMatch === true ? (
            <span className="mono wb-status-ok">SPKI Match ✓</span>
          ) : selected?.csrCertSpkiMatch === false ? (
            <span className="mono wb-status-danger">SPKI Mismatch ✕</span>
          ) : (
            <span className="mono muted">—</span>
          )}
        </div>

        {!selected ? (
          <div className="wb-scroll-body" style={{ padding: 20 }}>
            <Empty
              title="No keyset selected"
              detail="Pick a row on the left to inspect its artifact pipeline, SPKI fingerprint, and next steps."
            />
          </div>
        ) : (
          <>
            <div className="wb-scroll-body wb-inspector-body">
              <div className="wb-lede">
                <div className="wb-lede-row">
                  <strong className="mono wb-lede-title">{selected.commonName}</strong>
                  <CopyButton text={selected.directory} label="Copy dir" />
                </div>
                {selected.spkiSha256 ? (
                  <div className="mono small muted wb-break">SPKI {selected.spkiSha256}</div>
                ) : null}
              </div>

              {selected.metadataErrors.map((error) => (
                <div className="banner danger" key={error}>{error}. Check the source file.</div>
              ))}
              {selected.csrCertSpkiMatch === false ? (
                <div className="banner danger" style={{ marginBottom: 0 }}>
                  <div>
                    <div className="banner-title">CSR &amp; Certificate SPKI mismatch</div>
                    <div className="small">
                      The public key in <code className="mono">{selected.stem}.csr</code> does not
                      match <code className="mono">{selected.stem}.crt</code>.
                    </div>
                  </div>
                </div>
              ) : null}

              <dl className="kv">
                <dt>Issuer</dt>
                <dd>{selected.issuer ?? "—"}</dd>
                <dt>Serial</dt>
                <dd>{selected.serialNumber ?? "—"}</dd>
                <dt>Expires (UTC)</dt>
                <dd>{formatShortUtc(selected.notAfter)}</dd>
                <dt>Linked host</dt>
                <dd>{selected.linkedEndpoint ? `${selected.linkedEndpoint.protocol} · ${selected.linkedEndpoint.host} · port ${selected.linkedEndpoint.port}` : "Not verified yet"}</dd>
                <dt>CA request</dt>
                <dd>
                  {selected.caRequest
                    ? `${selected.caRequest.request_id} (${selected.caRequest.profile || "CA"})`
                    : "—"}
                </dd>
                <dt>{selected.artifacts.cert ? "Certificate " : selected.artifacts.csr ? "CSR " : selected.artifacts.config ? "Config " : ""}SANs ({selected.sans.length})</dt>
                <dd>{selected.sans.length > 0 ? selected.sans.join(", ") : "—"}</dd>
              </dl>

              <div className="wb-section-head">Artifact Pipeline</div>
              <div className="wb-pipeline">
                <PipelineRow
                  label="1. OpenSSL Config (.cnf)"
                  present={Boolean(selected.artifacts.config)}
                  actionLabel={selected.artifacts.config ? "Edit .cnf" : "Create .cnf"}
                  onAction={() =>
                    selected.artifacts.config
                      ? onNavigate({ route: "configs", configPath: selected.artifacts.config })
                      : onNavigate({
                          route: "recipes",
                          recipeTab: "newconfig",
                          commonName: selected.commonName,
                          outPath: `${selected.directory}/${selected.stem}.cnf`,
                        })
                  }
                />
                <PipelineRow
                  label="2. Private Key (.key)"
                  present={Boolean(selected.artifacts.key)}
                  actionLabel={selected.artifacts.key ? "Re-key" : "Create Key"}
                  onAction={() =>
                    onNavigate({
                      route: "recipes",
                      recipeTab: "key",
                      outPath: selected.artifacts.key ? undefined : `${selected.directory}/${selected.stem}.key`,
                    })
                  }
                />
                <PipelineRow
                  label="3. Signing Request (.csr)"
                  present={Boolean(selected.artifacts.csr)}
                  actionLabel={selected.artifacts.csr ? "Inspect CSR" : "Generate CSR"}
                  onAction={() =>
                    selected.artifacts.csr
                      ? onNavigate({
                          route: "inspect",
                          inspectTab: "csr",
                          csrPath: selected.artifacts.csr,
                        })
                      : onNavigate({
                          route: "recipes",
                          recipeTab: "csr",
                          configPath: selected.artifacts.config ?? undefined,
                          keyPath:
                            selected.artifacts.key ?? `${selected.directory}/${selected.stem}.key`,
                          csrPath: `${selected.directory}/${selected.stem}.csr`,
                        })
                  }
                />
                <PipelineRow
                  label="4. Signed Certificate"
                  present={Boolean(selected.artifacts.cert)}
                  actionLabel={
                    selected.artifacts.cert
                      ? "Inspect Cert"
                      : selected.caRequest
                        ? "Collect Cert"
                        : "Submit CSR"
                  }
                  onAction={() => {
                    if (selected.artifacts.cert) {
                      onNavigate({
                        route: "inspect",
                        inspectTab: "cert",
                        certPath: selected.artifacts.cert,
                      });
                    } else if (selected.caRequest) {
                      onNavigate({
                        route: "ca",
                        caTab: "collect",
                        requestId: selected.caRequest.request_id,
                        outPath: `${selected.directory}/${selected.stem}.crt`,
                      });
                    } else {
                      onNavigate({
                        route: "ca",
                        caTab: "submit",
                        csrPath: selected.artifacts.csr ?? undefined,
                      });
                    }
                  }}
                />
                <PipelineRow
                  label="5. PKCS#12 Bundle (.pfx)"
                  present={Boolean(selected.artifacts.pfx || selected.artifacts.legacyPfx)}
                  disabled={!selected.artifacts.pfx && !selected.artifacts.legacyPfx && hasIdentityErrors(selected)}
                  actionLabel={
                    selected.artifacts.pfx || selected.artifacts.legacyPfx
                      ? "Inspect PFX"
                      : "Build PFX"
                  }
                  onAction={() => {
                    const existing = selected.artifacts.pfx ?? selected.artifacts.legacyPfx;
                    if (existing) {
                      onNavigate({ route: "inspect", inspectTab: "pfx", pfxPath: existing });
                    } else {
                      onNavigate({
                        route: "recipes",
                        recipeTab: "pfx",
                        keyPath: selected.artifacts.key ?? undefined,
                        certPath: selected.artifacts.cert ?? undefined,
                        chainPath: selected.artifacts.chain ?? undefined,
                        outPath: `${selected.directory}/${selected.stem}.pfx`,
                      });
                    }
                  }}
                />
              </div>

              <div className="wb-cli-box">
                <div className="wb-cli-head">
                  <span>Equivalent CLI</span>
                  {recommendedCli && <CopyButton text={recommendedCli} label="Copy CLI" />}
                </div>
                <code className="mono">{recommendedCli ?? "Preview unavailable for paths containing control characters."}</code>
              </div>
            </div>

            <div className="wb-action-rail">
              <span className="wb-state-word mono">{statusMeta(selected).label}</span>
              <div className="wb-rail-actions">
                <button
                  type="button"
                  className="ghost"
                  onClick={() => onNavigate(verifyTarget(selected))}
                >
                  Verify Host
                </button>
                {primaryAction ? (
                  <button type="button" className="primary" onClick={primaryAction.action}>
                    {primaryAction.label}
                  </button>
                ) : null}
              </div>
            </div>
          </>
        )}
          </aside>
        }
      />
      <ContextMenu menu={contextMenu} onClose={() => setContextMenu(null)} />
    </>
  );
}

function PipelineRow({
  label,
  present,
  actionLabel,
  disabled,
  onAction,
}: {
  label: string;
  present: boolean;
  actionLabel: string;
  disabled?: boolean;
  onAction: () => void;
}) {
  return (
    <div className="wb-pipe-row">
      <span className={present ? "wb-pipe-name" : "wb-pipe-name muted"}>
        <span className="mono">{present ? "●" : "○"}</span> {label}
      </span>
      <button type="button" className="wb-link-btn" disabled={disabled} onClick={onAction}>
        {actionLabel}
      </button>
    </div>
  );
}
