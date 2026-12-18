import { Fragment, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Badge, Banner, CopyButton, Empty, Panel, PathField, SubmitButton, sanKindInfo } from "../components";
import { ResizableSplit } from "../components/ResizableSplit";
import type { ConfigSummary } from "../lib/types";
import { runOp } from "../lib/api";

/**
 * View and edit an existing OpenSSL config.
 *
 * The text in the editor is the source of truth. The panel on the right is a
 * *reading* of that text and never writes back to it — a config carries comments,
 * extra sections and hand-tuned extensions that `ConfigInputs` cannot express, so
 * regenerating the file from a parse would quietly destroy them.
 */
export function EditConfigView({
  initialPath = "",
  embedded = false,
  onSaved,
  onDirtyChange,
}: {
  initialPath?: string;
  embedded?: boolean;
  onSaved?: () => void;
  onDirtyChange?: (path: string) => void;
} = {}) {
  const [path, setPath] = useState(initialPath);
  const [text, setText] = useState("");
  const [loadedText, setLoadedText] = useState<string | null>(null);
  const [summary, setSummary] = useState<ConfigSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [loadedPath, setLoadedPath] = useState("");
  const requestVersion = useRef(0);

  const dirty = loadedText !== null && text !== loadedText;

  useLayoutEffect(() => {
    onDirtyChange?.(dirty ? loadedPath : "");
  }, [dirty, loadedPath, onDirtyChange]);

  const loadPath = useCallback(async (targetPath: string) => {
    if (!targetPath) return;
    const version = ++requestVersion.current;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const outcome = await runOp({ op: "loadConfig", path: targetPath });
      if (version !== requestVersion.current) return;
      if (outcome.outcome === "configLoaded" && outcome.path === targetPath) {
        setLoadedPath(targetPath);
        setText(outcome.text);
        setLoadedText(outcome.text);
        setSummary(outcome.summary);
      }
    } catch (caught) {
      if (version !== requestVersion.current) return;
      setError(caught instanceof Error ? caught.message : String(caught));
      setSummary(null);
      setLoadedText(null);
    } finally {
      if (version === requestVersion.current) setBusy(false);
    }
  }, []);

  useEffect(() => {
    if (initialPath) {
      setPath(initialPath);
      void loadPath(initialPath);
    }
    return () => { requestVersion.current++; };
  }, [initialPath, loadPath]);

  async function load(event: React.FormEvent) {
    event.preventDefault();
    if (!busy && !dirty) await loadPath(path);
  }

  async function save() {
    if (!dirty || busy || loadedPath !== path) return;
    const version = ++requestVersion.current;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const outcome = await runOp({ op: "saveConfig", path: loadedPath, text });
      if (version !== requestVersion.current) return;
      if (outcome.outcome === "configSaved" && outcome.path === loadedPath) {
        setLoadedText(text);
        setSummary(outcome.summary);
        setNotice(
          outcome.backup
            ? `Saved. Previous contents kept at ${outcome.backup}`
            : "Saved.",
        );
        onSaved?.();
      }
    } catch (caught) {
      if (version === requestVersion.current) setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (version === requestVersion.current) setBusy(false);
    }
  }

  const editorPane = (
    <div className="wb-editor-pane">
      {!embedded ? (
        <form className="form" onSubmit={load}>
          <PathField
            label="OpenSSL config"
            hint="Opened as text and saved exactly as you leave it."
            value={path}
            onChange={(next) => {
              if (dirty || busy) return;
              setPath(next);
              setLoadedText(null);
              setSummary(null);
            }}
            placeholder="request.cnf"
            filters={[{ name: "OpenSSL config", extensions: ["cnf", "conf", "cfg"] }]}
          />
          <div className="actions">
            <SubmitButton busy={busy} label="Load" disabled={!path || dirty} />
          </div>
        </form>
      ) : path ? (
        <div className="wb-editor-lede">
          <span className="mono small wb-editor-path" title={path}>
            {path}
          </span>
          <div className="wb-inline-actions">
            <CopyButton text={path} label="Copy path" />
            <button type="button" className="ghost" onClick={() => void loadPath(path)} disabled={busy || dirty}>
              Reload
            </button>
          </div>
        </div>
      ) : null}

      {loadedText !== null ? (
        <Panel
          title="Config text"
          fill
          aside={dirty ? <Badge tone="warn">unsaved</Badge> : <Badge tone="ok">saved</Badge>}
        >
          <textarea
            className="code-editor"
            disabled={busy}
            value={text}
            spellCheck={false}
            onChange={(event) => setText(event.target.value)}
            aria-label="OpenSSL config text"
          />
          <div className="actions">
            <button type="button" className="primary" onClick={save} disabled={busy || !dirty}>
              Save
            </button>
            <button
              type="button"
              className="ghost"
              onClick={() => setText(loadedText)}
              disabled={busy || !dirty}
            >
              Revert
            </button>
          </div>
          <span className="hint">
            Saving keeps the previous contents as <code>{path}.bak</code>.
          </span>
        </Panel>
      ) : embedded && !error ? (
        <Empty
          title="Select an OpenSSL config"
          detail="Choose a .cnf file from the list on the left to inspect and edit it."
        />
      ) : null}
    </div>
  );

  const summaryPane = (
    <div className="wb-summary-pane">
      {error ? (
        <Banner tone="danger" title="Config error">
          {error}
        </Banner>
      ) : null}
      {notice ? (
        <Banner tone="ok" title="Written">
          {notice}
        </Banner>
      ) : null}
      {summary ? <ConfigSummaryPanel summary={summary} /> : null}
      {!error && !summary ? (
        <Empty
          title="No config loaded"
          detail="Point at a .cnf to read its subject, SANs, and key size — and to edit it in place."
        />
      ) : null}
    </div>
  );

  return (
    <ResizableSplit
      storageKey="ssl-toolbox.config-summary-width"
      side="right"
      defaultSize={350}
      minSize={260}
      maxSize={560}
      dividerLabel="Resize config summary panel"
      first={editorPane}
      second={summaryPane}
    />
  );
}

function ConfigSummaryPanel({ summary }: { summary: ConfigSummary }) {
  const rows: [string, string | null][] = [
    ["Common name", summary.commonName],
    ["Organization", summary.organization],
    ["Org unit", summary.orgUnit],
    ["Country", summary.country],
    ["State", summary.state],
    ["Locality", summary.locality],
    ["Email", summary.email],
    ["Key size", summary.keySize ? `${summary.keySize} bits` : null],
    ["Extended key usage", summary.extendedKeyUsage],
  ];

  return (
    <>
      <Panel title="Understood by this tool">
        <dl className="kv">
          {rows.map(([label, value]) => (
            <Fragment key={label}>
              <dt>{label}</dt>
              <dd className={value ? undefined : "muted"}>{value ?? "—"}</dd>
            </Fragment>
          ))}
        </dl>
      </Panel>

      <Panel
        title="Subject alternative names"
        aside={
          <Badge tone={summary.sans.length > 0 ? "neutral" : "warn"}>{summary.sans.length}</Badge>
        }
      >
        {summary.sans.length === 0 ? (
          <span className="muted small">This config declares no SANs.</span>
        ) : (
          <div className="pill-grid">
            {summary.sans.map((san, index) => (
              <span key={`${san.kind}-${san.value}-${index}`} className="pill">
                {sanKindInfo(san.kind).configKey} {san.value}
              </span>
            ))}
          </div>
        )}
      </Panel>

      {summary.warnings.length > 0 ? (
        <Panel
          title="Worth a look"
          aside={<Badge tone="warn">{summary.warnings.length}</Badge>}
        >
          <ul className="list">
            {summary.warnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </Panel>
      ) : null}

      <Panel title="Sections" aside={<Badge tone="neutral">{summary.sections.length}</Badge>}>
        <div className="pill-grid">
          {summary.sections.map((section) => (
            <span key={section} className="pill">
              [{section}]
            </span>
          ))}
        </div>
      </Panel>
    </>
  );
}
