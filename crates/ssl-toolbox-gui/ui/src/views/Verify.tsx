import { useLayoutEffect, useState } from "react";
import {
  Badge,
  Banner,
  CertChain,
  Checkbox,
  CopyButton,
  Empty,
  Field,
  Panel,
  PathField,
  SecretField,
  SubmitButton,
  ValidationChecks,
} from "../components";
import { ResizableSplit } from "../components/ResizableSplit";
import { clearSecrets, useSecret } from "../lib/secrets";
import { useOp } from "../lib/useOp";
import { previewTarget } from "../lib/api";
import { shellQuote, verifyCommand } from "../lib/workbenchNav";
import type {
  CryptoAssessment,
  EndpointProtocol,
  EndpointVerification,
  FindingSeverity,
  PqStatus,
  RiskLevel,
  TlsVersionProbeResult,
} from "../lib/types";

const DEFAULT_PORT: Record<EndpointProtocol, number> = {
  https: 443,
  ldaps: 636,
  smtp: 587,
  sqlServer: 1433,
};

const PLACEHOLDER: Record<EndpointProtocol, string> = {
  https: "example.com  ·  https://example.com:8443",
  ldaps: "ldap.example.com",
  smtp: "smtp.example.com",
  sqlServer: "sql.example.com  ·  sql.example.com:1433",
};

/** Protocol versions that should read as a finding, not a capability. */
function versionTone(probe: TlsVersionProbeResult): "on" | "off" | "legacy" {
  if (!probe.supported) return "off";
  return /1\.0|1\.1|SSL/i.test(probe.label) ? "legacy" : "on";
}

/** Banner tone and headline per verdict; the wording matches the CLI verdict line. */
const VERDICT: Record<RiskLevel, { tone: "ok" | "warn" | "danger"; title: string }> = {
  AtRisk: { tone: "danger", title: "AT RISK" },
  Interim: { tone: "warn", title: "INTERIM — stopgap crypto, plan migration" },
  NotAtRisk: { tone: "ok", title: "NOT AT RISK" },
};

const PQ_TONE: Record<PqStatus, "ok" | "warn" | "danger" | "neutral"> = {
  PostQuantum: "ok",
  Hybrid: "ok",
  Vulnerable: "danger",
  Unknown: "neutral",
};

const SEVERITY: Record<FindingSeverity, { tone: "warn" | "danger" | "neutral"; label: string }> = {
  Critical: { tone: "danger", label: "Critical" },
  Warning: { tone: "warn", label: "Warning" },
  Info: { tone: "neutral", label: "Info" },
};

/** Finding wording comes from core and is rendered verbatim (EPV-ADR-009). */
function SecurityAssessment({ assessment }: { assessment: CryptoAssessment }) {
  const { pq, findings } = assessment;
  return (
    <Panel
      title="Security assessment"
      aside={<Badge tone={pq.pq_safe ? "ok" : "danger"}>{pq.pq_safe ? "PQ-safe" : "Not PQ-safe"}</Badge>}
    >
      <dl className="kv">
        <dt>Key exchange</dt>
        <dd>
          <Badge tone={PQ_TONE[pq.key_exchange]}>{pq.key_exchange}</Badge> {pq.key_exchange_detail}
        </dd>
        <dt>Authentication</dt>
        <dd>
          <Badge tone={PQ_TONE[pq.authentication]}>{pq.authentication}</Badge>{" "}
          {pq.authentication_detail}
        </dd>
        <dt>PQ-safe</dt>
        <dd>
          <Badge tone={pq.pq_safe ? "ok" : "danger"}>{pq.pq_safe ? "YES" : "NO"}</Badge>
        </dd>
      </dl>
      {findings.length > 0 ? (
        <ul className="list">
          {findings.map((finding, index) => (
            <li key={`${finding.code}-${finding.subject}-${index}`}>
              <Badge tone={SEVERITY[finding.severity].tone}>{SEVERITY[finding.severity].label}</Badge>{" "}
              <strong>{finding.subject}</strong>: {finding.message}
            </li>
          ))}
        </ul>
      ) : null}
      {findings.some((finding) => finding.severity !== "Info") ? null : (
        <div className="small muted" style={{ marginTop: 9 }}>
          No weak protocols, ciphers or keys found.
        </div>
      )}
    </Panel>
  );
}

export function VerifyView({
  protocol,
  initialHost = "",
  initialPort,
  onVerified,
}: {
  protocol: EndpointProtocol;
  initialHost?: string;
  initialPort?: number;
  onVerified?: (result: EndpointVerification) => void;
}) {
  const [host, setHost] = useState(initialHost);
  const [port, setPort] = useState(String(initialPort ?? DEFAULT_PORT[protocol]));
  const [command, setCommand] = useState("");
  const [verify, setVerify] = useState(true);
  const [fullScan, setFullScan] = useState(false);
  const [exportCerts, setExportCerts] = useState(false);
  const [exportDir, setExportDir] = useState("");
  const [ldapProbe, setLdapProbe] = useState(false);
  const [bindDn, setBindDn] = useState("");
  const bindPassword = useSecret();
  const op = useOp();

  useLayoutEffect(() => {
    setCommand("");
    if (!host.trim()) return;
    let current = true;
    const delay = window.setTimeout(() => {
      void previewTarget(protocol, host, port ? Number(port) : null)
        .then((target) => {
          if (current && target) setCommand(verifyCommand(protocol, ...target));
        })
        .catch(() => { if (current) setCommand(""); });
    }, 180);
    return () => {
      current = false;
      window.clearTimeout(delay);
    };
  }, [protocol, host, port]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    const parsedPort = Number(port);
    try {
      const result = await op.run({
        op: "verifyEndpoint",
        protocol,
        host,
        port: Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : null,
        verify,
        fullScan,
        exportCertsDir: exportCerts && exportDir ? exportDir : null,
        ldapConfigTest:
          protocol === "ldaps" && ldapProbe
            ? {
                bindDn: bindDn || null,
                bindPassword: bindPassword.value || null,
              }
            : null,
      });
      if (result?.outcome === "endpointVerified") onVerified?.(result);
    } finally {
      clearSecrets(bindPassword);
    }
  }

  const found = op.outcome?.outcome === "endpointVerified" ? op.outcome : null;
  const authenticated = ldapProbe && Boolean(bindDn || bindPassword.value);
  const unsupportedExport = exportCerts && (protocol === "smtp" || !exportDir || /[\u0000-\u001f\u007f]/.test(exportDir));
  const cliPreview = command && !unsupportedExport && [
    command,
    !verify ? "--no-verify" : "",
    fullScan ? "--full-scan" : "",
    ldapProbe && !authenticated ? "--ldap-config-test" : "",
    exportCerts ? `--export-certs ${shellQuote(exportDir)}` : "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <ResizableSplit
      storageKey="ssl-toolbox.verify-split-width"
      side="left"
      defaultSize={380}
      minSize={290}
      maxSize={580}
      dividerLabel="Resize host verify form and results"
      first={
        <div className="wb-form-pane">
          <form className="form" onSubmit={submit}>
          <Field label="Host" hint="A full URL works — scheme, path, and credentials are stripped.">
            <input
              type="text"
              value={host}
              placeholder={PLACEHOLDER[protocol]}
              spellCheck={false}
              onChange={(event) => setHost(event.target.value)}
            />
          </Field>
          <Field label="Port" hint="A non-default port here overrides a port in the host.">
            <input
              type="number"
              value={port}
              min={1}
              max={65535}
              onChange={(event) => setPort(event.target.value)}
            />
          </Field>
          <Checkbox
            label="Validate certificate chain (trust)"
            checked={verify}
            onChange={setVerify}
          />
          {protocol === "https" || protocol === "ldaps" ? (
            <Checkbox
              label="Full scan — probe every protocol version and cipher"
              checked={fullScan}
              onChange={setFullScan}
            />
          ) : null}
          <Checkbox
            label="Export the presented chain as PEM files"
            checked={exportCerts}
            onChange={setExportCerts}
          />
          {exportCerts ? (
            <PathField
              label="Export directory"
              value={exportDir}
              onChange={setExportDir}
              directory
              placeholder="./certs"
            />
          ) : null}
          {protocol === "ldaps" ? (
            <>
              <Checkbox
                label="Also run a RootDSE base search"
                checked={ldapProbe}
                onChange={setLdapProbe}
              />
              {ldapProbe ? (
                <>
                  <Field label="Bind DN" hint="Leave empty for an anonymous bind.">
                    <input
                      type="text"
                      value={bindDn}
                      placeholder="cn=reader,dc=example,dc=com"
                      spellCheck={false}
                      onChange={(e) => setBindDn(e.target.value)}
                    />
                  </Field>
                  {bindDn ? (
                    <SecretField
                      label="Bind password"
                      value={bindPassword.value}
                      onChange={bindPassword.set}
                    />
                  ) : null}
                </>
              ) : null}
            </>
          ) : null}
          <div className="actions">
            <SubmitButton
              busy={op.busy}
              label="Verify endpoint"
              disabled={!host || (exportCerts && !exportDir)}
            />
          </div>
            {fullScan ? (
              <span className="hint">
                A full scan opens one connection per cipher suite and can take a minute.
              </span>
            ) : null}
          </form>
          <div className="wb-cli-box" style={{ marginTop: 16 }}>
            <div className="wb-cli-head">
              <span>{authenticated ? "TLS only · authenticated LDAP probe omitted" : "Equivalent CLI"}</span>
              {cliPreview && <CopyButton text={cliPreview} label="Copy CLI" />}
            </div>
            <code className="mono">{cliPreview || (unsupportedExport ? "No CLI preview for this export selection." : "Enter a valid host and port.")}</code>
          </div>
        </div>
      }
      second={
        <div className="wb-results-pane">
        {op.error ? (
          <Banner tone="danger" title="Could not verify endpoint">
            {op.error}
          </Banner>
        ) : null}

        {found ? (
          <>
            <Banner
              tone={VERDICT[found.result.assessment.risk.level].tone}
              title={VERDICT[found.result.assessment.risk.level].title}
            >
              {found.result.assessment.risk.reasons.length > 0 ? (
                <ul className="list">
                  {found.result.assessment.risk.reasons.map((reason) => (
                    <li key={reason}>{reason}</li>
                  ))}
                </ul>
              ) : null}
            </Banner>

            {found.result.validation ? (
              <Panel title="Validation">
                <ValidationChecks validation={found.result.validation} />
              </Panel>
            ) : null}

            <SecurityAssessment assessment={found.result.assessment} />

            {found.result.chain_sent_out_of_order ? (
              <Banner tone="warn" title="Server sent its chain out of order">
                The certificates below are shown in reconstructed path order. Strict clients that do
                not build paths themselves may reject this server.
              </Banner>
            ) : null}

            <Panel
              title="Connection"
              aside={<Badge tone="neutral">{found.result.cipher.protocol}</Badge>}
            >
              <dl className="kv">
                <dt>Endpoint</dt>
                <dd>
                  {found.host}:{found.port}
                </dd>
                <dt>Cipher</dt>
                <dd>{found.result.cipher.name}</dd>
                <dt>Strength</dt>
                <dd>{found.result.cipher.bits} bits</dd>
                <dt>Key exchange</dt>
                <dd>
                  {/* EPV-ADR-031: core's text; the fallbacks cover results recorded earlier. */}
                  {found.result.assessment.pq.negotiated_key_exchange ||
                    (found.result.key_exchange_group ?? "Unknown")}
                </dd>
              </dl>
            </Panel>

            {found.result.version_support.length > 0 ? (
              <Panel title="Protocol support">
                <div className="pill-grid">
                  {found.result.version_support.map((probe) => (
                    <span key={probe.label} className={`pill ${versionTone(probe)}`}>
                      {probe.label} {probe.supported ? "✓" : "✗"}
                    </span>
                  ))}
                </div>
                {found.result.version_support.some((p) => versionTone(p) === "legacy") ? (
                  <div className="hint" style={{ marginTop: 9, color: "var(--warn)" }}>
                    Deprecated protocol versions are enabled on this server.
                  </div>
                ) : null}
              </Panel>
            ) : null}

            {found.result.pq_group_probes.length > 0 ? (
              <Panel title="Post-Quantum Key Exchange">
                <div className="small muted" style={{ marginBottom: 5 }}>
                  PQ key exchange groups
                </div>
                <div className="pill-grid">
                  {found.result.pq_group_probes.map((probe) => (
                    <span key={probe.group} className={`pill ${probe.supported ? "on" : "off"}`}>
                      {probe.group} {probe.supported ? "✓" : "✗"}
                    </span>
                  ))}
                </div>
              </Panel>
            ) : null}

            {found.result.cipher_scan.length > 0 ? (
              <Panel title="Cipher scan">
                {found.result.cipher_scan.map((scan) => (
                  <div key={scan.protocol} style={{ marginBottom: 10 }}>
                    <div className="small muted" style={{ marginBottom: 5 }}>
                      {scan.protocol} — {scan.supported_ciphers.length} of {scan.tested_cipher_count}{" "}
                      tested suites accepted
                    </div>
                    <div className="pill-grid">
                      {scan.supported_ciphers.map((cipher) => (
                        <span key={cipher.name} className="pill">
                          {cipher.name}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </Panel>
            ) : null}

            <Panel
              title="Certificate chain"
              aside={<Badge tone="neutral">{found.result.cert_chain.length}</Badge>}
            >
              <CertChain chain={found.result.cert_chain} />
            </Panel>

            {found.ldapConfig ? (
              <Panel title="LDAP RootDSE" aside={<Badge tone="ok">{found.ldapConfig.authentication}</Badge>}>
                <dl className="kv">
                  {found.ldapConfig.attributes.map((attribute) => (
                    <div key={attribute.name} style={{ display: "contents" }}>
                      <dt>{attribute.name}</dt>
                      <dd>
                        <ul className="list">
                          {attribute.values.map((value) => (
                            <li key={value}>{value}</li>
                          ))}
                        </ul>
                      </dd>
                    </div>
                  ))}
                </dl>
              </Panel>
            ) : null}

            {found.ldapConfigError ? (
              <Banner tone="warn" title="RootDSE search failed">
                The TLS results above are still valid. {found.ldapConfigError}
              </Banner>
            ) : null}

            {found.exportedCerts.length > 0 ? (
              <Panel title="Exported certificates">
                <ul className="list">
                  {found.exportedCerts.map((path) => (
                    <li key={path}>{path}</li>
                  ))}
                </ul>
              </Panel>
            ) : null}

            {found.audit.comparison.changes.length > 0 ? (
              <Panel
                title="Changes since last check"
                aside={
                  found.audit.comparison.previous_timestamp_utc ? (
                    <span className="muted small mono">
                      {found.audit.comparison.previous_timestamp_utc}
                    </span>
                  ) : null
                }
              >
                <ul className="list">
                  {found.audit.comparison.changes.map((change) => (
                    <li key={change}>{change}</li>
                  ))}
                </ul>
              </Panel>
            ) : null}
          </>
        ) : null}

        {!op.error && !found ? (
          <Empty
            title="No endpoint checked"
            detail="Connects, reports the negotiated cipher and full certificate chain, and diffs the result against the last time you checked."
          />
        ) : null}
        </div>
      }
    />
  );
}
