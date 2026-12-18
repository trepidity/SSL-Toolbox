import { Badge, CopyButton } from "../components";
import type { CsrDefaults } from "../lib/types";
import type { RecipeOpTab, WorkbenchNavTarget } from "../lib/workbenchNav";
import { CreatePfxView, LegacyPfxView } from "./Bundle";
import {
  ConfigFromExistingView,
  CreateKeyView,
  GenerateCsrView,
  NewConfigView,
} from "./Generate";

interface RecipeCardSpec {
  id: string;
  tag: string;
  title: string;
  description: string;
  steps: { label: string; target: WorkbenchNavTarget }[];
  cli: string;
}

const RECIPES: RecipeCardSpec[] = [
  {
    id: "new-web-tls",
    tag: "End-to-End",
    title: "Issue a New TLS Keyset",
    description:
      "Write an OpenSSL .cnf from ~/.ssl-toolbox/config.json defaults, generate an encrypted RSA-2048 key and CSR, then submit to Sectigo.",
    steps: [
      { label: "1. New OpenSSL config (.cnf)", target: { route: "recipes", recipeTab: "newconfig" } },
      { label: "2. Create key & CSR", target: { route: "recipes", recipeTab: "csr" } },
      { label: "3. Submit CSR to CA", target: { route: "ca", caTab: "submit" } },
    ],
    cli: "ssl-toolbox new-config --out svc.cnf && ssl-toolbox generate --conf svc.cnf --key svc.key --csr svc.csr",
  },
  {
    id: "renew-from-cert",
    tag: "Renewal",
    title: "Renew Certificate from Existing Cert or Live Host",
    description:
      "Probe a live endpoint (exporting its leaf PEM) or open an existing cert/CSR to extract subject + SANs into a fresh .cnf, then generate a new CSR.",
    steps: [
      { label: "1. Verify & export live chain", target: { route: "verify", verifyProtocol: "https" } },
      { label: "2. Config from cert / CSR", target: { route: "recipes", recipeTab: "configfrom" } },
      { label: "3. Generate new key & CSR", target: { route: "recipes", recipeTab: "csr" } },
    ],
    cli: "ssl-toolbox config --input live.pem --out renew.cnf && ssl-toolbox generate --conf renew.cnf --key renew.key --csr renew.csr",
  },
  {
    id: "collect-and-pfx",
    tag: "Packaging",
    title: "Collect Signed Certificate & Build PKCS#12 (.pfx)",
    description:
      "Retrieve the signed certificate chain by Sectigo request ID, inspect it, and bundle key + cert + chain into an encrypted .pfx.",
    steps: [
      { label: "1. Collect signed cert", target: { route: "ca", caTab: "collect" } },
      { label: "2. Inspect certificate", target: { route: "inspect", inspectTab: "cert" } },
      { label: "3. Build PFX bundle", target: { route: "recipes", recipeTab: "pfx" } },
    ],
    cli: "ssl-toolbox ca collect --id REQUEST_ID --format chain --out svc.crt && ssl-toolbox pfx --key svc.key --cert svc.crt --out svc.pfx",
  },
  {
    id: "legacy-pfx",
    tag: "Compatibility",
    title: "Re-encrypt PFX for Legacy Appliances (TripleDES-SHA1)",
    description:
      "Convert an OpenSSL 3 AES-256 PKCS#12 bundle to TripleDES-SHA1 for legacy Windows Server, IIS, Java keystores, or SQL Server.",
    steps: [
      { label: "1. Inspect existing PFX", target: { route: "inspect", inspectTab: "pfx" } },
      { label: "2. Convert to legacy PFX", target: { route: "recipes", recipeTab: "legacy" } },
    ],
    cli: "ssl-toolbox pfx-legacy --input modern.pfx --out legacy.pfx",
  },
];

const TABS: [RecipeOpTab, string][] = [
  ["recipes", "Guided Recipes"],
  ["newconfig", "New Config"],
  ["configfrom", "Config from Cert"],
  ["key", "Private Key"],
  ["csr", "Generate CSR"],
  ["pfx", "Build PFX"],
  ["legacy", "Legacy PFX"],
];

export function RecipesWorkbench({
  activeTab,
  onTabChange,
  defaults,
  prefill,
  onNavigate,
  onMutated,
}: {
  activeTab: RecipeOpTab;
  onTabChange: (tab: RecipeOpTab) => void;
  defaults: CsrDefaults;
  prefill: WorkbenchNavTarget | null;
  onNavigate: (target: WorkbenchNavTarget) => void;
  onMutated: () => void;
}) {
  return (
    <div className="wb-single">
      <div className="wb-title-rail">
        <span className="wb-title-text">Recipes &amp; Commands</span>
        <span className="mono muted">CLI-parity operations via ssl-toolbox-ops</span>
      </div>

      <div className="wb-subtabs" role="tablist" aria-label="Recipes and primitive commands">
        {TABS.map(([id, label]) => (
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
        {activeTab === "recipes" ? (
          <div className="wb-recipe-grid">
            {RECIPES.map((recipe) => (
              <section key={recipe.id} className="wb-recipe-card">
                <div className="wb-recipe-head">
                  <strong>{recipe.title}</strong>
                  <Badge tone="neutral">{recipe.tag}</Badge>
                </div>
                <p className="small muted" style={{ margin: "6px 0 10px" }}>
                  {recipe.description}
                </p>
                <div className="wb-pipeline" style={{ marginBottom: 10 }}>
                  {recipe.steps.map((step) => (
                    <div key={step.label} className="wb-pipe-row">
                      <span className="wb-pipe-name">{step.label}</span>
                      <button
                        type="button"
                        className="wb-link-btn"
                        onClick={() => onNavigate(step.target)}
                      >
                        Open →
                      </button>
                    </div>
                  ))}
                </div>
                <div className="wb-cli-box">
                  <div className="wb-cli-head">
                    <span>CLI example</span>
                    <CopyButton text={recipe.cli} label="Copy CLI" />
                  </div>
                  <code className="mono">{recipe.cli}</code>
                </div>
              </section>
            ))}
          </div>
        ) : null}

        {activeTab === "newconfig" ? (
          <NewConfigView
            key={`${prefill?.commonName ?? ""}-${prefill?.outPath ?? ""}`}
            defaults={defaults}
            initialCommonName={prefill?.commonName ?? ""}
            initialOut={prefill?.outPath ?? ""}
            onDone={onMutated}
          />
        ) : null}

        {activeTab === "configfrom" ? (
          <ConfigFromExistingView
            key={`${prefill?.certPath ?? ""}-${prefill?.outPath ?? ""}`}
            initialInput={prefill?.certPath ?? prefill?.csrPath ?? ""}
            initialOut={prefill?.outPath ?? ""}
            onDone={onMutated}
          />
        ) : null}

        {activeTab === "key" ? (
          <CreateKeyView
            key={prefill?.outPath ?? "key"}
            initialOut={prefill?.outPath ?? ""}
            onDone={onMutated}
          />
        ) : null}

        {activeTab === "csr" ? (
          <GenerateCsrView
            key={`${prefill?.configPath ?? ""}-${prefill?.keyPath ?? ""}-${prefill?.csrPath ?? ""}`}
            initialConf={prefill?.configPath ?? ""}
            initialKey={prefill?.keyPath ?? ""}
            initialCsr={prefill?.csrPath ?? ""}
            onDone={onMutated}
          />
        ) : null}

        {activeTab === "pfx" ? (
          <CreatePfxView
            key={`${prefill?.keyPath ?? ""}-${prefill?.certPath ?? ""}-${prefill?.outPath ?? ""}`}
            initialKey={prefill?.keyPath ?? ""}
            initialCert={prefill?.certPath ?? ""}
            initialChain={prefill?.chainPath ?? ""}
            initialOut={prefill?.outPath ?? ""}
            onDone={onMutated}
          />
        ) : null}

        {activeTab === "legacy" ? (
          <LegacyPfxView
            key={prefill?.pfxPath ?? "legacy"}
            initialInput={prefill?.pfxPath ?? ""}
            initialOut={prefill?.outPath ?? ""}
            onDone={onMutated}
          />
        ) : null}
      </div>
    </div>
  );
}
