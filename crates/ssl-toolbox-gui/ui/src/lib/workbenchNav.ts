import type { EndpointProtocol } from "./types";

export type WorkbenchRoute =
  | "keysets"
  | "configs"
  | "ca"
  | "recipes"
  | "verify"
  | "inspect"
  | "audit"
  | "settings";

export type CaTab = "orders" | "search" | "submit" | "collect";
export type RecipeOpTab = "recipes" | "key" | "csr" | "newconfig" | "configfrom" | "pfx" | "legacy";
export type InspectTab = "cert" | "csr" | "pfx" | "identify" | "convert";

export interface WorkbenchNavTarget {
  route: WorkbenchRoute;
  caTab?: CaTab;
  recipeTab?: RecipeOpTab;
  verifyProtocol?: EndpointProtocol;
  inspectTab?: InspectTab;
  keysetId?: string;
  configPath?: string;
  keyPath?: string;
  csrPath?: string;
  certPath?: string;
  chainPath?: string;
  pfxPath?: string;
  outPath?: string;
  requestId?: string;
  host?: string;
  port?: number;
  commonName?: string;
}

export function shellQuote(value: string): string {
  if (/^[A-Za-z0-9_./:-]+$/.test(value)) return value;
  if (/^Win/i.test(navigator.platform)) return `'${value.replace(/['‘’‚‛]/g, "$&$&")}'`;
  return `'${value.replace(/'/g, `'"'"'`)}'`;
}

export function certificateDestination(csrPath: string): string {
  return csrPath ? `${csrPath.replace(/(?:\.csr(?:\.pem)?|\.pem)$/i, "")}.crt` : "";
}

export function verifyCommand(protocol: EndpointProtocol, host: string, port: number): string {
  const subcommand = protocol === "sqlServer" ? "verify-sql-server" : `verify-${protocol}`;
  return `ssl-toolbox ${subcommand} --host ${shellQuote(host)} --port ${port}`;
}
