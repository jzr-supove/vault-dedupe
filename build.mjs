// Writes vault-dedupe.html: one file whose CSP only allows the exact script and style inlined below.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const read = (name) => readFileSync(new URL(`src/${name}`, import.meta.url), "utf8").replace(/\r\n/g, "\n");
const hash = (text) => `'sha256-${createHash("sha256").update(text).digest("base64")}'`;

const core = read("core.js").replace(/^export /gm, "");
const app = read("app.js").replace(/^import [\s\S]*? from "\.\/core\.js";\n/, "");
const script = `\n${core}\n${app}`;
const style = `\n${read("style.css")}`;
if (/^\s*(import|export)\b/m.test(script)) throw new Error("An import or export is left in the script.");
if (/<\/(script|style)|<!--/i.test(script + style)) throw new Error("The code would end its own tag early.");

const csp = ["default-src 'none'", `script-src ${hash(script)}`, `style-src ${hash(style)}`, "connect-src 'none'", "base-uri 'none'", "form-action 'none'"].join("; ");
const page = read("page.html")
  .replace("{{CSP}}", () => csp)
  .replace("{{STYLE}}", () => style)
  .replace("{{SCRIPT}}", () => script);
writeFileSync(new URL("vault-dedupe.html", import.meta.url), page);
console.log(`vault-dedupe.html: ${(page.length / 1024).toFixed(0)} KB`);
