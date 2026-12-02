import { readFile, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const sourcePath = path.join(root, "inventory/denue-api.source.json");
const inventoryPath = path.join(root, "inventory/denue-api.json");
const reportPath = path.join(root, "docs/API-COVERAGE.md");

function renderReport(inventory) {
  const rows = inventory.operations.map((operation) =>
    `| ${operation.operationId} | ${operation.method} | \`${operation.path}\` | \`${operation.tool}\` | ${operation.classification} | ${operation.status} |`
  );
  return [
    "# DENUE API coverage",
    "",
    `Source: [${inventory.source.title}](${inventory.source.officialUrl})`,
    `Snapshot: [\`${inventory.source.snapshotPath}\`](../${inventory.source.snapshotPath}) (retrieved ${inventory.source.retrievedDate})`,
    "",
    inventory.source.notes,
    "",
    `Required callable operations covered: ${inventory.operations.filter((item) => item.status === "implemented").length}/${inventory.operations.length}.`,
    "",
    "| Operation | Method | Normalized path | MCP tool | Classification | Status |",
    "| --- | --- | --- | --- | --- | --- |",
    ...rows,
    "",
    "All documented callable operations are read-only GET queries. The source documents no write/mutation API. DENUE API tokens are appended to upstream path segments as required by the source, stored only in Vault, and never included in MCP responses or diagnostics.",
    "",
    "The source snapshot does not publish an OpenAPI schema or complete error catalog. Response descriptions above therefore distinguish documented examples from unspecified schema details; no undocumented endpoint or response field is inferred.",
    ""
  ].join("\n");
}

function validate(inventory) {
  const errors = [];
  const tools = new Set();
  const routes = new Set();
  for (const operation of inventory.operations ?? []) {
    const route = `${operation.method} ${operation.path}`;
    if (routes.has(route)) errors.push(`Duplicate operation: ${route}`);
    routes.add(route);
    if (!/^[a-z][a-z0-9_]*$/.test(operation.tool)) errors.push(`Invalid tool name: ${operation.tool}`);
    if (tools.has(operation.tool)) errors.push(`Duplicate tool mapping: ${operation.tool}`);
    tools.add(operation.tool);
    if (operation.status !== "implemented" && !inventory.exclusions?.includes(operation.operationId)) {
      errors.push(`Uncovered required operation: ${operation.operationId}`);
    }
    if (!operation.test) errors.push(`Missing test mapping: ${operation.operationId}`);
  }
  if (errors.length) throw new Error(errors.join("\n"));
}

const mode = process.argv[2] ?? "check";
const source = JSON.parse(await readFile(sourcePath, "utf8"));
validate(source);
const expectedInventory = `${JSON.stringify(source, null, 2)}\n`;
const expectedReport = renderReport(source);

if (mode === "generate") {
  await writeFile(inventoryPath, expectedInventory);
  await writeFile(reportPath, expectedReport);
  console.log(`Generated ${path.relative(root, inventoryPath)} and ${path.relative(root, reportPath)}`);
} else if (mode === "check") {
  const [inventory, report] = await Promise.all([
    readFile(inventoryPath, "utf8").catch(() => ""),
    readFile(reportPath, "utf8").catch(() => "")
  ]);
  if (inventory !== expectedInventory || report !== expectedReport) {
    console.error("DENUE API inventory is stale. Run npm run inventory:generate and commit both outputs.");
    process.exitCode = 1;
  } else {
    console.log(`DENUE inventory valid: ${source.operations.length}/${source.operations.length} operations mapped.`);
  }
} else {
  throw new Error("Usage: node scripts/denue-inventory.js <generate|check>");
}
