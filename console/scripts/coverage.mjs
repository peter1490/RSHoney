/**
 * Writes `COVERAGE.md`: every operation of the contract, and the console page that calls it or
 * the reason no page does (docs/05 §5: nothing is console-only, and FR-41 the other way round).
 *
 * The pages are found in the code, not listed by hand: the TypeScript compiler follows each
 * route's page component through what it uses, down to the operation ids it calls. An id that
 * only asks whether the caller may act (`useOperationAccess`, `operation="…"`) is not a call.
 * Reasons are written below, and only for operations that no page reaches.
 *
 * `npm run coverage` writes the file; `src/app/coverage.test.ts` fails when an operation has
 * neither page nor reason, when a reason is stale, or when the file is out of date.
 */

import { readFileSync, readdirSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import prettier from 'prettier';
import ts from 'typescript';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SRC = join(ROOT, 'src');
export const CONTRACT_PATH = resolve(ROOT, '..', 'schemas', 'openapi.json');
export const COVERAGE_PATH = join(ROOT, 'COVERAGE.md');

/** Why an operation has no page. Kept to what a person does not need the console for. */
export const REASONS = {
  pullDesiredState: 'Called by farm nodes and sensors with their node credential, not by people.',
  pullKillSwitches: 'Called by farm nodes and sensors with their node credential, not by people.',
  reportTokenTrips:
    'Called by the SIEM to report honeytokens seen in production logs; the trips are on the Honeytokens pages.',
  ...Object.fromEntries(
    ['pullNodeCatalogue', 'pullNodeObject', 'reportNodeContent'].map((id) => [
      id,
      'Called by farm nodes with their node credential, not by people. What a node reports is on the fleet Health page.',
    ]),
  ),
  ...Object.fromEntries(
    [
      'waitingLabJobs',
      'claimLabJob',
      'renewLabJob',
      'readLabJobInput',
      'uploadLabJobArtifact',
      'reportLabJob',
      'publishLabCorpora',
    ].map((id) => [
      id,
      'Called by a lab worker (`rsh-lab serve`) with its worker key, not by people. Jobs, workers and probe sets are on the Profile studio pages.',
    ]),
  ),
  getFeedList:
    'Read by the firewall or proxy that holds a feed key. The feed page creates and revokes those keys and shows the entries.',
  getOpenApi: 'The contract itself, for programs; this console is generated from it.',
  getHealth: 'Liveness probe for the platform that runs the server.',
  getReadiness: 'Readiness probe for the platform that runs the server.',
  getMetrics: 'Prometheus scrape; read in the monitoring system.',
  assistGetActor:
    'Compact, audited reads for the SOC assistants (docs/05 §5, MCP). A person reads actors on the Actors pages.',
  assistLookupAddress:
    'Compact, audited reads for the SOC assistants (docs/05 §5, MCP). A person searches sessions by `source.ip` and reads Actors.',
  assistExploitActivity:
    'Compact, audited reads for the SOC assistants (docs/05 §5, MCP). A person reads it on the Exploits pages.',
  assistSearchSessions:
    'Compact, audited reads for the SOC assistants (docs/05 §5, MCP). A person uses the session search.',
  ...Object.fromEntries(
    [
      'getTaxiiDiscovery',
      'getTaxiiApiRoot',
      'listTaxiiCollections',
      'getTaxiiCollection',
      'getTaxiiManifest',
      'getTaxiiObjects',
      'getTaxiiObject',
      'addTaxiiObjects',
      'getTaxiiStatus',
    ].map((id) => [
      id,
      'TAXII 2.1, spoken by CTI platforms. Feeds are managed on the Sharing pages.',
    ]),
  ),
};

/** The id appears in these places to ask what the caller may do, not to call the operation. */
const ASKS = new Set([
  'useOperationAccess',
  'useNotConfigured',
  'useListFields',
  'useReportFields',
  'decideOperation',
  'decideAccess',
  'apiQueryKey',
  'isSecretOperation',
]);
const ASKING_PROPS = new Set([
  'operation',
  'operationId',
  'createOperation',
  'deleteOperation',
  'operation_id',
]);

export function operations(contractPath = CONTRACT_PATH) {
  const contract = JSON.parse(readFileSync(contractPath, 'utf8'));
  const found = [];
  for (const [path, item] of Object.entries(contract.paths)) {
    for (const [method, op] of Object.entries(item)) {
      if (!op || typeof op !== 'object' || !op.operationId) continue;
      found.push({
        id: op.operationId,
        method: method.toUpperCase(),
        path,
        tag: op.tags?.[0] ?? 'other',
      });
    }
  }
  return found.sort((a, b) => a.tag.localeCompare(b.tag) || a.id.localeCompare(b.id));
}

function sourceFiles(dir = SRC) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const path = join(dir, e.name);
    if (e.isDirectory()) {
      // Tests, fixtures and the mock server are not the console.
      return e.name === 'generated' || e.name === 'mock' || e.name === 'test'
        ? []
        : sourceFiles(path);
    }
    if (!/\.tsx?$/.test(e.name) || /\.test\.|mock/i.test(e.name)) return [];
    return [path];
  });
}

/** Whether the literal is only a question about the operation, or a type. */
function isAsking(node) {
  const parent = node.parent;
  if (ts.isLiteralTypeNode(parent)) return true;
  if (ts.isJsxAttribute(parent)) return ASKING_PROPS.has(parent.name.getText());
  if (ts.isPropertyAssignment(parent) && parent.initializer === node)
    return ASKING_PROPS.has(parent.name.getText());
  if (ts.isCallExpression(parent)) {
    const callee = parent.expression;
    const name = ts.isPropertyAccessExpression(callee) ? callee.name.text : callee.getText();
    return ASKS.has(name);
  }
  return false;
}

/** Top-level declarations of the console, each with the ids it calls and what it uses. */
function declarations(ids) {
  const config = ts.readConfigFile(join(ROOT, 'tsconfig.app.json'), ts.sys.readFile);
  const parsed = ts.parseJsonConfigFileContent(config.config, ts.sys, ROOT);
  const files = sourceFiles();
  const program = ts.createProgram(files, {
    ...parsed.options,
    noLib: true,
    types: [],
  });
  const checker = program.getTypeChecker();
  const ours = new Set(files.map((f) => resolve(f)));
  const decls = new Map();
  const keys = new Map();

  const collect = (file) => {
    const source = program.getSourceFile(file);
    if (!source) return;
    for (const statement of source.statements) {
      const named = ts.isVariableStatement(statement)
        ? statement.declarationList.declarations.map((d) => [d.name.getText(), d])
        : (ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement)) &&
            statement.name
          ? [[statement.name.text, statement]]
          : [];
      for (const [name, node] of named) {
        const key = `${relative(ROOT, file).split(sep).join('/')}#${name}`;
        keys.set(node, key);
        decls.set(key, { node, calls: new Set(), uses: new Set() });
      }
    }
  };
  files.forEach((f) => collect(resolve(f)));

  /** The key of the top-level declaration an identifier names, if it is one of ours. */
  const target = (identifier) => {
    let symbol = ts.isShorthandPropertyAssignment(identifier.parent)
      ? checker.getShorthandAssignmentValueSymbol(identifier.parent)
      : checker.getSymbolAtLocation(identifier);
    if (!symbol) return null;
    if (symbol.flags & ts.SymbolFlags.Alias) symbol = checker.getAliasedSymbol(symbol);
    for (let node = symbol.declarations?.[0]; node; node = node.parent) {
      const key = keys.get(node);
      if (key) return ours.has(resolve(node.getSourceFile().fileName)) ? key : null;
    }
    return null;
  };

  for (const [key, decl] of decls) {
    const infrastructure = key.startsWith('src/api/');
    const walk = (node) => {
      if (ts.isStringLiteralLike(node) && !infrastructure && ids.has(node.text) && !isAsking(node))
        decl.calls.add(node.text);
      else if (ts.isIdentifier(node)) {
        const used = target(node);
        if (used && used !== key) decl.uses.add(used);
      }
      ts.forEachChild(node, walk);
    };
    walk(decl.node);
  }
  return decls;
}

/** `paths.ts` names → their literal values. */
function modulePaths() {
  const source = readFileSync(join(SRC, 'app/paths.ts'), 'utf8');
  return new Map([...source.matchAll(/^ {2}(\w+): '([^']*)',$/gm)].map((m) => [m[1], m[2]]));
}

/** Every route of the console: its address and the component that renders it. */
function routes() {
  const paths = modulePaths();
  const registry = readFileSync(join(SRC, 'modules/registry.ts'), 'utf8');
  const bases = new Map(
    [...registry.matchAll(/id: '(\w+)',[\s\S]*?path: paths\.(\w+),/g)].map((m) => [
      m[1],
      paths.get(m[2]),
    ]),
  );
  const found = [
    {
      path: 'every page (the application shell)',
      key: 'src/app/shell/AppShell.tsx#AppShell',
    },
    { path: 'every page (session and sign-in)', key: 'src/app/AppProviders.tsx#AppProviders' },
    { path: 'every page (start-up)', key: 'src/app/runtime.ts#createRuntime' },
    { path: '/sign-in', key: 'src/app/pages/SignInPage.tsx#SignInPage' },
  ];
  for (const [module, base] of bases) {
    const text = readFileSync(join(SRC, 'modules', module, 'routes.tsx'), 'utf8');
    const source = ts.createSourceFile('routes.tsx', text, ts.ScriptTarget.Latest, true);
    const walk = (node) => {
      if (ts.isObjectLiteralExpression(node)) {
        const prop = (name) =>
          node.properties.find((p) => p.name && p.name.getText() === name)?.initializer;
        const lazy = prop('lazy');
        if (lazy) {
          const at = prop('path');
          const suffix = at && ts.isStringLiteralLike(at) ? `/${at.text}` : '';
          const use = /import\('\.\/([\w.]+)'\)\)\.(\w+)/.exec(lazy.getText());
          if (!base || !use) throw new Error(`route of ${module} not understood`);
          const file = ['.tsx', '.ts']
            .map((ext) => `src/modules/${module}/${use[1]}${ext}`)
            .find((f) => existsSync(join(ROOT, f)));
          found.push({ path: `${base}${suffix}`, key: `${file}#${use[2]}` });
        }
      }
      ts.forEachChild(node, walk);
    };
    walk(source);
  }
  return found;
}

/** Operation id → the routes that reach a call of it. */
export function pagesByOperation(ids) {
  const decls = declarations(ids);
  const pages = new Map();
  for (const route of routes()) {
    if (!decls.has(route.key)) throw new Error(`no component ${route.key} for ${route.path}`);
    const seen = new Set();
    const queue = [route.key];
    while (queue.length > 0) {
      const key = queue.pop();
      if (seen.has(key)) continue;
      seen.add(key);
      const decl = decls.get(key);
      if (!decl) continue;
      for (const id of decl.calls) {
        const list = pages.get(id) ?? new Set();
        list.add(route.path);
        pages.set(id, list);
      }
      queue.push(...decl.uses);
    }
  }
  return pages;
}

const SHOWN = 4;
function pageCell(paths) {
  const all = [...paths].sort();
  const first = all.slice(0, SHOWN).map((p) => (p.startsWith('/') ? `\`${p}\`` : p));
  return all.length > SHOWN
    ? `${first.join(', ')} and ${all.length - SHOWN} more`
    : first.join(', ');
}

/** The report, its problems, and the Markdown of `COVERAGE.md`. */
export async function coverage({ contractPath = CONTRACT_PATH } = {}) {
  const ops = operations(contractPath);
  const ids = new Set(ops.map((o) => o.id));
  const pages = pagesByOperation(ids);
  const missing = ops.filter((o) => !pages.has(o.id) && !REASONS[o.id]).map((o) => o.id);
  const stale = Object.keys(REASONS).filter((id) => !ids.has(id) || pages.has(id));
  const reached = ops.filter((o) => pages.has(o.id)).length;

  const lines = [
    '# Coverage of the API by the console',
    '',
    'Generated by `npm run coverage` (`scripts/coverage.mjs`) from `../schemas/openapi.json`. Do not',
    'edit it: `src/app/coverage.test.ts` fails when it is out of date or an operation has neither a',
    'page nor a reason.',
    '',
    '“Page” means the route’s component, followed through everything it uses, calls the operation',
    '(found with the TypeScript compiler; an id used only to gate a button does not count). It does',
    'not say that every role may use it there: the API decides, and the page says why when it cannot.',
    'A call inside a shared hook counts for every page that uses the hook.',
    '',
    `${ops.length} operations: ${reached} reached from a page, ${ops.length - reached} without one.`,
  ];
  let tag = null;
  for (const op of ops) {
    if (op.tag !== tag) {
      tag = op.tag;
      lines.push('', `## ${tag}`, '', '| Operation | Request | Page |', '| --- | --- | --- |');
    }
    const where = pages.has(op.id)
      ? pageCell(pages.get(op.id))
      : REASONS[op.id]
        ? `None: ${REASONS[op.id]}`
        : '**Missing**';
    const request = `${op.method} ${op.path}`.replace(/\|/g, '\\|');
    lines.push(`| \`${op.id}\` | \`${request}\` | ${where} |`);
  }
  const config = (await prettier.resolveConfig(COVERAGE_PATH)) ?? {};
  const markdown = await prettier.format(`${lines.join('\n')}\n`, {
    ...config,
    parser: 'markdown',
  });
  return { markdown, missing, stale, reached, total: ops.length, pages };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = await coverage();
  writeFileSync(COVERAGE_PATH, result.markdown);
  console.log(`${result.total} operations, ${result.reached} reached from a page`);
  if (result.missing.length > 0) console.log(`missing: ${result.missing.join(' ')}`);
  if (result.stale.length > 0) console.log(`stale reasons: ${result.stale.join(' ')}`);
  process.exitCode = result.missing.length > 0 || result.stale.length > 0 ? 1 : 0;
}
