// Reachability analysis orchestration.
import { closeSync, existsSync, openSync, readFileSync, readSync, readdirSync, realpathSync, statSync } from "node:fs";
import path from "node:path";

import { buildGraph, isSkippedTestFile } from "./graph/builder.js";
import { findPathTo } from "./graph/traversal.js";
import type { CallGraph } from "./graph/types.js";
import { languageOf, parseFile } from "./parser/index.js";
import { decodeEscapes } from "./parser/javascript.js";
import { resolveFileCandidate, resolveImport } from "./parser/resolver.js";
import { logger } from "./utils/logger.js";
import { clearCache, createCacheKey, getCached, getCachedRegardlessOfTtl, setCache } from "./vuln/cache.js";
import { fetchVulns, queryBatch } from "./vuln/osv.js";
import { extractVulnSymbols } from "./vuln/symbols.js";
import type { Advisory, InstalledPackage, ReachabilityResult, UnknownReason } from "./vuln/types.js";
import { addInstalledPackage, excludedPackages, packagesUsedByDependencies, parsePackageLock } from "./utils/packagelock.js";
import { OsvApiError, ReachableError } from "./utils/errors.js";

export interface AnalyzeOptions {
  cwd: string;
  entry?: string[];
  ignore?: string[];
  dryRun?: boolean;
  noCache?: boolean;
  cacheDir?: string;
  cacheTtlHours?: number;
}

export interface AnalyzeResult {
  results: ReachabilityResult[];
  /** name@version of each package OSV could not be asked about: the lookup failed (any advisories shown for it come
   * from an expired cache entry), or, on a dry run, it has no unexpired cache entry. */
  unchecked: string[];
}

// The files a package.json field names: for dist/ output its source (src/x.ts or x.ts), which also exists before a
// build, else the file itself. One that does not exist is skipped with a warning.
function entryFiles(target: string, packageDir: string): string[] {
  const file = resolveFileCandidate(path.resolve(packageDir, target));
  const relativeCandidate = path.relative(packageDir, file ?? path.resolve(packageDir, target));
  const relativeWithoutExtension = relativeCandidate.replace(/^dist[\\/]/, "").replace(/\.[^.]+$/, "");
  const sourceCandidates =
    relativeCandidate.split(path.sep)[0] === "dist"
      ? [path.join(packageDir, "src", relativeWithoutExtension), path.join(packageDir, relativeWithoutExtension)]
          .map((entryCandidate) => resolveFileCandidate(entryCandidate))
          .filter((entryCandidate): entryCandidate is string => Boolean(entryCandidate))
      : [];

  if (sourceCandidates.length > 0) {
    return sourceCandidates;
  }

  if (!file) {
    logger.warn({ file: target, packageDir }, "Skipping an entry point package.json names that does not exist");
  }

  return file ? [file] : [];
}

// A file or folder that cannot be read (a dangling symlink, no permission) is skipped with a warning, once per path
// within a run, never fatal.
function readable<T>(file: string, read: () => T, warned: Set<string>): T | null {
  try {
    return read();
  } catch (error) {
    if (!warned.has(file)) {
      warned.add(file);
      logger.warn({ file, error: error instanceof Error ? error.message : String(error) }, "Skipping a file that cannot be read");
    }
    return null;
  }
}

function packageJsonAt(directory: string, warned: Set<string>): Record<string, unknown> | null {
  const packageJsonPath = path.join(directory, "package.json");
  const text = existsSync(packageJsonPath) ? readable(packageJsonPath, () => readFileSync(packageJsonPath, "utf8"), warned) : null;
  return text === null ? null : (JSON.parse(text) as Record<string, unknown>);
}

function workspaceDirectories(cwd: string, warned: Set<string>): string[] {
  const packageJson = packageJsonAt(cwd, warned);
  const workspaces = packageJson?.workspaces;
  if (!Array.isArray(workspaces)) {
    return [];
  }

  const directories: string[] = [];
  for (const pattern of workspaces.filter((value): value is string => typeof value === "string")) {
    if (pattern.endsWith("/*")) {
      const baseDir = path.join(cwd, pattern.slice(0, -2));
      if (!existsSync(baseDir)) {
        continue;
      }

      for (const entry of readable(baseDir, () => readdirSync(baseDir), warned) ?? []) {
        const fullPath = path.join(baseDir, entry);
        if (readable(fullPath, () => statSync(fullPath), warned)?.isDirectory() && existsSync(path.join(fullPath, "package.json"))) {
          directories.push(fullPath);
        }
      }
      continue;
    }

    const fullPath = path.join(cwd, pattern);
    if (existsSync(path.join(fullPath, "package.json"))) {
      directories.push(fullPath);
    }
  }

  return directories;
}

function hasPackageLock(directory: string): boolean {
  return existsSync(path.join(directory, "package-lock.json")) || existsSync(path.join(directory, "node_modules", ".package-lock.json"));
}

function collectInstalledPackages(cwd: string, warned: Set<string>): { installedPackages: InstalledPackage[]; usedByDependencies: Set<string> } {
  const installedPackages = new Map<string, InstalledPackage>();
  const usedByDependencies = new Set<string>();
  let foundLockfile = false;

  for (const packageDir of [cwd, ...workspaceDirectories(cwd, warned)]) {
    if (!hasPackageLock(packageDir)) {
      continue;
    }

    foundLockfile = true;

    for (const installedPackage of parsePackageLock(packageDir)) {
      addInstalledPackage(installedPackages, installedPackage);
    }

    for (const name of packagesUsedByDependencies(packageDir)) {
      usedByDependencies.add(name);
    }
  }

  if (!foundLockfile) {
    throw new ReachableError("E001", "Run npm install first, or specify --cwd");
  }

  return { installedPackages: [...installedPackages.values()], usedByDependencies };
}

function entryCandidatesForPackage(packageDir: string, warned: Set<string>): string[] {
  const packageJson = packageJsonAt(packageDir, warned);
  if (!packageJson) {
    return [];
  }

  const candidates: string[] = [];
  const main = packageJson.main;
  if (typeof main === "string") {
    candidates.push(...entryFiles(main, packageDir));
  }

  // "exports" is a target, conditions, or subpaths whose "." is the package itself. Every condition's target counts
  // (require, import, node, default): any of them may run. Type declarations do not.
  const exportsField = packageJson.exports;
  const subpaths = exportsField && typeof exportsField === "object" && Object.keys(exportsField).some((key) => key.startsWith(".")) ? (exportsField as Record<string, unknown>) : null;
  const rootExport = subpaths ? subpaths["."] ?? subpaths["./index"] : exportsField;
  for (const target of stringLeaves(rootExport).filter((leaf) => !/\.d\.[cm]?ts$/.test(leaf))) {
    candidates.push(...entryFiles(target, packageDir));
  }

  const binField = packageJson.bin;
  const bins = typeof binField === "string" ? [binField] : binField && typeof binField === "object" ? Object.values(binField) : [];
  for (const bin of bins) {
    if (typeof bin === "string") {
      candidates.push(...entryFiles(bin, packageDir));
    }
  }

  for (const fallback of ["src/index.ts", "index.ts", "app.ts"]) {
    const resolvedFallback = resolveFileCandidate(path.resolve(packageDir, fallback));
    if (resolvedFallback) {
      candidates.push(resolvedFallback);
    }
  }

  return [...new Set(candidates)];
}

// An entry point the graph cannot start from leaves every verdict UNREACHABLE, so a given entry must exist (and
// buildGraph fails on one it cannot parse), and a detected one that is missing or not code is dropped with a warning.
export function detectEntryPoints(cwd: string, explicitEntries?: string[]): string[] {
  return detectEntryPointsWithWarned(cwd, explicitEntries, new Set<string>());
}

function detectEntryPointsWithWarned(cwd: string, explicitEntries: string[] | undefined, warned: Set<string>): string[] {
  if (explicitEntries && explicitEntries.length > 0) {
    return explicitEntries.map((entry) => {
      const file = resolveFileCandidate(path.resolve(cwd, entry));
      if (!file) {
        throw new ReachableError("E002", `Entry point not found: ${entry}`);
      }

      return file;
    });
  }

  const packageDirs = [cwd, ...workspaceDirectories(cwd, warned)];
  const entryPoints = packageDirs
    .flatMap((packageDir) => entryCandidatesForPackage(packageDir, warned))
    .filter((file) => {
      if (languageOf(file)) {
        return true;
      }

      logger.warn({ file }, "Skipping an entry point that is not JavaScript or TypeScript");
      return false;
    });

  if (entryPoints.length === 0) {
    logger.warn({ cwd }, "No entry point detected");
    throw new ReachableError("E002", "Specify an entry point with --entry src/index.ts");
  }

  return [...new Set(entryPoints)];
}

// Files whose names match `pattern`, except in node_modules, coverage, .git, .reachable-cache and `skip` (folder names,
// or absolute paths).
export function collectSourceFiles(cwd: string, pattern = /\.[cm]?[jt]sx?$/, skip = ["dist"]): string[] {
  return collectSourceFilesWithWarned(cwd, pattern, skip, new Set<string>());
}

function collectSourceFilesWithWarned(cwd: string, pattern: RegExp, skip: string[], warned: Set<string>): string[] {
  const sourceFiles: string[] = [];
  const ignoredDirectories = new Set(["node_modules", "coverage", ".git", ".reachable-cache", ...skip]);

  function walk(directory: string): void {
    for (const entry of readable(directory, () => readdirSync(directory), warned) ?? []) {
      const fullPath = path.join(directory, entry);
      if (ignoredDirectories.has(entry) || ignoredDirectories.has(fullPath)) {
        continue;
      }

      const stats = readable(fullPath, () => statSync(fullPath), warned);
      if (stats?.isDirectory()) {
        walk(fullPath);
        continue;
      }

      // Regular files only: reading a named pipe would block.
      if (stats?.isFile() && pattern.test(entry)) {
        sourceFiles.push(fullPath);
      }
    }
  }

  walk(cwd);
  return sourceFiles;
}

function cacheSettings(options: AnalyzeOptions): { cacheDir: string; ttlHours: number } {
  return {
    cacheDir: process.env.REACHABLE_CACHE_DIR ?? path.resolve(options.cwd, options.cacheDir ?? ".reachable-cache"),
    ttlHours: options.cacheTtlHours ?? 24,
  };
}

type Lookup = {
  advisories: Advisory[];
  degraded: Set<string>;
  /** OSV could not say what affects the package now: an advisory is missing, or comes from an expired cache entry,
   * which cannot hold advisories published since, nor later changes to a record. */
  unchecked: boolean;
};

// Shared by one run: every advisory record is fetched once, and once a lookup has failed (after its retries) for a
// reason that is not about the one request, later packages do not wait through retries of their own.
type OsvSession = { fetched: Map<string, Promise<Advisory>>; outage?: unknown };

// A 404 for a withdrawn id or a 400 for one query is about that request; anything else means OSV is unreachable.
function isOutage(error: unknown): boolean {
  return !(error instanceof OsvApiError) || error.statusCode === 429 || error.statusCode >= 500;
}

async function advisoriesForPackage(packageName: string, packageVersion: string, options: AnalyzeOptions, osv: OsvSession): Promise<Lookup> {
  const { cacheDir, ttlHours } = cacheSettings(options);
  const cacheKey = createCacheKey(packageName, packageVersion);

  if (!options.noCache) {
    const cached = getCached(cacheKey, cacheDir, ttlHours);
    if (cached) {
      return { advisories: cached, degraded: new Set(), unchecked: false };
    }
  }

  if (options.dryRun) {
    return { advisories: [], degraded: new Set(), unchecked: true };
  }

  try {
    if (osv.outage) {
      throw osv.outage;
    }

    const ids = await queryBatch([{ name: packageName, version: packageVersion, ecosystem: "npm" }]).catch((error: unknown) => {
      if (isOutage(error)) {
        osv.outage = error;
      }
      throw error;
    });
    const { advisories, failed } = await fetchVulns(ids, osv.fetched);
    osv.outage ??= failed.find(({ error }) => isOutage(error))?.error;
    if (failed.length === 0) {
      if (!options.noCache) {
        // A cache that cannot be written (read-only checkout) must not turn a successful lookup into a failed one.
        try {
          setCache(cacheKey, advisories, cacheDir);
        } catch (cacheError) {
          logger.warn(
            { error: cacheError instanceof Error ? cacheError.message : String(cacheError), cacheDir },
            "Could not write the advisory cache; continuing without it",
          );
        }
      }

      return { advisories, degraded: new Set(), unchecked: false };
    }

    // Keep the records that arrived. A failed one comes from the stale cache when it has it, and is missing
    // otherwise; either way the package is not fully checked. A partial result is not cached, so the next run retries.
    const stale = options.noCache ? [] : getCachedRegardlessOfTtl(cacheKey, cacheDir) ?? [];
    const staleRecords = stale.filter((advisory) => failed.some((entry) => entry.id === advisory.id));
    logger.warn(
      {
        package: packageName,
        version: packageVersion,
        failed: failed.map(({ id, error }) => `${id}: ${error instanceof Error ? error.message : String(error)}`),
        fromStaleCache: staleRecords.map((advisory) => advisory.id),
      },
      "Some OSV advisory records could not be fetched",
    );
    return {
      advisories: [...advisories, ...staleRecords],
      degraded: new Set(staleRecords.map((advisory) => advisory.id)),
      unchecked: true,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (!options.noCache) {
      const staleAdvisories = getCachedRegardlessOfTtl(cacheKey, cacheDir);
      if (staleAdvisories) {
        logger.warn(
          {
            error: message,
            package: packageName,
            version: packageVersion,
          },
          "Using stale advisory cache after OSV fetch failure",
        );
        return { advisories: staleAdvisories, degraded: new Set(staleAdvisories.map((advisory) => advisory.id)), unchecked: true };
      }
    }

    logger.warn(
      {
        error: message,
        package: packageName,
        version: packageVersion,
      },
      "OSV advisory lookup failed and nothing is cached; this package is not checked",
    );
    return { advisories: [], degraded: new Set(), unchecked: true };
  }
}

function matchesSymbol(nodeName: string, exportedSymbol: string): boolean {
  return nodeName === exportedSymbol || nodeName.endsWith(`.${exportedSymbol}`);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// A call matching the symbol, in a module that imports the package, on a path from an entry point.
function findCallPath(graph: CallGraph, packageNodeId: string, symbol: string): string[] | null {
  for (const edge of graph.edges.filter((entry) => entry.to === packageNodeId)) {
    const siblingNodes = graph.edges
      .filter((candidate) => candidate.from === edge.from)
      .map((candidate) => graph.nodes.get(candidate.to))
      .filter((candidate): candidate is NonNullable<typeof candidate> => Boolean(candidate));

    const matchingNode = siblingNodes.find((node) => matchesSymbol(node.name, symbol));
    const callPath = matchingNode ? findPathTo(graph, matchingNode.id) : null;
    if (callPath) {
      return callPath;
    }
  }

  return null;
}

function stringLeaves(value: unknown): string[] {
  if (typeof value === "string") {
    return [value];
  }

  return value && typeof value === "object" ? Object.values(value).flatMap(stringLeaves) : [];
}

// Targets of a package.json "exports" or "imports" entry, wildcards included ("./*": "./lib/*.js").
function mapTargets(map: Record<string, unknown> | null, key: string): string[] {
  if (!map) {
    return [];
  }

  if (key in map) {
    return stringLeaves(map[key]);
  }

  for (const [pattern, value] of Object.entries(map)) {
    const [prefix, suffix, ...rest] = pattern.split("*");
    if (suffix !== undefined && rest.length === 0 && key.length >= prefix.length + suffix.length && key.startsWith(prefix) && key.endsWith(suffix)) {
      const match = key.slice(prefix.length, key.length - suffix.length);
      return stringLeaves(value).map((target) => target.split("*").join(match));
    }
  }

  return [];
}

// exportText: the entry files and the files they import directly. usedNames: names used (called, aliased, passed,
// read) in any file the entry files reach through static relative imports and re-exports.
type PackageCode = { exportText: string; usedNames: Set<string> };

// ponytail: a cap instead of streaming; a bigger package stays unconfirmed (UNKNOWN), never UNREACHABLE.
const MAX_PACKAGE_FILES = 2000;

// The installed copy the app loads (node_modules of the project or a workspace), preferring the given version.
// Uses behind a dynamic require are not seen.
function readPackageCode(cwd: string, packageName: string, version: string, importedSubpaths: string[], warned: Set<string>): PackageCode | null {
  const packageDirs = [cwd, ...workspaceDirectories(cwd, warned)]
    .map((directory) => path.join(directory, "node_modules", packageName))
    .filter((directory) => existsSync(path.join(directory, "package.json")));
  const packageDir = packageDirs.find((directory) => packageJsonAt(directory, warned)?.version === version) ?? packageDirs[0];
  if (!packageDir) {
    return null;
  }

  // A manifest that cannot be read hides the package's entry files, so nothing is confirmed.
  const manifest = packageJsonAt(packageDir, warned);
  if (!manifest) {
    return null;
  }

  const exportsField = manifest.exports;
  const subpathMap =
    exportsField && typeof exportsField === "object" && Object.keys(exportsField).some((key) => key.startsWith("."))
      ? (exportsField as Record<string, unknown>)
      : null;
  const importsMap = manifest.imports && typeof manifest.imports === "object" ? (manifest.imports as Record<string, unknown>) : null;
  const resolve = (target: string, fromFile: string): string | null => {
    const resolved = resolveImport(target, fromFile, packageDir);
    return resolved && path.isAbsolute(resolved) ? resolved : null;
  };
  const manifestPath = path.join(packageDir, "package.json");
  const parsed = new Map<string, ReturnType<typeof parseFile>>();
  const parse = (file: string | null): void => {
    if (!file || parsed.has(file)) {
      return;
    }

    try {
      parsed.set(file, parseFile(file, { usedNames: true }));
    } catch {
      // Not JavaScript or TypeScript (JSON, native addons).
    }
  };

  const resolveEntry = (target: string): string | null => resolve(target.startsWith(".") ? target : `./${target}`, manifestPath);

  // Every target the package exports, subpaths included (pkg/unsafe loads code the root entry may never require).
  for (const entry of [manifest.main ?? "index", manifest.module, ...stringLeaves(exportsField)]) {
    if (typeof entry === "string") {
      parse(resolveEntry(entry));
    }
  }

  // Subpaths the app imports (lodash/template); one that cannot be followed leaves the symbol unconfirmed.
  for (const subpath of importedSubpaths) {
    const files = (subpathMap ? mapTargets(subpathMap, subpath) : [subpath]).map(resolveEntry).filter((file): file is string => file !== null);
    if (files.length === 0) {
      return null;
    }

    files.forEach(parse);
  }

  const entryFiles = new Set(parsed.keys());
  const exportFiles = new Set(entryFiles);
  const queue = [...entryFiles];
  let head = 0;
  while (head < queue.length) {
    const file = queue[head++] ?? "";
    const module = parsed.get(file);
    const sources = [...(module?.imports ?? []).map((entry) => entry.source), ...(module?.exports ?? []).flatMap((entry) => entry.source ?? [])];

    for (const source of sources) {
      // The package importing itself by name is not followed, so the symbol stays unconfirmed.
      if (source === packageName || source.startsWith(`${packageName}/`)) {
        return null;
      }

      // "#internal/x" resolves through package.json "imports"; one that cannot be followed leaves it unconfirmed.
      const targets = source.startsWith("#")
        ? mapTargets(importsMap, source).map(resolveEntry)
        : source.startsWith(".")
          ? [resolve(source, file)]
          : [];
      if (source.startsWith("#") && !targets.some((target) => target !== null)) {
        return null;
      }

      for (const target of targets) {
        if (!target || parsed.has(target)) {
          continue;
        }

        if (parsed.size >= MAX_PACKAGE_FILES) {
          return null;
        }

        parse(target);
        if (parsed.has(target)) {
          queue.push(target);
          if (entryFiles.has(file)) {
            exportFiles.add(target);
          }
        }
      }
    }
  }

  return {
    exportText: [...exportFiles].map((file) => readFileSync(file, "utf8")).join("\n"),
    usedNames: new Set([...parsed.values()].flatMap((module) => [...(module.usedNames ?? [])])),
  };
}

// Named exports: CommonJS assignments, compiled ESM, ESM declarations and lists, and namespace members
// (lodash.template = template). A default export is not one: the app can call it by any name.
function exportsSymbol(text: string, symbol: string): boolean {
  const quoted = escapeRegExp(symbol);
  const name = String.raw`(?<![\w$])${quoted}(?![\w$])`;
  return [
    String.raw`\bexports\.${name}`,
    String.raw`\bexports\[\s*["']${quoted}["']\s*\]`,
    String.raw`defineProperty\(\s*(?:module\.)?exports\s*,\s*["']${quoted}["']`,
    String.raw`\bexport\s+(?:declare\s+)?(?:async\s+)?(?:function\*?|class|const|let|var)\s+${name}`,
    String.raw`\bexport\s*\{[^}]*${name}`,
    String.raw`\bmodule\.exports\s*=\s*\{[^}]*${name}`,
    String.raw`[\w$]\.${name}\s*=(?!=)`,
  ].some((pattern) => new RegExp(pattern).test(text));
}

// Local names an export is bound to (exports.template = compile, export { compile as template }, e.template=t in
// minified code): the package's own code uses those names.
function exportedLocalNames(text: string, symbol: string): string[] {
  const name = String.raw`(?<![\w$])${escapeRegExp(symbol)}(?![\w$])`;
  return [
    String.raw`\.${name}\s*=\s*([A-Za-z_$][\w$]*)\s*[;,\n]`,
    String.raw`${name}\s*:\s*([A-Za-z_$][\w$]*)\s*[,}\n]`,
    String.raw`([A-Za-z_$][\w$]*)\s+as\s+${name}`,
  ].flatMap((pattern) => [...text.matchAll(new RegExp(pattern, "g"))].map((match) => match[1]));
}

type Verdict = Omit<ReachabilityResult, "advisory">;

// The app's own files are the only code in the graph: a verdict about dependency code is never UNREACHABLE. An
// UNREACHABLE here still goes through the project and dependency searches in analyze().
function verdictFor(cwd: string, graph: CallGraph, usedByDependencies: Set<string>, warned: Set<string>) {
  const packageCode = new Map<string, PackageCode | null>();

  const unknown = (reason: UnknownReason): Verdict => ({ status: "UNKNOWN", callPath: null, reason });

  // The package exports the symbol and its own code never uses it (no call, alias, callback or read), so only the
  // app's calls can reach it.
  const isEntryPointOfPackage = ({ name, version }: InstalledPackage, symbol: string): boolean => {
    const key = `${name}@${version}`;
    if (!packageCode.has(key)) {
      const subpaths = graph.edges
        .filter((edge) => edge.to === `pkg:${name}::module` && edge.importedFrom.startsWith(`${name}/`))
        .map((edge) => `.${edge.importedFrom.slice(name.length)}`);
      packageCode.set(key, readPackageCode(cwd, name, version, [...new Set(subpaths)], warned));
    }

    const code = packageCode.get(key);
    if (!code || !exportsSymbol(code.exportText, symbol)) {
      return false;
    }

    const localNames = [symbol, ...exportedLocalNames(code.exportText, symbol)];
    return !localNames.some((localName) => code.usedNames.has(localName));
  };

  return (installed: InstalledPackage, symbol: string | null, confident: boolean, degraded: boolean): Verdict => {
    // The app's imports load the hoisted copy; a copy nested under another package is loaded only by that package.
    if (installed.nested) {
      return unknown("transitive");
    }

    const packageNodeId = `pkg:${installed.name}::module`;
    if (!graph.nodes.has(packageNodeId)) {
      return unknown("not-imported");
    }

    if (symbol === null) {
      return unknown("symbol-unknown");
    }

    const callPath = findCallPath(graph, packageNodeId, symbol);
    if (callPath) {
      return { status: "REACHABLE", callPath };
    }

    // An expired cache entry is good enough to show a call path, never to rule one out.
    if (degraded) {
      return unknown("lookup-failed");
    }

    if (usedByDependencies.has(installed.name)) {
      return unknown("transitive");
    }

    if (!confident || !isEntryPointOfPackage(installed, symbol)) {
      return unknown("symbol-unconfirmed");
    }

    return { status: "UNREACHABLE", callPath: null };
  };
}

// Config files: a package or function named in one can be loaded or called by that name (config.json { "engine":
// "lodash" }, rules.json ["trim"]).
const CONFIG_FILES = /\.(?:json5?|jsonc|ya?ml|toml|ini|env)$|^\.env(?:\.[\w.-]+)?$/;

// Files whose text can name a function: source files; components, templates and views, which are not parsed;
// CoffeeScript; extensionless files (bin/www, scripts/clean), unless they are documents, binaries or scripts for another
// interpreter; and config files.
const PROJECT_FILES = new RegExp(
  String.raw`\.(?:[cm]?[jt]sx?|vue|svelte|astro|marko|mdx|ejs|pug|jade|hbs|handlebars|mustache|njk|nunjucks|liquid|eta|twig|dust|swig|haml|hamlc|hjs|hogan|jst|tpl|tmpl|vash|edge|art|eco|ect|j2|jinja2?|html?|coffee|litcoffee)$|^[^.]+$|${CONFIG_FILES.source}`,
);

// Never searched: lockfiles, which name every installed package, and reachable's own config.
const NOT_SEARCHED = /^(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|\.?reachablerc(?:\.\w+)?|reachable\.config\.\w+)$/;

// What reachable writes, a JSON report (--format json) or an advisory cache entry, wherever the cache is: it names
// functions and packages, and loads nothing.
const OWN_OUTPUT = /^\s*\{\s*(?:"summary"\s*:\s*\{\s*"reachable"\s*:|"fetchedAt"\s*:)/;

// Extensionless files that are documents, and interpreters that do not run JavaScript (#!/bin/sh, #!/usr/bin/env python3).
const DOCUMENT = /^(?:LICEN[CS]E|COPYING|NOTICE|AUTHORS|CHANGELOG|README)/i;
const OTHER_INTERPRETER = /^(?:sh|bash|zsh|dash|ksh|fish|python[\w.]*|ruby|perl|php|pwsh|lua)$/;

// The interpreter a shebang names: zx for #!/usr/bin/env zx, node for #!/usr/bin/env -S node --flag, "" for none.
function interpreter(start: string): string {
  const [command = "", ...args] = (/^#!(.*)/.exec(start)?.[1] ?? "").trim().split(/\s+/);
  return path.basename(path.basename(command) === "env" ? args.find((arg) => !arg.startsWith("-") && !arg.includes("=")) ?? "" : command);
}

// package.json fields that pin versions (the packages they name are not loaded by those names) and reachable's own config.
const VERSION_FIELDS = [
  "dependencies",
  "devDependencies",
  "peerDependencies",
  "optionalDependencies",
  "bundleDependencies",
  "bundledDependencies",
  "peerDependenciesMeta",
  "overrides",
  "resolutions",
  "reachable",
];

// package.json without its version fields; scripts, config, imports and every other field are searched.
function withoutVersionFields(text: string): string {
  try {
    const manifest = JSON.parse(text) as Record<string, unknown>;
    for (const field of VERSION_FIELDS) {
      delete manifest[field];
    }
    return JSON.stringify(manifest);
  } catch {
    return text;
  }
}

// The first 8 KB of a file: enough to rule out a binary (a NUL byte) or another interpreter's script before reading it.
function fileStart(file: string): string {
  const buffer = Buffer.alloc(8192);
  const descriptor = openSync(file, "r");
  try {
    return buffer.toString("latin1", 0, readSync(descriptor, buffer, 0, buffer.length, 0));
  } finally {
    closeSync(descriptor);
  }
}

// ponytail: a project file over 64 MB is not read and counts as naming every symbol, so those verdicts stay UNKNOWN.
// Stream such files if real projects keep source or templates that large.
const MAX_PROJECT_FILE_BYTES = 64 * 1024 * 1024;

export type ProjectSearch = { mentioned: Set<string>; opaque: Set<string> };

// The project's files read as text, reachable from an entry point or not: every file collectSourceFiles finds with
// PROJECT_FILES, dist/ included (test files, lockfiles and folders in `skip` left out), and the graph's own files.
// `mentioned`: which of `symbols` any of them names. Routes loaded with fs.readdirSync and require(file) never join the
// graph, aliases (import { template as t }), callbacks (.map(_.trim)) and re-exports hide calls from it, a config file
// can name the function a computed call picks (rules.json ["trim"]), and a file the parser cannot read still counts.
// `opaque`: which of `packages` a file the parser does not read uses in a way its calls cannot show: a config file that
// names the package as a value ("engine": "lodash"), and, in a file read only as text (a component, template, view,
// extensionless script or dist/ file the graph does not reach), a member read through a computed name on a name the
// project binds the package to (_[this.format]) or the package's name in a string a module path is built from
// (`lodash/${name}`, 'lodash/' + name). An extensionless file is first judged from its start, so a binary is never read
// whole. One pass, stopping once every symbol is found.
export function searchProject(
  cwd: string,
  graph: CallGraph,
  symbols: string[],
  packages: string[],
  skip: string[] = [],
  maxBytes = MAX_PROJECT_FILE_BYTES,
): ProjectSearch {
  return searchProjectWithWarned(cwd, graph, symbols, packages, skip, maxBytes, new Set<string>());
}

function searchProjectWithWarned(
  cwd: string,
  graph: CallGraph,
  symbols: string[],
  packages: string[],
  skip: string[],
  maxBytes: number,
  warned: Set<string>,
): ProjectSearch {
  const graphFiles = new Set(
    [...graph.nodes.values()].filter((node) => node.name === "module" && !node.id.startsWith("pkg:")).map((node) => path.resolve(cwd, node.file)),
  );
  const searched = collectSourceFilesWithWarned(cwd, PROJECT_FILES, skip, warned).filter((file) => !isSkippedTestFile(file, cwd));
  const mention = new RegExp(String.raw`(?<![\w$])(${symbols.map(escapeRegExp).join("|")})(?![\w$])`, "g");
  // In a config file a name joined by a hyphen is part of another word (prefer-template, my-template-app).
  const configMention = new RegExp(String.raw`(?<![\w$-])(${symbols.map(escapeRegExp).join("|")})(?![\w$-])`, "g");
  const names = packages.map(escapeRegExp).join("|");
  // Not part of another package's name (lodash-es, @types/lodash, lodash.template); lodash/fp names lodash.
  const value = new RegExp(String.raw`(?<![\w.~@/-])(${names})(?![\w~-]|\.[\w~-])`, "g");
  const pathText = new RegExp(String.raw`(['"\x60])(${names})(?:\/\1|\/?\$\{)`, "g");
  // import lo from "lodash", const lo = require("lodash"): a name a text-only file binds a package to itself. Anchored at
  // the start of a name, so a long run of word characters or spaces in a bundle does not backtrack.
  const imported = /(?<![\w$])([\w$]+)(?:\s*=\s*require\s*\(\s*|\s+from\s*)['"]((?:@[\w.~-]+\/)?[\w.~-]+)(?:\/[^'"]*)?['"]/g;
  const mentioned = new Set<string>();
  const opaque = new Set<string>();
  for (const file of new Set([...graphFiles, ...searched])) {
    if (NOT_SEARCHED.test(path.basename(file))) {
      continue;
    }

    const parsed = graphFiles.has(file);
    const config = CONFIG_FILES.test(path.basename(file));
    if (!parsed && !config && path.extname(file) === "") {
      const start = DOCUMENT.test(path.basename(file)) ? null : readable(file, () => fileStart(file), warned);
      if (start === null || start.includes("\0") || OTHER_INTERPRETER.test(interpreter(start))) {
        continue;
      }
    }

    const size = readable(file, () => statSync(file).size, warned);
    if (size !== null && size > maxBytes) {
      return { mentioned: new Set(symbols), opaque };
    }

    const raw = size === null ? null : readable(file, () => readFileSync(file, "utf8"), warned);
    if (raw === null || (config && OWN_OUTPUT.test(raw))) {
      continue;
    }

    const text = decodeEscapes(path.basename(file) === "package.json" ? withoutVersionFields(raw) : raw);
    for (const match of text.matchAll(config ? configMention : mention)) {
      mentioned.add(match[1]);
    }

    if (packages.length > 0 && config) {
      for (const match of text.matchAll(value)) {
        opaque.add(match[1]);
      }
    } else if (packages.length > 0 && !parsed) {
      const local = [...text.matchAll(imported)];
      for (const name of packages) {
        const bound = [...(graph.bindings?.get(name) ?? []), ...local.filter((match) => match[2] === name).map((match) => match[1])];
        if (bound.length > 0 && new RegExp(String.raw`(?<![\w$.])(?:${bound.map(escapeRegExp).join("|")})\s*(?:\?\.\s*)?\[`).test(text)) {
          opaque.add(name);
        }
      }

      for (const match of text.matchAll(pathText)) {
        opaque.add(match[2]);
      }
    }

    if (mentioned.size === symbols.length) {
      break;
    }
  }

  return { mentioned, opaque };
}

// ponytail: one pass over the installed packages' JavaScript, capped at 256 MB read; past the cap the would-be
// UNREACHABLE verdicts stay UNKNOWN. Stream the files through a worker pool if bigger trees need an answer.
const MAX_DEPENDENCY_CODE_BYTES = 256 * 1024 * 1024;

// Names among `names` that an installed package's code uses as a module specifier ('lodash', "lodash/fp"): a package
// can require another without declaring it (consolidate@0.16 loads lodash to render templates), so the lockfile's
// dependency lists miss it. Every node_modules folder counts, at any depth, npm's linked install store
// (node_modules/.store) too, except the packages the analysis leaves out (dev-only) and a package's mentions of itself.
// Symlinks are not followed: npm links workspaces, the app's own code, into node_modules, and a linked install links
// each package to its folder in the store. null when the search cannot be complete: the code is too large to read in
// full, or a package links out of the project (file:../shared).
export function namedInDependencyCode(cwd: string, names: string[], maxBytes = MAX_DEPENDENCY_CODE_BYTES): Set<string> | null {
  return namedInDependencyCodeWithWarned(cwd, names, maxBytes, new Set<string>());
}

function namedInDependencyCodeWithWarned(cwd: string, names: string[], maxBytes: number, warned: Set<string>): Set<string> | null {
  const projectDirs = [cwd, ...workspaceDirectories(cwd, warned)];
  const lockfileDirs = projectDirs.filter(hasPackageLock);
  // A version one lockfile leaves out (a workspace's dev tool) may be one another keeps, and a linked store holds it once.
  const kept = new Set(lockfileDirs.flatMap((directory) => parsePackageLock(directory).map(({ name, version }) => `${name}@${version}`)));
  const excluded = new Set(lockfileDirs.flatMap((directory) => [...excludedPackages(directory)]).filter((entry) => !kept.has(entry)));
  const installedId = (directory: string): string => {
    const manifest = packageJsonAt(directory, warned);
    return manifest ? `${String(manifest.name)}@${String(manifest.version)}` : "";
  };
  const specifier = new RegExp(String.raw`(['"\x60])(${names.map(escapeRegExp).join("|")})(?:/[^'"\x60\s]*)?\1`, "g");
  const found = new Set<string>();
  const root = realpathSync(cwd);
  let bytes = 0;

  // A link into the project is a workspace, whose code the graph reads; a link out of it is code this search skips. A
  // dangling link holds no code.
  const linksIntoProject = (link: string): boolean => {
    const target = readable(link, () => realpathSync(link), warned);
    const relative = target === null ? "" : path.relative(root, target);
    return !relative.startsWith("..") && !path.isAbsolute(relative);
  };

  // Every file in a package folder; nested node_modules folders hold other packages.
  const readPackage = (directory: string, owner: string): boolean => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const fullPath = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        if (!(entry.name === "node_modules" ? readNodeModules(fullPath) : readPackage(fullPath, owner))) {
          return false;
        }
      } else if (entry.isFile() && /\.[cm]?jsx?$/.test(entry.name)) {
        // Counted before reading, so one huge bundle cannot be read past the cap.
        bytes += statSync(fullPath).size;
        if (bytes > maxBytes) {
          return false;
        }

        for (const match of readFileSync(fullPath, "latin1").matchAll(specifier)) {
          if (match[2] !== owner) {
            found.add(match[2]);
          }
        }
      }
    }

    return true;
  };

  // node_modules/<name>, node_modules/@scope/<name>, and folders node can load code from although they are not packages
  // (.store/<name>@<version>-<hash>/node_modules, .prisma); not .bin (links and shims) or .cache.
  const readNodeModules = (directory: string): boolean => {
    const packages = readdirSync(directory, { withFileTypes: true })
      .filter((entry) => entry.name !== ".bin" && entry.name !== ".cache")
      .flatMap((entry) =>
        entry.name.startsWith("@") && entry.isDirectory()
          ? readdirSync(path.join(directory, entry.name), { withFileTypes: true }).map((scoped) => ({
              dirent: scoped,
              packageDir: path.join(directory, entry.name, scoped.name),
              owner: `${entry.name}/${scoped.name}`,
            }))
          : [{ dirent: entry, packageDir: path.join(directory, entry.name), owner: entry.name }],
      );
    if (packages.some(({ dirent, packageDir }) => dirent.isSymbolicLink() && !linksIntoProject(packageDir))) {
      return false;
    }

    return packages
      .filter(({ dirent }) => dirent.isDirectory())
      .every(({ packageDir, owner }) => excluded.has(packageDir) || excluded.has(installedId(packageDir)) || readPackage(packageDir, owner));
  };

  try {
    const complete = projectDirs
      .map((directory) => path.join(directory, "node_modules"))
      .filter((directory) => existsSync(directory))
      .every(readNodeModules);
    return complete ? found : null;
  } catch (error) {
    logger.warn({ error: error instanceof Error ? error.message : String(error) }, "Could not read the installed packages' code");
    return null;
  }
}

function sortResults(results: ReachabilityResult[]): ReachabilityResult[] {
  const order = new Map<ReachabilityResult["status"], number>([
    ["REACHABLE", 0],
    ["UNKNOWN", 1],
    ["UNREACHABLE", 2],
  ]);

  return [...results].sort((left, right) => {
    const leftOrder = order.get(left.status) ?? 99;
    const rightOrder = order.get(right.status) ?? 99;
    if (leftOrder !== rightOrder) {
      return leftOrder - rightOrder;
    }

    return right.advisory.cvssScore - left.advisory.cvssScore;
  });
}

export async function analyze(options: AnalyzeOptions): Promise<AnalyzeResult> {
  const cwd = path.resolve(options.cwd);
  const ignoreSet = new Set(options.ignore ?? []);
  const { cacheDir } = cacheSettings(options);

  if (options.noCache) {
    clearCache(cacheDir);
  }

  const warned = new Set<string>();
  const { installedPackages, usedByDependencies } = collectInstalledPackages(cwd, warned);
  const entryPoints = detectEntryPointsWithWarned(cwd, options.entry, warned);
  const graph = buildGraph(collectSourceFilesWithWarned(cwd, /\.[cm]?[jt]sx?$/, ["dist"], warned), entryPoints, cwd);
  const verdict = verdictFor(cwd, graph, usedByDependencies, warned);
  const osv: OsvSession = { fetched: new Map() };
  const results: ReachabilityResult[] = [];
  const unchecked: string[] = [];

  for (const installedPackage of installedPackages) {
    const { advisories, degraded, unchecked: missing } = await advisoriesForPackage(installedPackage.name, installedPackage.version, options, osv);
    if (missing) {
      unchecked.push(`${installedPackage.name}@${installedPackage.version}`);
    }

    for (const advisory of advisories) {
      for (const { confident, ...vulnSymbol } of extractVulnSymbols(advisory, installedPackage.name)) {
        if (ignoreSet.has(vulnSymbol.ghsaId)) {
          continue;
        }

        results.push({
          advisory: { ...vulnSymbol, installedVersion: installedPackage.version },
          ...verdict(installedPackage, vulnSymbol.exportedSymbol, confident, degraded.has(advisory.id)),
        });
      }
    }
  }

  // Last, for what is still UNREACHABLE: a parsed file using the package in a way calls cannot show (the parser's
  // opaque specifiers), then each search once for all of them: the project's files read as text (a mention of the
  // function, or a use of the package in a file the parser does not read), and another package's code naming the package.
  const symbolOf = (result: ReachabilityResult): string => result.advisory.exportedSymbol ?? "";
  const unreachable = results.filter((result) => result.status === "UNREACHABLE" && !graph.opaque?.has(result.advisory.package));
  const { mentioned, opaque } =
    unreachable.length > 0
      ? searchProjectWithWarned(
          cwd,
          graph,
          [...new Set(unreachable.map(symbolOf))],
          [...new Set(unreachable.map((result) => result.advisory.package))],
          [path.resolve(cacheDir)],
          MAX_PROJECT_FILE_BYTES,
          warned,
        )
      : { mentioned: new Set<string>(), opaque: new Set<string>() };
  const unresolved = (result: ReachabilityResult): boolean =>
    Boolean(graph.opaque?.has(result.advisory.package)) || opaque.has(result.advisory.package) || mentioned.has(symbolOf(result));
  const candidates = [...new Set(unreachable.filter((result) => !unresolved(result)).map((result) => result.advisory.package))];
  const named = candidates.length > 0 ? namedInDependencyCodeWithWarned(cwd, candidates, MAX_DEPENDENCY_CODE_BYTES, warned) : new Set<string>();
  const checked = results.map((result): ReachabilityResult => {
    if (result.status !== "UNREACHABLE") {
      return result;
    }

    if (unresolved(result)) {
      return { ...result, status: "UNKNOWN", reason: "unresolved-reference" };
    }

    return named === null || named.has(result.advisory.package) ? { ...result, status: "UNKNOWN", reason: "transitive" } : result;
  });

  return { results: sortResults(checked), unchecked };
}
