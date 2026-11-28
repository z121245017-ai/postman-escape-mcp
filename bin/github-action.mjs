#!/usr/bin/env node
/**
 * postman-escape-mcp — GitHub Action & CI Runner
 * Blocks pull requests that commit un-scrubbed Postman / HAR / Bruno (.bru) credentials
 * and flags non-transpilable pm.* constructs with GitHub Actions `::error` annotations.
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { detectInputDocumentType } from '../src/compiler.mjs';
import { auditPmScriptCompatibility, scanApiSecrets } from '../src/audit.mjs';

function parseBool(val, defaultVal = true) {
  if (val === undefined || val === null || String(val).trim() === '') return defaultVal;
  const s = String(val).trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'no') return false;
  return defaultVal;
}

function escapeCommandData(str) {
  return String(str ?? '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function escapeCommandProp(str) {
  return escapeCommandData(str).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

export function formatGitHubError({ file, line = 1, col = 1, title, message }) {
  const props = [`file=${escapeCommandProp(file)}`, `line=${Math.max(1, Number(line) || 1)}`];
  if (col && Number(col) > 0) props.push(`col=${Number(col)}`);
  if (title) props.push(`title=${escapeCommandProp(title)}`);
  return `::error ${props.join(',')}::${escapeCommandData(message)}`;
}

function readActionInput(env, hyphenName, fallback = '') {
  const upperHyphen = `INPUT_${hyphenName.toUpperCase()}`;
  const upperUnderscore = `INPUT_${hyphenName.toUpperCase().replace(/-/g, '_')}`;
  if (env[upperHyphen] !== undefined && env[upperHyphen] !== '') return env[upperHyphen];
  if (env[upperUnderscore] !== undefined && env[upperUnderscore] !== '') return env[upperUnderscore];
  return fallback;
}

function discoverCandidateFiles(targetPaths, workspaceDir, ignoreSet) {
  const discovered = [];
  const seenAbs = new Set();

  function walk(absItem, explicitFile) {
    if (!fs.existsSync(absItem)) return;
    const st = fs.statSync(absItem);
    if (st.isDirectory()) {
      const base = path.basename(absItem);
      if (!explicitFile && ignoreSet.has(base)) return;
      for (const entry of fs.readdirSync(absItem, { withFileTypes: true })) {
        if (ignoreSet.has(entry.name)) continue;
        walk(path.join(absItem, entry.name), false);
      }
      return;
    }
    if (!st.isFile() || seenAbs.has(absItem)) return;
    const ext = path.extname(absItem).toLowerCase();
    if (ext !== '.bru' && ext !== '.har' && ext !== '.json') return;
    seenAbs.add(absItem);
    discovered.push({ absPath: absItem, ext, explicitFile });
  }

  for (const rawTarget of targetPaths) {
    const abs = path.resolve(workspaceDir, rawTarget);
    walk(abs, true);
  }

  return discovered.sort((a, b) => a.absPath.localeCompare(b.absPath));
}

function writeGitHubOutput(outputFile, kvMap) {
  if (!outputFile) return;
  const lines = [];
  for (const [k, v] of Object.entries(kvMap)) {
    const str = String(v ?? '');
    if (str.includes('\n')) {
      const delim = 'EOF_POSTMAN_ESCAPE_MCP';
      lines.push(`${k}<<${delim}`, str, delim);
    } else {
      lines.push(`${k}=${str}`);
    }
  }
  fs.appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function writeStepSummary(summaryFile, report) {
  if (!summaryFile) return;
  const md = [];
  md.push(`## Postman Escape Secret & Migration Audit (${report.passed ? 'PASSED' : 'BLOCKED'})`);
  md.push('');
  md.push('| Metric | Value |');
  md.push('| :--- | ---: |');
  md.push(`| Inspected API Files (\`.json\` / \`.har\` / \`.bru\`) | ${report.scannedFiles} |`);
  md.push(`| Live Secrets Detected | ${report.secretsFound} |`);
  md.push(`| Non-Transpilable \`pm.*\` Script Items | ${report.scriptIssuesFound} |`);
  md.push('');

  if (report.secretFindings.length > 0) {
    md.push('### Leaked Credentials Blocked');
    md.push('');
    md.push('| File | Line | Kind | Masked Preview | Suggested Variable |');
    md.push('| :--- | ---: | :--- | :--- | :--- |');
    for (const f of report.secretFindings) {
      md.push(
        `| \`${f.file}\` | ${f.line} | \`${f.kind}\` | \`${f.redactedPreview}\` | \`{{${f.suggestedVar}}}\` |`
      );
    }
    md.push('');
  }

  if (report.scriptFindings.length > 0) {
    md.push('### Non-Transpilable `pm.*` Constructs');
    md.push('');
    md.push('| File | Line | Request | Rule | Guidance |');
    md.push('| :--- | ---: | :--- | :--- | :--- |');
    for (const s of report.scriptFindings) {
      md.push(`| \`${s.file}\` | ${s.line} | ${s.requestName} | \`${s.ruleId}\` | ${s.reason} |`);
    }
    md.push('');
  }

  fs.appendFileSync(summaryFile, `${md.join('\n')}\n`, 'utf8');
}

export function runGitHubAction({
  argv = process.argv.slice(2),
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
} = {}) {
  let workspaceDir = env.GITHUB_WORKSPACE ? path.resolve(env.GITHUB_WORKSPACE) : process.cwd();
  let rawPaths = readActionInput(env, 'paths', '.');
  let failOnSecrets = parseBool(readActionInput(env, 'fail-on-secrets', 'true'), true);
  let failOnScripts = parseBool(readActionInput(env, 'fail-on-incompatible-scripts', 'true'), true);
  let rawIgnore = readActionInput(env, 'ignore', 'node_modules,.git,dist,build,coverage,vendor');
  let jsonOnly = false;

  const cliPaths = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      stdout.write(
        'Usage: postman-escape-action [--paths <p1,p2>] [--workspace <dir>] [--no-fail-on-secrets] [--no-fail-on-incompatible-scripts] [--json]\n'
      );
      return 0;
    }
    if (arg === '--workspace' && argv[i + 1]) {
      workspaceDir = path.resolve(argv[++i]);
    } else if (arg === '--paths' && argv[i + 1]) {
      rawPaths = argv[++i];
    } else if (arg === '--ignore' && argv[i + 1]) {
      rawIgnore = argv[++i];
    } else if (arg === '--no-fail-on-secrets') {
      failOnSecrets = false;
    } else if (arg === '--no-fail-on-incompatible-scripts') {
      failOnScripts = false;
    } else if (arg === '--json') {
      jsonOnly = true;
    } else if (!arg.startsWith('-')) {
      cliPaths.push(arg);
    }
  }

  const targetPaths =
    cliPaths.length > 0
      ? cliPaths
      : String(rawPaths)
          .split(/[\r\n,\s]+/)
          .map((s) => s.trim())
          .filter(Boolean);

  const ignoreSet = new Set(
    String(rawIgnore)
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );

  const candidates = discoverCandidateFiles(targetPaths.length > 0 ? targetPaths : ['.'], workspaceDir, ignoreSet);

  let scannedFiles = 0;
  const secretFindings = [];
  const scriptFindings = [];
  const annotations = [];

  for (const item of candidates) {
    let content;
    try {
      content = fs.readFileSync(item.absPath, 'utf8');
    } catch (err) {
      stderr.write(`WARN: Unable to read ${item.absPath}: ${err.message}\n`);
      continue;
    }

    const relFile = path.relative(workspaceDir, item.absPath).split(path.sep).join('/') || path.basename(item.absPath);

    if (item.ext === '.json') {
      let parsed;
      try {
        parsed = JSON.parse(content.replace(/^\uFEFF/, ''));
      } catch {
        continue;
      }
      const docKind = detectInputDocumentType(parsed);
      if (docKind === 'unknown') {
        // Skip unrelated JSON files such as package.json, tsconfig.json, glama.json
        continue;
      }

      scannedFiles += 1;
      const secretRes = scanApiSecrets({ content, fileName: relFile });
      for (const f of secretRes.findings) {
        secretFindings.push({ ...f, file: relFile });
        annotations.push(
          formatGitHubError({
            file: relFile,
            line: f.line,
            col: f.column,
            title: `Leaked API Secret (${f.kind})`,
            message: `${f.location} contains live credential (${f.redactedPreview}). Scrub into {{${f.suggestedVar}}} before committing.`,
          })
        );
      }

      if (docKind === 'collection') {
        const scriptRes = auditPmScriptCompatibility({ source: content, fileName: relFile });
        for (const s of scriptRes.manualReviewItems) {
          scriptFindings.push({ ...s, file: relFile });
          annotations.push(
            formatGitHubError({
              file: relFile,
              line: s.line,
              col: s.column,
              title: `Incompatible pm.* Script (${s.ruleId})`,
              message: `${s.requestName} [${s.phase}:L${s.scriptLine}] "${s.snippet}" — ${s.reason} Bruno fix: ${s.migrationGuide.bruno}`,
            })
          );
        }
      }
    } else if (item.ext === '.har' || item.ext === '.bru') {
      scannedFiles += 1;
      const secretRes = scanApiSecrets({ content, fileName: relFile });
      for (const f of secretRes.findings) {
        secretFindings.push({ ...f, file: relFile });
        annotations.push(
          formatGitHubError({
            file: relFile,
            line: f.line,
            col: f.column,
            title: `Leaked API Secret (${f.kind})`,
            message: `${f.location} contains live credential (${f.redactedPreview}). Scrub into {{${f.suggestedVar}}} before committing.`,
          })
        );
      }
    }
  }

  const failedBySecrets = failOnSecrets && secretFindings.length > 0;
  const failedByScripts = failOnScripts && scriptFindings.length > 0;
  const passed = !failedBySecrets && !failedByScripts;

  const report = {
    passed,
    scannedFiles,
    secretsFound: secretFindings.length,
    scriptIssuesFound: scriptFindings.length,
    policy: {
      failOnSecrets,
      failOnIncompatibleScripts: failOnScripts,
    },
    secretFindings,
    scriptFindings,
  };

  if (jsonOnly) {
    stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    for (const line of annotations) {
      stdout.write(`${line}\n`);
    }
    stdout.write(
      `[postman-escape-mcp] ${passed ? 'PASS' : 'BLOCKED'}: scanned ${scannedFiles} API file(s), ` +
        `${secretFindings.length} leaked secret(s), ${scriptFindings.length} incompatible pm.* script item(s).\n`
    );
  }

  writeGitHubOutput(env.GITHUB_OUTPUT, {
    'scanned-files': String(scannedFiles),
    'secrets-found': String(secretFindings.length),
    'script-issues-found': String(scriptFindings.length),
    'report-json': JSON.stringify({
      passed,
      scannedFiles,
      secretsFound: secretFindings.length,
      scriptIssuesFound: scriptFindings.length,
    }),
  });
  writeStepSummary(env.GITHUB_STEP_SUMMARY, report);

  return passed ? 0 : 1;
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  }
})();

if (isMain) {
  process.exit(runGitHubAction());
}
