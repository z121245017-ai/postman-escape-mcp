/**
 * postman-escape-mcp — Secret Leak Auditor (.json / .har / .bru) & pm.* Compatibility Analyzer
 * Zero external dependencies; never emits unredacted secret values in findings.
 */

import {
  MANUAL_REVIEW_RULES,
  SECRET_KEY_NAME_RE,
  SENSITIVE_BODY_KEYS_RE,
  SENSITIVE_HEADER_NAMES,
  SENSITIVE_QUERY_NAMES,
  TOKEN_PATTERNS,
  compileMigrationBundle,
  createVarRegistry,
  detectInputDocumentType,
  detectTokenKind,
  isSafeNonSecretValue,
  normalizeVarName,
  transpilePostmanScript,
} from './compiler.mjs';

const MIGRATION_GUIDES = {
  PM_SEND_REQUEST: {
    bruno:
      "Replace callback pm.sendRequest(...) with async axios in Bruno script:pre-request, e.g. `const axios = require('axios'); const res = await axios.post(bru.getEnvVar('auth_url'), payload); bru.setVar('token', res.data.token);`.",
    hurl:
      'Place the prerequisite HTTP call as an earlier entry in your `.hurl` suite and capture its token via `[Captures]` (`auth_token: jsonpath "$.token"`).',
  },
  SANDBOX_CRYPTOJS: {
    bruno:
      "Use Node's built-in `node:crypto` inside Bruno scripts (`const crypto = require('node:crypto'); const sig = crypto.createHmac('sha256', secret).update(body).digest('hex');`).",
    hurl:
      'Pre-compute HMAC/digest signatures in a CI step before invoking `hurl --variable signature="$SIG" suite.hurl`.',
  },
  SANDBOX_DOM_PARSER: {
    bruno:
      'Replace legacy Postman sandbox globals (`cheerio`, `xml2Json`, `tv4`) with native JSON/RegExp checks or npm packages declared in `bruno/package.json`.',
    hurl:
      'Use native Hurl `[Asserts]` selectors (`xpath "string(//status)" == "ok"` or `jsonpath "$.items" count > 0`).',
  },
  SANDBOX_MOMENT_LODASH: {
    bruno:
      'Replace `moment` / `lodash` sandbox helpers with standard JavaScript `new Date().toISOString()` and native `Array` / `Object` methods.',
    hurl:
      'Pass timestamps via `--variable iso_now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"` or assert formats with Hurl `matches` regex predicates.',
  },
  PM_VISUALIZER: {
    bruno:
      'Remove UI-only `pm.visualizer.set(...)` templates and assert the underlying JSON response fields in `tests` or `assert`.',
    hurl:
      'Remove HTML visualizer rendering and validate response structure in `[Asserts]`.',
  },
  PM_SKIP_REQUEST: {
    bruno:
      'Guard execution using `bru.runner.skipRequest()` (Bruno >= 1.20) or split conditional requests into dedicated folders.',
    hurl:
      'Split environment-specific requests into separate `.hurl` files invoked conditionally by your CI workflow.',
  },
  DYNAMIC_SET_NEXT_REQUEST: {
    bruno:
      'Replace computed expressions inside `bru.setNextRequest(...)` with explicit static request name branches.',
    hurl:
      'Order requests linearly in `suite.hurl` so CI runs deterministically from top to bottom.',
  },
};

export function redactPreview(rawSecret) {
  const clean = String(rawSecret ?? '').trim();
  if (!clean) return '***REDACTED***';
  if (clean.length <= 8) {
    return `${clean.slice(0, 2)}***REDACTED***`;
  }
  if (clean.length <= 16) {
    return `${clean.slice(0, 3)}...${clean.slice(-2)}`;
  }
  return `${clean.slice(0, 6)}...${clean.slice(-4)}`;
}

function classifySeverity(kind) {
  if (
    kind === 'aws_access_key' ||
    kind === 'stripe_secret_key' ||
    kind === 'ai_provider_key' ||
    kind === 'github_pat' ||
    kind === 'saas_api_token' ||
    kind === 'jwt_token' ||
    kind === 'bearer_token' ||
    kind === 'basic_auth' ||
    kind === 'basic_auth_password'
  ) {
    return 'critical';
  }
  return 'high';
}

export function indexToLineCol(text, index) {
  if (index == null || index < 0) return { line: 1, column: 1 };
  let line = 1;
  let lastNewline = -1;
  const end = Math.min(index, text.length);
  for (let i = 0; i < end; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      lastNewline = i;
    }
  }
  return { line, column: end - lastNewline };
}

function findRawSecretPosition(rawText, rawSecret, usedOffsets) {
  const clean = String(rawSecret ?? '').trim();
  if (!clean) return { line: 1, column: 1 };

  const candidates = [clean];
  const jsonEscaped = JSON.stringify(clean).slice(1, -1);
  if (jsonEscaped !== clean) candidates.push(jsonEscaped);

  for (const needle of candidates) {
    let fromIdx = 0;
    while (fromIdx <= rawText.length) {
      const idx = rawText.indexOf(needle, fromIdx);
      if (idx === -1) break;
      if (!usedOffsets.has(idx)) {
        usedOffsets.add(idx);
        return indexToLineCol(rawText, idx);
      }
      fromIdx = idx + Math.max(1, needle.length);
    }
    const firstIdx = rawText.indexOf(needle);
    if (firstIdx !== -1) {
      return indexToLineCol(rawText, firstIdx);
    }
  }
  return { line: 1, column: 1 };
}

export function looksLikeBrunoDocument(text, fileName = '') {
  if (/\.bru$/i.test(fileName)) return true;
  return /^\s*(?:meta|get|post|put|patch|delete|options|head|headers|auth(?::[a-z]+)?|vars(?::[a-z-]+)?)\s*[\{\[]/m.test(
    String(text ?? '')
  );
}

function scanBrunoDocument(rawText, fileName) {
  const varRegistry = createVarRegistry();
  const lines = String(rawText ?? '').replace(/\r\n/g, '\n').split('\n');
  const findings = [];
  const seenLineKeys = new Set();

  let currentBlock = null;
  let blockDepth = 0;
  let inSecretList = false;

  function addFinding({ line, column = 1, kind, location, suggestedName, rawSecret }) {
    const clean = String(rawSecret ?? '').trim();
    if (!clean || isSafeNonSecretValue(clean)) return;
    const dedupKey = `${line}:${kind}:${clean}`;
    if (seenLineKeys.has(dedupKey)) return;
    seenLineKeys.add(dedupKey);
    const suggestedVar = normalizeVarName(suggestedName, varRegistry, 'secret-scan');
    findings.push({
      fileName,
      line,
      column: Math.max(1, column),
      kind,
      severity: classifySeverity(kind),
      location,
      suggestedVar,
      redactedPreview: redactPreview(clean),
      remediation: `Replace literal credential with \`{{${suggestedVar}}}\` and declare \`${suggestedVar}\` inside \`vars:secret [ ... ]\` in \`environments/*.bru\`.`,
    });
  }

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const lineNo = i + 1;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

    if (!currentBlock && !inSecretList) {
      const secretListStart = trimmed.match(/^vars:secret\s*\[/);
      if (secretListStart) {
        if (!trimmed.includes(']')) inSecretList = true;
        continue;
      }
      const blockStart = trimmed.match(/^([a-z0-9:_-]+)\s*\{\s*$/i);
      if (blockStart) {
        currentBlock = blockStart[1].toLowerCase();
        blockDepth = 1;
        continue;
      }
    }

    if (inSecretList) {
      if (trimmed.includes(']')) inSecretList = false;
      continue;
    }

    if (currentBlock) {
      let opens = 0;
      let closes = 0;
      for (const ch of rawLine) {
        if (ch === '{') opens += 1;
        else if (ch === '}') closes += 1;
      }
      // Remove template `{{...}}` braces from block depth accounting
      const tplCount = (rawLine.match(/\{\{[^{}]*\}\}/g) || []).length;
      opens -= tplCount * 2;
      closes -= tplCount * 2;
      blockDepth += opens - closes;
      if (blockDepth <= 0) {
        currentBlock = null;
        blockDepth = 0;
        continue;
      }
    }

    // Check URL lines inside HTTP verb blocks (`get { url: ...?api_key=... }`)
    if (
      currentBlock &&
      /^(?:get|post|put|patch|delete|head|options)$/.test(currentBlock) &&
      /^url\s*:/i.test(trimmed)
    ) {
      const urlVal = trimmed.replace(/^url\s*:\s*/i, '').trim();
      const qIdx = urlVal.indexOf('?');
      if (qIdx !== -1) {
        const queryPart = urlVal.slice(qIdx + 1);
        for (const pair of queryPart.split('&')) {
          const eq = pair.indexOf('=');
          if (eq <= 0) continue;
          const qKey = pair.slice(0, eq).trim();
          const qVal = pair.slice(eq + 1).trim();
          if (!qVal || isSafeNonSecretValue(qVal)) continue;
          const tokKind = detectTokenKind(qVal);
          if (tokKind || SENSITIVE_QUERY_NAMES.has(qKey.toLowerCase())) {
            const col = rawLine.indexOf(qVal) + 1;
            addFinding({
              line: lineNo,
              column: col,
              kind: tokKind || 'sensitive_query_param',
              location: `${currentBlock}.url -> query "${qKey}"`,
              suggestedName: `query_${qKey}`,
              rawSecret: qVal,
            });
          }
        }
      }
    }

    // Check headers block
    if (currentBlock === 'headers') {
      const kv = trimmed.match(/^~?([^:]+):\s*(.+)$/);
      if (kv) {
        const hKey = kv[1].trim();
        const lowerKey = hKey.toLowerCase();
        const hVal = kv[2].trim();
        const bearerMatch = hVal.match(/^Bearer\s+(.+)$/i);
        const basicMatch = hVal.match(/^Basic\s+(.+)$/i);
        if (bearerMatch) {
          const tok = bearerMatch[1].trim();
          if (!isSafeNonSecretValue(tok)) {
            const detected = detectTokenKind(tok) || 'bearer_token';
            addFinding({
              line: lineNo,
              column: rawLine.indexOf(tok) + 1,
              kind: detected,
              location: `headers -> "${hKey}"`,
              suggestedName: detected === 'jwt_token' ? 'auth_jwt_token' : 'auth_bearer_token',
              rawSecret: tok,
            });
          }
        } else if (basicMatch) {
          const cred = basicMatch[1].trim();
          if (!isSafeNonSecretValue(cred)) {
            addFinding({
              line: lineNo,
              column: rawLine.indexOf(cred) + 1,
              kind: 'basic_auth',
              location: `headers -> "${hKey}"`,
              suggestedName: 'basic_auth_credentials',
              rawSecret: cred,
            });
          }
        } else if (lowerKey === 'cookie' || lowerKey === 'set-cookie') {
          if (!isSafeNonSecretValue(hVal)) {
            addFinding({
              line: lineNo,
              column: rawLine.indexOf(hVal) + 1,
              kind: 'cookie_header',
              location: `headers -> "${hKey}"`,
              suggestedName: lowerKey === 'cookie' ? 'session_cookie' : 'response_set_cookie',
              rawSecret: hVal,
            });
          }
        } else {
          const tokKind = detectTokenKind(hVal);
          if ((tokKind || SENSITIVE_HEADER_NAMES.has(lowerKey)) && !isSafeNonSecretValue(hVal)) {
            addFinding({
              line: lineNo,
              column: rawLine.indexOf(hVal) + 1,
              kind: tokKind || (lowerKey.includes('api') ? 'api_key_header' : 'sensitive_header'),
              location: `headers -> "${hKey}"`,
              suggestedName: lowerKey === 'authorization' ? 'auth_token' : `secret_${hKey}`,
              rawSecret: hVal,
            });
          }
        }
        continue;
      }
    }

    // Check auth:bearer, auth:basic, auth:apikey
    if (currentBlock === 'auth:bearer') {
      const m = trimmed.match(/^token\s*:\s*(.+)$/i);
      if (m && !isSafeNonSecretValue(m[1])) {
        const tok = m[1].trim();
        const detected = detectTokenKind(tok) || 'bearer_token';
        addFinding({
          line: lineNo,
          column: rawLine.indexOf(tok) + 1,
          kind: detected,
          location: 'auth:bearer -> token',
          suggestedName: detected === 'jwt_token' ? 'auth_jwt_token' : 'auth_bearer_token',
          rawSecret: tok,
        });
        continue;
      }
    }

    if (currentBlock === 'auth:basic') {
      const m = trimmed.match(/^password\s*:\s*(.+)$/i);
      if (m && !isSafeNonSecretValue(m[1])) {
        const pwd = m[1].trim();
        addFinding({
          line: lineNo,
          column: rawLine.indexOf(pwd) + 1,
          kind: 'basic_auth_password',
          location: 'auth:basic -> password',
          suggestedName: 'basic_auth_password',
          rawSecret: pwd,
        });
        continue;
      }
    }

    if (currentBlock === 'auth:apikey') {
      const m = trimmed.match(/^value\s*:\s*(.+)$/i);
      if (m && !isSafeNonSecretValue(m[1])) {
        const val = m[1].trim();
        const detected = detectTokenKind(val) || 'api_key_auth';
        addFinding({
          line: lineNo,
          column: rawLine.indexOf(val) + 1,
          kind: detected,
          location: 'auth:apikey -> value',
          suggestedName: 'auth_api_key',
          rawSecret: val,
        });
        continue;
      }
    }

    // Check params:query
    if (currentBlock === 'params:query') {
      const kv = trimmed.match(/^~?([^:]+):\s*(.+)$/);
      if (kv) {
        const qKey = kv[1].trim();
        const qVal = kv[2].trim();
        const tokKind = detectTokenKind(qVal);
        if ((tokKind || SENSITIVE_QUERY_NAMES.has(qKey.toLowerCase())) && !isSafeNonSecretValue(qVal)) {
          addFinding({
            line: lineNo,
            column: rawLine.indexOf(qVal) + 1,
            kind: tokKind || 'sensitive_query_param',
            location: `params:query -> "${qKey}"`,
            suggestedName: `query_${qKey}`,
            rawSecret: qVal,
          });
          continue;
        }
      }
    }

    // Check vars / vars:pre-request / vars:post-response
    if (currentBlock === 'vars' || currentBlock === 'vars:pre-request' || currentBlock === 'vars:post-response') {
      const kv = trimmed.match(/^~?([^:]+):\s*(.+)$/);
      if (kv) {
        const vKey = kv[1].trim();
        const vVal = kv[2].trim();
        const tokKind = detectTokenKind(vVal);
        if ((tokKind || SECRET_KEY_NAME_RE.test(vKey)) && !isSafeNonSecretValue(vVal)) {
          addFinding({
            line: lineNo,
            column: rawLine.indexOf(vVal) + 1,
            kind: tokKind || 'sensitive_var_value',
            location: `${currentBlock} -> "${vKey}"`,
            suggestedName: vKey,
            rawSecret: vVal,
          });
          continue;
        }
      }
    }

    // Check JSON/form body fields & inline high-entropy token patterns on any remaining line
    const jsonKv = trimmed.match(/^"([^"]+)"\s*:\s*"([^"]+)"/);
    if (jsonKv) {
      const bKey = jsonKv[1];
      const bVal = jsonKv[2];
      const tokKind = detectTokenKind(bVal);
      if ((tokKind || SENSITIVE_BODY_KEYS_RE.test(bKey)) && !isSafeNonSecretValue(bVal)) {
        addFinding({
          line: lineNo,
          column: rawLine.indexOf(bVal) + 1,
          kind: tokKind || 'sensitive_body_field',
          location: `${currentBlock || 'body'} -> "${bKey}"`,
          suggestedName: `body_${bKey}`,
          rawSecret: bVal,
        });
        continue;
      }
    }

    for (const { kind, re } of TOKEN_PATTERNS) {
      const globalRe = new RegExp(re.source, 'g');
      let m;
      while ((m = globalRe.exec(rawLine)) !== null) {
        if (!isSafeNonSecretValue(m[0])) {
          addFinding({
            line: lineNo,
            column: m.index + 1,
            kind,
            location: `${currentBlock || 'document'} -> inline token`,
            suggestedName: `secret_${kind}`,
            rawSecret: m[0],
          });
        }
      }
    }
  }

  return findings;
}

function scanPlainHttpOrText(rawText, fileName) {
  // Reuse Bruno/HTTP line rules for `.hurl` or raw HTTP captures
  const varRegistry = createVarRegistry();
  const lines = String(rawText ?? '').replace(/\r\n/g, '\n').split('\n');
  const findings = [];
  const seen = new Set();

  function add({ line, column, kind, location, suggestedName, rawSecret }) {
    const clean = String(rawSecret ?? '').trim();
    if (!clean || isSafeNonSecretValue(clean)) return;
    const key = `${line}:${kind}:${clean}`;
    if (seen.has(key)) return;
    seen.add(key);
    const suggestedVar = normalizeVarName(suggestedName, varRegistry, 'secret-scan');
    findings.push({
      fileName,
      line,
      column: Math.max(1, column),
      kind,
      severity: classifySeverity(kind),
      location,
      suggestedVar,
      redactedPreview: redactPreview(clean),
      remediation: `Move live secret into environment variable \`{{${suggestedVar}}}\` before committing to Git.`,
    });
  }

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const lineNo = i + 1;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const hdrMatch = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.+)$/);
    if (hdrMatch) {
      const hKey = hdrMatch[1];
      const lower = hKey.toLowerCase();
      const hVal = hdrMatch[2].trim();
      const bearer = hVal.match(/^Bearer\s+(.+)$/i);
      const basic = hVal.match(/^Basic\s+(.+)$/i);
      if (bearer && !isSafeNonSecretValue(bearer[1])) {
        const tok = bearer[1].trim();
        const detected = detectTokenKind(tok) || 'bearer_token';
        add({
          line: lineNo,
          column: rawLine.indexOf(tok) + 1,
          kind: detected,
          location: `header "${hKey}"`,
          suggestedName: detected === 'jwt_token' ? 'auth_jwt_token' : 'auth_bearer_token',
          rawSecret: tok,
        });
        continue;
      }
      if (basic && !isSafeNonSecretValue(basic[1])) {
        add({
          line: lineNo,
          column: rawLine.indexOf(basic[1].trim()) + 1,
          kind: 'basic_auth',
          location: `header "${hKey}"`,
          suggestedName: 'basic_auth_credentials',
          rawSecret: basic[1].trim(),
        });
        continue;
      }
      if ((lower === 'cookie' || lower === 'set-cookie') && !isSafeNonSecretValue(hVal)) {
        add({
          line: lineNo,
          column: rawLine.indexOf(hVal) + 1,
          kind: 'cookie_header',
          location: `header "${hKey}"`,
          suggestedName: 'session_cookie',
          rawSecret: hVal,
        });
        continue;
      }
      if (SENSITIVE_HEADER_NAMES.has(lower) && !isSafeNonSecretValue(hVal)) {
        add({
          line: lineNo,
          column: rawLine.indexOf(hVal) + 1,
          kind: detectTokenKind(hVal) || 'api_key_header',
          location: `header "${hKey}"`,
          suggestedName: `secret_${hKey}`,
          rawSecret: hVal,
        });
        continue;
      }
    }

    for (const { kind, re } of TOKEN_PATTERNS) {
      const globalRe = new RegExp(re.source, 'g');
      let m;
      while ((m = globalRe.exec(rawLine)) !== null) {
        if (!isSafeNonSecretValue(m[0])) {
          add({
            line: lineNo,
            column: m.index + 1,
            kind,
            location: 'inline credential token',
            suggestedName: `secret_${kind}`,
            rawSecret: m[0],
          });
        }
      }
    }
  }

  return findings;
}

export function scanApiSecrets({ content, fileName = 'input' } = {}) {
  const rawText = typeof content === 'string' ? content : JSON.stringify(content ?? {}, null, 2);
  if (!rawText.trim()) {
    throw new Error('`content` must be a non-empty Postman JSON, .har JSON, or Bruno .bru string.');
  }

  let parsedJson = null;
  if (/^\s*[\[{]/.test(rawText) && !/\.bru$/i.test(fileName)) {
    try {
      parsedJson = JSON.parse(rawText.replace(/^\uFEFF/, ''));
    } catch {
      parsedJson = null;
    }
  }

  let format = 'text';
  let findings = [];

  if (parsedJson && typeof parsedJson === 'object') {
    const docKind = detectInputDocumentType(parsedJson);
    if (docKind !== 'unknown') {
      format = docKind === 'collection' ? 'postman_collection' : docKind === 'environment' ? 'postman_environment' : 'har';
      const detectedRecords = [];
      compileMigrationBundle({
        inputs: [{ fileName, data: parsedJson, kind: docKind }],
        onSecretDetected: (rec) => detectedRecords.push(rec),
      });

      const usedOffsets = new Set();
      findings = detectedRecords.map((rec) => {
        const pos = findRawSecretPosition(rawText, rec.rawSecret, usedOffsets);
        return {
          fileName,
          line: pos.line,
          column: pos.column,
          kind: rec.kind,
          severity: classifySeverity(rec.kind),
          location: rec.location,
          suggestedVar: rec.secretVar,
          redactedPreview: redactPreview(rec.rawSecret),
          remediation: `Scrub literal credential into \`{{${rec.secretVar}}}\` (Bruno \`vars:secret\` / \`.env.example\`).`,
        };
      });
    } else {
      format = 'json_generic';
      findings = scanBrunoDocument(rawText, fileName);
    }
  } else if (looksLikeBrunoDocument(rawText, fileName)) {
    format = 'bruno_bru';
    findings = scanBrunoDocument(rawText, fileName);
  } else {
    format = /\.hurl$/i.test(fileName) ? 'hurl' : 'text';
    findings = scanPlainHttpOrText(rawText, fileName);
  }

  const severityCounts = {
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
  };

  return {
    clean: findings.length === 0,
    format,
    fileName,
    totalFindings: findings.length,
    severityCounts,
    findings,
  };
}

function locateScriptLineInJson(rawJsonText, scopeHint, rawScriptLine, scriptLineNumber) {
  if (!rawJsonText) return { fileLine: scriptLineNumber, fileColumn: 1 };
  let searchStart = 0;
  if (scopeHint) {
    const scopeNeedle = JSON.stringify(scopeHint);
    const scopeIdx = rawJsonText.indexOf(scopeNeedle);
    if (scopeIdx !== -1) searchStart = scopeIdx;
  }

  const trimmed = String(rawScriptLine ?? '').trim();
  if (trimmed) {
    const escapedExact = JSON.stringify(String(rawScriptLine)).slice(1, -1);
    let idx = rawJsonText.indexOf(escapedExact, searchStart);
    if (idx === -1) {
      const escapedTrimmed = JSON.stringify(trimmed).slice(1, -1);
      idx = rawJsonText.indexOf(escapedTrimmed, searchStart);
    }
    if (idx === -1) {
      idx = rawJsonText.indexOf(trimmed, searchStart);
    }
    if (idx !== -1) {
      const pos = indexToLineCol(rawJsonText, idx);
      return { fileLine: pos.line, fileColumn: pos.column };
    }
  }

  const pos = indexToLineCol(rawJsonText, searchStart);
  return { fileLine: pos.line, fileColumn: pos.column };
}

function enrichManualItem(item, fileLine, fileColumn = 1) {
  const guide = MIGRATION_GUIDES[item.ruleId] || {
    bruno: item.reason,
    hurl: item.reason,
  };
  return {
    ...item,
    scriptLine: item.line,
    line: fileLine ?? item.line,
    column: fileColumn,
    migrationGuide: guide,
  };
}

export function auditPmScriptCompatibility({
  source,
  phase = 'test',
  fileName = 'collection.json',
} = {}) {
  const rawText = typeof source === 'string' ? source : JSON.stringify(source ?? {}, null, 2);
  if (!rawText.trim()) {
    throw new Error('`source` must be a non-empty Postman Collection JSON string or `pm.*` JavaScript snippet.');
  }

  let parsed = null;
  if (/^\s*\{/.test(rawText)) {
    try {
      const candidate = JSON.parse(rawText.replace(/^\uFEFF/, ''));
      if (candidate && typeof candidate === 'object' && detectInputDocumentType(candidate) !== 'unknown') {
        parsed = candidate;
      }
    } catch {
      parsed = null;
    }
  }

  const varRegistry = createVarRegistry();

  if (!parsed) {
    // Raw pm.* JavaScript snippet mode
    const effectivePhase = phase === 'prerequest' ? 'prerequest' : 'test';
    const compiled = transpilePostmanScript({
      exec: rawText,
      phase: effectivePhase,
      sourceFile: fileName,
      requestName: 'inline-script',
      varRegistry,
    });

    const rawLines = rawText.replace(/\r\n/g, '\n').split('\n');
    const enrichedManual = compiled.manualReviewItems.map((m) => {
      const rawLine = rawLines[m.line - 1] || '';
      const ruleObj = MANUAL_REVIEW_RULES.find((r) => r.id === m.ruleId);
      const match = ruleObj ? rawLine.match(ruleObj.re) : null;
      const col = match && match.index != null ? match.index + 1 : 1;
      return enrichManualItem(m, m.line, col);
    });

    return {
      compatible: enrichedManual.length === 0,
      inputKind: 'raw_pm_script',
      fileName,
      phase: effectivePhase,
      summary: {
        scriptsInspected: 1,
        requestsWithScripts: 1,
        brunoAssertionsGenerated: compiled.brunoAsserts.length,
        hurlCapturesGenerated: compiled.hurlCaptures.length,
        hurlAssertionsGenerated: compiled.hurlAsserts.length,
        workflowTransitionsCount: compiled.nextRequests.length,
        manualReviewCount: enrichedManual.length,
      },
      transpiledPreview: {
        brunoPreRequest: compiled.preRequestLines.join('\n'),
        brunoPostResponse: compiled.postResponseLines.join('\n'),
        brunoTests: compiled.testLines.join('\n'),
        brunoAsserts: compiled.brunoAsserts,
        hurlCaptures: compiled.hurlCaptures,
        hurlAsserts: compiled.hurlAsserts,
      },
      manualReviewItems: enrichedManual,
    };
  }

  const docKind = detectInputDocumentType(parsed);
  if (docKind !== 'collection') {
    return {
      compatible: true,
      inputKind: docKind,
      fileName,
      summary: {
        scriptsInspected: 0,
        requestsWithScripts: 0,
        brunoAssertionsGenerated: 0,
        hurlCapturesGenerated: 0,
        hurlAssertionsGenerated: 0,
        workflowTransitionsCount: 0,
        manualReviewCount: 0,
      },
      requests: [],
      manualReviewItems: [],
    };
  }

  let scriptsInspected = 0;
  let brunoAssertionsGenerated = 0;
  let hurlCapturesGenerated = 0;
  let hurlAssertionsGenerated = 0;
  let workflowTransitionsCount = 0;
  const requestSummaries = [];
  const manualReviewItems = [];

  function inspectEventList(events, scopeTitle, nameForLookup) {
    if (!Array.isArray(events)) return null;
    let touched = false;
    const scopeSummary = {
      name: scopeTitle,
      phases: [],
      brunoAssertsCount: 0,
      hurlCapturesCount: 0,
      hurlAssertsCount: 0,
      manualReviewCount: 0,
    };

    for (const ev of events) {
      if (!ev?.script?.exec) continue;
      const execLines = Array.isArray(ev.script.exec)
        ? ev.script.exec.map((l) => String(l ?? ''))
        : String(ev.script.exec).replace(/\r\n/g, '\n').split('\n');
      if (!execLines.join('\n').trim()) continue;

      touched = true;
      scriptsInspected += 1;
      const evPhase = ev.listen === 'prerequest' ? 'prerequest' : 'test';
      scopeSummary.phases.push(evPhase);

      const compiled = transpilePostmanScript({
        exec: execLines,
        phase: evPhase,
        sourceFile: fileName,
        requestName: scopeTitle,
        varRegistry,
      });

      brunoAssertionsGenerated += compiled.brunoAsserts.length;
      hurlCapturesGenerated += compiled.hurlCaptures.length;
      hurlAssertionsGenerated += compiled.hurlAsserts.length;
      workflowTransitionsCount += compiled.nextRequests.length;

      scopeSummary.brunoAssertsCount += compiled.brunoAsserts.length;
      scopeSummary.hurlCapturesCount += compiled.hurlCaptures.length;
      scopeSummary.hurlAssertsCount += compiled.hurlAsserts.length;
      scopeSummary.manualReviewCount += compiled.manualReviewItems.length;

      for (const item of compiled.manualReviewItems) {
        const rawScriptLine = execLines[item.line - 1] || '';
        const { fileLine, fileColumn } = locateScriptLineInJson(
          rawText,
          nameForLookup,
          rawScriptLine,
          item.line
        );
        manualReviewItems.push(enrichManualItem(item, fileLine, fileColumn));
      }
    }

    return touched ? scopeSummary : null;
  }

  const colTitle = String(parsed.info?.name || parsed.name || fileName).trim();
  const colSummary = inspectEventList(parsed.event, `[Collection] ${colTitle}`, colTitle);
  if (colSummary) requestSummaries.push(colSummary);

  function walk(items, prefix = '') {
    if (!Array.isArray(items)) return;
    for (const item of items) {
      if (!item || typeof item !== 'object') continue;
      const itemName = String(item.name || 'Unnamed').trim();
      const fullLabel = prefix ? `${prefix} / ${itemName}` : itemName;
      if (Array.isArray(item.item)) {
        const folderSummary = inspectEventList(item.event, `[Folder] ${fullLabel}`, itemName);
        if (folderSummary) requestSummaries.push(folderSummary);
        walk(item.item, fullLabel);
      } else {
        const reqSummary = inspectEventList(item.event, fullLabel, itemName);
        if (reqSummary) requestSummaries.push(reqSummary);
      }
    }
  }

  walk(parsed.item || []);

  return {
    compatible: manualReviewItems.length === 0,
    inputKind: 'postman_collection',
    fileName,
    collectionName: colTitle,
    summary: {
      scriptsInspected,
      requestsWithScripts: requestSummaries.length,
      brunoAssertionsGenerated,
      hurlCapturesGenerated,
      hurlAssertionsGenerated,
      workflowTransitionsCount,
      manualReviewCount: manualReviewItems.length,
    },
    requests: requestSummaries,
    manualReviewItems,
  };
}
