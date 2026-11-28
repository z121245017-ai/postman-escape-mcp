/**
 * postman-escape-mcp — Zero-Dependency Open-Core Postman / HAR -> Bruno (.bru) & Hurl (.hurl) Compiler
 * Runs identically in Node.js (>=18) and offline modern browsers with zero external packages.
 */

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

const PLACEHOLDER_VALUE_RE =
  /^(?:your[_-]?.*|replace[_-]?me.*|changeme.*|example.*|sample.*|dummy.*|placeholder.*|<[^>]+>|\$\{[A-Za-z0-9_]+\}|null|undefined|none|todo|xxx+|0000+)$/i;

const PURE_TEMPLATE_RE = /^\s*\{\{[^{}]+\}\}\s*$/;

export const SECRET_KEY_NAME_RE =
  /(?:secret|token|password|passwd|pwd|api[_.-]?key|private[_.-]?key|client[_.-]?secret|cookie|session[_.-]?id|jwt|bearer|auth[_.-]?key|access[_.-]?key)/i;

export const SENSITIVE_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'api-key',
  'apikey',
  'x-auth-token',
  'x-access-token',
  'x-secret-key',
  'cookie',
  'set-cookie',
]);

export const SENSITIVE_QUERY_NAMES = new Set([
  'access_token',
  'refresh_token',
  'api_key',
  'apikey',
  'token',
  'auth_token',
  'client_secret',
  'password',
  'secret',
  'jwt',
  'signature',
  'sig',
]);

export const SENSITIVE_BODY_KEYS_RE =
  /^(?:client_secret|api_key|apikey|secret_key|private_key|access_token|refresh_token|auth_token|jwt_token)$/i;

export const TOKEN_PATTERNS = [
  { kind: 'jwt_token', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/ },
  { kind: 'aws_access_key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { kind: 'stripe_secret_key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\b/ },
  { kind: 'ai_provider_key', re: /\bsk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,}\b/ },
  { kind: 'github_pat', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/ },
  {
    kind: 'saas_api_token',
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b|\bglpat-[A-Za-z0-9_-]{16,}\b|\bAIza[0-9A-Za-z_-]{30,}\b/,
  },
];

export const MANUAL_REVIEW_RULES = [
  {
    id: 'PM_SEND_REQUEST',
    re: /\bpm\.sendRequest\s*\(/,
    reason: 'Dynamic callback sub-request pm.sendRequest(...) cannot be deterministically flattened into static Hurl or synchronous Bruno blocks; rewrite with Bruno await axios(...) or an explicit chained request.',
  },
  {
    id: 'SANDBOX_CRYPTOJS',
    re: /\bCryptoJS\b|\brequire\s*\(\s*['"]crypto-js['"]\s*\)/,
    reason: 'Postman CryptoJS sandbox global requires node:crypto in Bruno and an external signing step in Hurl.',
  },
  {
    id: 'SANDBOX_DOM_PARSER',
    re: /\b(?:cheerio|xml2Json|tv4)\b|\brequire\s*\(\s*['"](?:cheerio|xml2js|tv4)['"]\s*\)/,
    reason: 'Legacy Postman sandbox helper (cheerio/xml2Json/tv4) is not bundled in clean Bruno/Hurl runtimes; migrate to XPath/JSONPath assertions.',
  },
  {
    id: 'SANDBOX_MOMENT_LODASH',
    re: /\brequire\s*\(\s*['"](?:moment|lodash)['"]\s*\)|\bmoment\s*\(/,
    reason: 'Postman moment/lodash sandbox dependency should be replaced with native JavaScript Date/Array methods.',
  },
  {
    id: 'PM_VISUALIZER',
    re: /\bpm\.visualizer\.set\s*\(/,
    reason: 'Postman HTML visualizer template has no direct equivalent in Git-based Bruno/Hurl files.',
  },
  {
    id: 'PM_SKIP_REQUEST',
    re: /\bpm\.execution\.skipRequest\s*\(/,
    reason: 'pm.execution.skipRequest() dynamic skip requires conditional CLI orchestration or Bruno folder runner guards.',
  },
];

export function slugify(input, fallback = 'item') {
  const s = String(input || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return s || fallback;
}

export function createVarRegistry() {
  return {
    rawToNorm: new Map(),
    normToRaw: new Map(),
    entries: new Map(),
    rewrittenOccurrences: 0,
  };
}

export function normalizeVarName(rawName, registry, source = 'reference') {
  const trimmed = String(rawName ?? '').trim();
  if (!trimmed) return 'unnamed_var';
  if (trimmed.startsWith('$')) {
    return trimmed;
  }
  if (registry.rawToNorm.has(trimmed)) {
    const norm = registry.rawToNorm.get(trimmed);
    const entry = registry.entries.get(trimmed);
    entry.count += 1;
    entry.sources.add(source);
    if (norm !== trimmed) registry.rewrittenOccurrences += 1;
    return norm;
  }

  let candidate = trimmed
    .replace(/[^A-Za-z0-9_]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^_+|_+$/g, '');
  if (!candidate) candidate = 'var_item';
  if (/^[0-9]/.test(candidate)) candidate = `v_${candidate}`;

  let finalName = candidate;
  let suffix = 2;
  while (registry.normToRaw.has(finalName) && registry.normToRaw.get(finalName) !== trimmed) {
    finalName = `${candidate}_${suffix++}`;
  }

  registry.rawToNorm.set(trimmed, finalName);
  registry.normToRaw.set(finalName, trimmed);
  registry.entries.set(trimmed, {
    original: trimmed,
    normalized: finalName,
    changed: finalName !== trimmed,
    count: 1,
    sources: new Set([source]),
  });
  if (finalName !== trimmed) {
    registry.rewrittenOccurrences += 1;
  }
  return finalName;
}

export function rewriteTemplateVars(input, registry, source = 'template') {
  const str = String(input ?? '');
  if (!str.includes('{{')) return str;
  return str.replace(/\{\{\s*([^{}]+?)\s*\}\}/g, (full, inner) => {
    const trimmed = inner.trim();
    if (!trimmed) return full;
    if (trimmed.startsWith('$')) return `{{${trimmed}}}`;
    const norm = normalizeVarName(trimmed, registry, source);
    return `{{${norm}}}`;
  });
}

export function isSafeNonSecretValue(val) {
  const s = String(val ?? '').trim();
  if (!s) return true;
  if (PURE_TEMPLATE_RE.test(s)) return true;
  if (PLACEHOLDER_VALUE_RE.test(s)) return true;
  return false;
}

export function detectTokenKind(value) {
  const s = String(value ?? '').trim();
  if (!s || isSafeNonSecretValue(s)) return null;
  for (const { kind, re } of TOKEN_PATTERNS) {
    if (re.test(s)) return kind;
  }
  return null;
}

export function createSecretVault(varRegistry, onSecretDetected = null) {
  const rawValueToVar = new Map();
  const secretVarNames = new Set();
  const findings = [];

  function registerSecret({ rawSecret, suggestedName, kind, sourceFile, location }) {
    const cleanSecret = String(rawSecret ?? '').trim();
    let varName;
    if (cleanSecret && rawValueToVar.has(cleanSecret)) {
      varName = rawValueToVar.get(cleanSecret);
    } else {
      varName = normalizeVarName(suggestedName, varRegistry, 'secret-vault');
      if (cleanSecret) rawValueToVar.set(cleanSecret, varName);
    }
    secretVarNames.add(varName);
    findings.push({
      kind,
      secretVar: varName,
      sourceFile,
      location,
    });
    if (typeof onSecretDetected === 'function' && cleanSecret) {
      onSecretDetected({ rawSecret: cleanSecret, kind, secretVar: varName, sourceFile, location });
    }
    return varName;
  }

  function scrubHeader({ key, value, sourceFile, requestName }) {
    const rawKey = String(key ?? '').trim();
    const lowerKey = rawKey.toLowerCase();
    const valStr = String(value ?? '');
    if (!valStr.trim() || isSafeNonSecretValue(valStr)) {
      return rewriteTemplateVars(valStr, varRegistry, `header:${requestName}`);
    }

    const bearerMatch = valStr.match(/^\s*Bearer\s+(.+?)\s*$/i);
    if (bearerMatch) {
      const tok = bearerMatch[1].trim();
      if (isSafeNonSecretValue(tok)) {
        return `Bearer ${rewriteTemplateVars(tok, varRegistry, `header:${requestName}`)}`;
      }
      const detected = detectTokenKind(tok) || 'bearer_token';
      const vName = registerSecret({
        rawSecret: tok,
        suggestedName: detected === 'jwt_token' ? 'auth_jwt_token' : 'auth_bearer_token',
        kind: detected,
        sourceFile,
        location: `${requestName} -> header "${rawKey}"`,
      });
      return `Bearer {{${vName}}}`;
    }

    const basicMatch = valStr.match(/^\s*Basic\s+(.+?)\s*$/i);
    if (basicMatch) {
      const cred = basicMatch[1].trim();
      if (isSafeNonSecretValue(cred)) {
        return `Basic ${rewriteTemplateVars(cred, varRegistry, `header:${requestName}`)}`;
      }
      const vName = registerSecret({
        rawSecret: cred,
        suggestedName: 'basic_auth_credentials',
        kind: 'basic_auth',
        sourceFile,
        location: `${requestName} -> header "${rawKey}"`,
      });
      return `Basic {{${vName}}}`;
    }

    if (lowerKey === 'cookie' || lowerKey === 'set-cookie') {
      const vName = registerSecret({
        rawSecret: valStr,
        suggestedName: lowerKey === 'cookie' ? 'session_cookie' : 'response_set_cookie',
        kind: 'cookie_header',
        sourceFile,
        location: `${requestName} -> header "${rawKey}"`,
      });
      return `{{${vName}}}`;
    }

    const tokenKind = detectTokenKind(valStr);
    if (tokenKind || SENSITIVE_HEADER_NAMES.has(lowerKey)) {
      const vName = registerSecret({
        rawSecret: valStr,
        suggestedName: lowerKey === 'authorization' ? 'auth_token' : `secret_${rawKey}`,
        kind: tokenKind || (lowerKey.includes('api') ? 'api_key_header' : 'sensitive_header'),
        sourceFile,
        location: `${requestName} -> header "${rawKey}"`,
      });
      return `{{${vName}}}`;
    }

    return rewriteTemplateVars(valStr, varRegistry, `header:${requestName}`);
  }

  function scrubQueryParam({ key, value, sourceFile, requestName }) {
    const rawKey = String(key ?? '').trim();
    const valStr = String(value ?? '');
    if (!valStr.trim() || isSafeNonSecretValue(valStr)) {
      return rewriteTemplateVars(valStr, varRegistry, `query:${requestName}`);
    }
    const tokenKind = detectTokenKind(valStr);
    if (tokenKind || SENSITIVE_QUERY_NAMES.has(rawKey.toLowerCase())) {
      const vName = registerSecret({
        rawSecret: valStr,
        suggestedName: `query_${rawKey}`,
        kind: tokenKind || 'sensitive_query_param',
        sourceFile,
        location: `${requestName} -> query "${rawKey}"`,
      });
      return `{{${vName}}}`;
    }
    return rewriteTemplateVars(valStr, varRegistry, `query:${requestName}`);
  }

  function scrubInlineTokensInString(str, { sourceFile, location, suggestedPrefix = 'inline_secret' }) {
    let out = String(str ?? '');
    for (const { kind, re } of TOKEN_PATTERNS) {
      const globalRe = new RegExp(re.source, 'g');
      out = out.replace(globalRe, (matched) => {
        if (isSafeNonSecretValue(matched)) return matched;
        const vName = registerSecret({
          rawSecret: matched,
          suggestedName: `${suggestedPrefix}_${kind}`,
          kind,
          sourceFile,
          location,
        });
        return `{{${vName}}}`;
      });
    }
    return rewriteTemplateVars(out, varRegistry, location);
  }

  function scrubBodyValue(node, { sourceFile, requestName, pathLabel = 'body' }) {
    if (typeof node === 'string') {
      return scrubInlineTokensInString(node, {
        sourceFile,
        location: `${requestName} -> ${pathLabel}`,
        suggestedPrefix: 'body',
      });
    }
    if (Array.isArray(node)) {
      return node.map((item, idx) =>
        scrubBodyValue(item, { sourceFile, requestName, pathLabel: `${pathLabel}[${idx}]` })
      );
    }
    if (node && typeof node === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        if (typeof v === 'string' && !isSafeNonSecretValue(v)) {
          const tokenKind = detectTokenKind(v);
          if (tokenKind || SENSITIVE_BODY_KEYS_RE.test(k)) {
            const vName = registerSecret({
              rawSecret: v,
              suggestedName: `body_${k}`,
              kind: tokenKind || 'sensitive_body_field',
              sourceFile,
              location: `${requestName} -> ${pathLabel}.${k}`,
            });
            out[k] = `{{${vName}}}`;
            continue;
          }
        }
        out[k] = scrubBodyValue(v, { sourceFile, requestName, pathLabel: `${pathLabel}.${k}` });
      }
      return out;
    }
    return node;
  }

  function classifyVariable({ rawKey, rawValue, explicitSecretType, sourceFile, scopeLabel }) {
    const normKey = normalizeVarName(rawKey, varRegistry, scopeLabel);
    const valStr = String(rawValue ?? '');
    const tokenKind = detectTokenKind(valStr);
    const nameLooksSecret = SECRET_KEY_NAME_RE.test(rawKey);
    const isSecret = Boolean(explicitSecretType || tokenKind || nameLooksSecret);

    if (isSecret) {
      secretVarNames.add(normKey);
      if (valStr.trim() && !isSafeNonSecretValue(valStr)) {
        const cleanSecret = valStr.trim();
        rawValueToVar.set(cleanSecret, normKey);
        const resolvedKind = tokenKind || (explicitSecretType ? 'env_secret_var' : 'sensitive_var_value');
        const loc = `${scopeLabel} -> variable "${rawKey}"`;
        findings.push({
          kind: resolvedKind,
          secretVar: normKey,
          sourceFile,
          location: loc,
        });
        if (typeof onSecretDetected === 'function') {
          onSecretDetected({
            rawSecret: cleanSecret,
            kind: resolvedKind,
            secretVar: normKey,
            sourceFile,
            location: loc,
          });
        }
      }
      return { normKey, isSecret: true, value: '' };
    }
    return {
      normKey,
      isSecret: false,
      value: rewriteTemplateVars(valStr, varRegistry, scopeLabel),
    };
  }

  return {
    secretVarNames,
    findings,
    registerSecret,
    scrubHeader,
    scrubQueryParam,
    scrubInlineTokensInString,
    scrubBodyValue,
    classifyVariable,
  };
}

/**
 * Safely resolves enabled/disabled flags across Postman v2.0/v2.1 & Environment entries.
 * Fixes usebruno/bruno#8680 where `"enabled": null` crashes or drops items during import.
 */
function resolveEnabledState(entry, stats) {
  if (!entry || typeof entry !== 'object') return true;
  if (entry.enabled === null || entry.disabled === null) {
    stats.nullEnabledRepaired += 1;
  }
  if (entry.disabled === true) return false;
  if (entry.enabled === false) return false;
  return true;
}

function dotPathToOptionalChain(dotPath) {
  const parts = String(dotPath)
    .split('.')
    .map((p) => p.trim())
    .filter(Boolean);
  return parts
    .map((seg) => (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(seg) ? seg : `[${JSON.stringify(seg)}]`))
    .join('?.');
}

function jsExprToJsonPath(expr, jsonAliases) {
  const trimmed = String(expr ?? '').trim();
  if (!trimmed) return null;

  let rest = null;
  const directMatch = trimmed.match(/^pm\.response\.json\(\)\s*(\.|\[)(.+)$/);
  if (directMatch) {
    rest = `${directMatch[1]}${directMatch[2]}`;
  } else {
    for (const alias of jsonAliases) {
      const escaped = alias.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const m = trimmed.match(new RegExp(`^${escaped}\\s*(\\.|\\[)(.+)$`));
      if (m) {
        rest = `${m[1]}${m[2]}`;
        break;
      }
    }
  }
  if (!rest) return null;
  if (/[()+\-*/?:|&=<>!]/.test(rest)) return null;
  const normalized = rest.replace(/\?\./g, '.').replace(/\['([^']+)'\]/g, '.$1').replace(/\["([^"]+)"\]/g, '.$1');
  if (!/^(\.[A-Za-z_$][A-Za-z0-9_$]*|\[\d+\])+$/.test(normalized)) return null;
  return `$${normalized}`;
}

export function transpilePostmanScript({
  exec,
  phase,
  sourceFile,
  requestName,
  varRegistry,
}) {
  const rawText = Array.isArray(exec) ? exec.join('\n') : String(exec ?? '');
  if (!rawText.trim()) {
    return {
      preRequestLines: [],
      postResponseLines: [],
      testLines: [],
      brunoAsserts: [],
      hurlCaptures: [],
      hurlAsserts: [],
      exactStatus: null,
      manualReviewItems: [],
      nextRequests: [],
    };
  }

  const rawLines = rawText.replace(/\r\n/g, '\n').split('\n');
  const manualReviewItems = [];
  const nextRequests = [];
  const brunoAsserts = [];
  const hurlCaptures = [];
  const hurlAsserts = [];
  const jsonAliases = new Set();
  let exactStatus = null;

  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const line = rawLines[idx];
    const lineNo = idx + 1;
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('//')) continue;

    for (const rule of MANUAL_REVIEW_RULES) {
      if (rule.re.test(line)) {
        manualReviewItems.push({
          sourceFile,
          requestName,
          phase,
          line: lineNo,
          ruleId: rule.id,
          snippet: trimmed.slice(0, 120),
          reason: rule.reason,
        });
      }
    }

    const aliasMatch = line.match(
      /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:pm\.response\.json\(\)|JSON\.parse\(\s*responseBody\s*\))/
    );
    if (aliasMatch) {
      jsonAliases.add(aliasMatch[1]);
    }

    const nextReqMatch = line.match(
      /\b(?:postman|pm\.execution)\.setNextRequest\(\s*(null|['"]([^'"]+)['"]|([^)]+))\s*\)/
    );
    if (nextReqMatch) {
      if (nextReqMatch[1] === 'null') {
        nextRequests.push({ target: null, line: lineNo });
      } else if (nextReqMatch[2]) {
        nextRequests.push({ target: nextReqMatch[2], line: lineNo });
      } else {
        manualReviewItems.push({
          sourceFile,
          requestName,
          phase,
          line: lineNo,
          ruleId: 'DYNAMIC_SET_NEXT_REQUEST',
          snippet: trimmed.slice(0, 120),
          reason: 'Computed expression inside setNextRequest(...) cannot be statically wired in Hurl CI suites.',
        });
      }
    }

    if (phase === 'test') {
      const statusHave = line.match(/\bpm\.response\.to\.have\.status\(\s*(\d{3})\s*\)/);
      if (statusHave) {
        const code = Number(statusHave[1]);
        exactStatus = exactStatus ?? code;
        brunoAsserts.push(`res.status: eq ${code}`);
        hurlAsserts.push(`status == ${code}`);
      }

      const statusEq = line.match(
        /\bpm\.expect\(\s*pm\.response\.code\s*\)\.to\.(?:be\.)?(?:equal|eql)\(\s*(\d{3})\s*\)/
      );
      if (statusEq) {
        const code = Number(statusEq[1]);
        exactStatus = exactStatus ?? code;
        brunoAsserts.push(`res.status: eq ${code}`);
        hurlAsserts.push(`status == ${code}`);
      }

      const statusOneOf = line.match(
        /\bpm\.expect\(\s*pm\.response\.code\s*\)\.to\.be\.oneOf\(\s*\[([^\]]+)\]\s*\)/
      );
      if (statusOneOf) {
        const nums = statusOneOf[1]
          .split(',')
          .map((n) => Number(n.trim()))
          .filter((n) => Number.isFinite(n))
          .sort((a, b) => a - b);
        if (nums.length > 0) {
          hurlAsserts.push(`status >= ${nums[0]}`);
          hurlAsserts.push(`status <= ${nums[nums.length - 1]}`);
        }
      }

      if (/\bpm\.response\.to\.be\.(?:ok|success)\b/.test(line)) {
        hurlAsserts.push('status >= 200');
        hurlAsserts.push('status < 300');
      }

      const durMatch = line.match(
        /\bpm\.expect\(\s*pm\.response\.responseTime\s*\)\.to\.be\.(?:below|lessThan)\(\s*(\d+)\s*\)/
      );
      if (durMatch) {
        brunoAsserts.push(`res.responseTime: lt ${durMatch[1]}`);
        hurlAsserts.push(`duration < ${durMatch[1]}`);
      }

      const hdrValMatch = line.match(
        /\bpm\.response\.to\.have\.header\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]\s*\)/
      );
      if (hdrValMatch) {
        hurlAsserts.push(`header "${hdrValMatch[1]}" contains "${hdrValMatch[2]}"`);
      } else {
        const hdrExistsMatch = line.match(/\bpm\.response\.to\.have\.header\(\s*['"]([^'"]+)['"]\s*\)/);
        if (hdrExistsMatch) {
          brunoAsserts.push(`res.headers['${hdrExistsMatch[1].toLowerCase()}']: isDefined`);
          hurlAsserts.push(`header "${hdrExistsMatch[1]}" exists`);
        }
      }

      const hdrIncludeMatch = line.match(
        /\bpm\.expect\(\s*pm\.response\.headers\.get\(\s*['"]([^'"]+)['"]\s*\)\s*\)\.to\.include\(\s*['"]([^'"]+)['"]\s*\)/
      );
      if (hdrIncludeMatch) {
        hurlAsserts.push(`header "${hdrIncludeMatch[1]}" contains "${hdrIncludeMatch[2]}"`);
      }

      const jsonBodyExists = line.match(/\bpm\.response\.to\.have\.jsonBody\(\s*['"]([^'"]+)['"]\s*\)/);
      if (jsonBodyExists) {
        hurlAsserts.push(`jsonpath "$.${jsonBodyExists[1]}" exists`);
      }

      const expectMatch = line.match(/\bpm\.expect\(\s*([^)]+?)\s*\)\.to\.(.+?);?\s*$/);
      if (expectMatch) {
        const subject = expectMatch[1].trim();
        const chain = expectMatch[2].trim();
        const jp = jsExprToJsonPath(subject, jsonAliases);
        if (jp) {
          const eqLit = chain.match(/^(?:be\.)?(?:equal|eql)\(\s*(['"][^'"]*['"]|\d+|true|false|null)\s*\)/);
          const incLit = chain.match(/^include\(\s*(['"][^'"]*['"])\s*\)/);
          const lenLit = chain.match(/^have\.lengthOf\(\s*(\d+)\s*\)/);
          if (eqLit) {
            const lit = eqLit[1].startsWith("'")
              ? JSON.stringify(eqLit[1].slice(1, -1))
              : eqLit[1];
            hurlAsserts.push(`jsonpath "${jp}" == ${lit}`);
          } else if (incLit) {
            const lit = incLit[1].startsWith("'")
              ? JSON.stringify(incLit[1].slice(1, -1))
              : incLit[1];
            hurlAsserts.push(`jsonpath "${jp}" contains ${lit}`);
          } else if (lenLit) {
            hurlAsserts.push(`jsonpath "${jp}" count == ${lenLit[1]}`);
          } else if (
            /^(?:exist|be\.ok|not\.be\.undefined|not\.be\.null|be\.a\(\s*['"]string['"]\s*\)|be\.an?\(\s*['"](?:object|array|number|boolean)['"]\s*\))/.test(
              chain
            )
          ) {
            hurlAsserts.push(`jsonpath "${jp}" exists`);
          }
        }
      }

      const setVarMatch = line.match(
        /\bpm\.(?:environment|collectionVariables|variables|globals)\.set\(\s*['"]([^'"]+)['"]\s*,\s*(.+)\)\s*;?\s*$/
      );
      if (setVarMatch) {
        const normTarget = normalizeVarName(setVarMatch[1], varRegistry, `script:${requestName}`);
        const rhs = setVarMatch[2].trim();
        const jp = jsExprToJsonPath(rhs, jsonAliases);
        const hdrGet = rhs.match(/^pm\.response\.headers\.get\(\s*['"]([^'"]+)['"]\s*\)$/);
        if (jp) {
          hurlCaptures.push(`${normTarget}: jsonpath "${jp}"`);
        } else if (hdrGet) {
          hurlCaptures.push(`${normTarget}: header "${hdrGet[1]}"`);
        }
      }
    }
  }

  function rewriteJsLine(line, lineNo) {
    let out = rewriteTemplateVars(line, varRegistry, `script:${requestName}`);

    out = out.replace(
      /\b(pm\.(?:environment|collectionVariables|variables|globals)\.(?:get|set|unset)|postman\.(?:getEnvironmentVariable|setEnvironmentVariable|clearEnvironmentVariable))\(\s*(['"])([^'"]+)\2/g,
      (_m, fn, quote, varName) => {
        const norm = normalizeVarName(varName, varRegistry, `script:${requestName}`);
        return `${fn}(${quote}${norm}${quote}`;
      }
    );

    out = out
      .replace(/\bpm\.environment\.get\(/g, 'bru.getEnvVar(')
      .replace(/\bpm\.environment\.set\(/g, 'bru.setEnvVar(')
      .replace(/\bpm\.environment\.unset\(/g, 'bru.deleteEnvVar(')
      .replace(/\bpm\.collectionVariables\.get\(/g, 'bru.getCollectionVar(')
      .replace(/\bpm\.collectionVariables\.set\(/g, 'bru.setCollectionVar(')
      .replace(/\bpm\.collectionVariables\.unset\(/g, 'bru.deleteCollectionVar(')
      .replace(/\bpm\.variables\.get\(/g, 'bru.getVar(')
      .replace(/\bpm\.variables\.set\(/g, 'bru.setVar(')
      .replace(/\bpm\.globals\.get\(/g, 'bru.getGlobalEnvVar(')
      .replace(/\bpm\.globals\.set\(/g, 'bru.setGlobalEnvVar(')
      .replace(/\bpm\.globals\.unset\(/g, 'bru.deleteGlobalEnvVar(')
      .replace(/\bpostman\.getEnvironmentVariable\(/g, 'bru.getEnvVar(')
      .replace(/\bpostman\.setEnvironmentVariable\(/g, 'bru.setEnvVar(')
      .replace(/\bpostman\.clearEnvironmentVariable\(/g, 'bru.deleteEnvVar(')
      .replace(/\b(?:postman|pm\.execution)\.setNextRequest\(/g, 'bru.setNextRequest(')
      .replace(/\bpm\.response\.to\.have\.status\(\s*([^)]+?)\s*\)/g, 'expect(res.getStatus()).to.equal($1)')
      .replace(/\bpm\.response\.to\.be\.(?:ok|success)\b/g, 'expect(res.getStatus()).to.be.within(200, 299)')
      .replace(
        /\bpm\.response\.to\.have\.header\(\s*(['"][^'"]+['"])\s*,\s*([^)]+?)\s*\)/g,
        'expect(res.getHeader($1)).to.include($2)'
      )
      .replace(/\bpm\.response\.to\.have\.header\(\s*(['"][^'"]+['"])\s*\)/g, 'expect(res.getHeader($1)).to.be.ok')
      .replace(/\bpm\.response\.to\.have\.jsonBody\(\s*['"]([^'"]+)['"]\s*\)/g, (_m, pathExpr) => {
        return `expect(res.getBody()?.${dotPathToOptionalChain(pathExpr)}).to.not.be.undefined`;
      })
      .replace(/\bpm\.response\.json\(\)/g, 'res.getBody()')
      .replace(/\bJSON\.parse\(\s*responseBody\s*\)/g, 'res.getBody()')
      .replace(
        /\bpm\.response\.text\(\)/g,
        "(typeof res.getBody() === 'string' ? res.getBody() : JSON.stringify(res.getBody()))"
      )
      .replace(/\bpm\.response\.code\b/g, 'res.getStatus()')
      .replace(/\bpm\.response\.responseTime\b/g, 'res.getResponseTime()')
      .replace(/\bpm\.response\.headers\.get\(/g, 'res.getHeader(')
      .replace(
        /\bpm\.request\.headers\.(?:add|upsert)\(\s*\{\s*key\s*:\s*([^,]+),\s*value\s*:\s*([^}]+?)\s*\}\s*\)/g,
        'req.setHeader($1, $2)'
      )
      .replace(/\bpm\.expect\(/g, 'expect(')
      .replace(/\bpm\.test\(/g, 'test(')
      .replace(
        /^\s*tests\[\s*(['"][^'"]+['"])\s*\]\s*=\s*responseCode\.code\s*===?\s*(\d+)\s*;?\s*$/,
        'test($1, () => { expect(res.getStatus()).to.equal($2); });'
      );

    const hitManual = manualReviewItems.find((m) => m.line === lineNo);
    if (hitManual) {
      return `// [MANUAL_REVIEW ${hitManual.ruleId} L${lineNo}] ${out.trimStart()}`;
    }
    return out;
  }

  const rewrittenLines = rawLines.map((l, idx) => rewriteJsLine(l, idx + 1));

  if (phase === 'prerequest') {
    return {
      preRequestLines: rewrittenLines,
      postResponseLines: [],
      testLines: [],
      brunoAsserts: [],
      hurlCaptures: [],
      hurlAsserts: [],
      exactStatus: null,
      manualReviewItems,
      nextRequests,
    };
  }

  // Split post-response script into `script:post-response` vs `tests` cleanly without breaking lexical scope
  const hasTestBlocks = rewrittenLines.some((l) => /\btest\s*\(/.test(l));
  if (!hasTestBlocks) {
    return {
      preRequestLines: [],
      postResponseLines: rewrittenLines,
      testLines: [],
      brunoAsserts: [...new Set(brunoAsserts)],
      hurlCaptures: [...new Set(hurlCaptures)],
      hurlAsserts: [...new Set(hurlAsserts)],
      exactStatus,
      manualReviewItems,
      nextRequests,
    };
  }

  const sharedDecls = [];
  const postLines = [];
  const testOnlyLines = [];
  let testDepth = 0;
  let insideTest = false;

  for (const line of rewrittenLines) {
    if (!insideTest && /\btest\s*\(/.test(line)) {
      insideTest = true;
    }
    if (insideTest) {
      testOnlyLines.push(line);
      for (const ch of line) {
        if (ch === '{') testDepth += 1;
        else if (ch === '}') testDepth -= 1;
      }
      if (testDepth <= 0) {
        insideTest = false;
        testDepth = 0;
      }
    } else {
      if (/\b(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*res\.getBody\(\)/.test(line)) {
        sharedDecls.push(line);
      } else if (line.trim()) {
        postLines.push(line);
      }
    }
  }

  const finalPostLines = postLines.length > 0 ? [...sharedDecls, ...postLines] : [];
  const finalTestLines = testOnlyLines.length > 0 ? [...sharedDecls, ...testOnlyLines] : [];

  return {
    preRequestLines: [],
    postResponseLines: finalPostLines,
    testLines: finalTestLines,
    brunoAsserts: [...new Set(brunoAsserts)],
    hurlCaptures: [...new Set(hurlCaptures)],
    hurlAsserts: [...new Set(hurlAsserts)],
    exactStatus,
    manualReviewItems,
    nextRequests,
  };
}

function parsePostmanUrl(urlField, { stats, secretVault, varRegistry, sourceFile, requestName }) {
  if (!urlField) {
    return { rawUrl: 'https://example.invalid', baseUrl: 'https://example.invalid', queryParams: [], pathVars: [] };
  }

  if (typeof urlField === 'string') {
    const [beforeHash] = urlField.split('#');
    const qIdx = beforeHash.indexOf('?');
    if (qIdx === -1) {
      const clean = rewriteTemplateVars(beforeHash, varRegistry, `url:${requestName}`);
      return { rawUrl: clean, baseUrl: clean, queryParams: [], pathVars: [] };
    }
    const basePart = rewriteTemplateVars(beforeHash.slice(0, qIdx), varRegistry, `url:${requestName}`);
    const queryStr = beforeHash.slice(qIdx + 1);
    const queryParams = queryStr
      .split('&')
      .filter(Boolean)
      .map((pair) => {
        const eq = pair.indexOf('=');
        const rawK = eq === -1 ? pair : pair.slice(0, eq);
        const rawV = eq === -1 ? '' : pair.slice(eq + 1);
        let decodedK = rawK;
        let decodedV = rawV;
        try {
          if (!rawK.includes('{{')) decodedK = decodeURIComponent(rawK);
          if (!rawV.includes('{{')) decodedV = decodeURIComponent(rawV);
        } catch {}
        const cleanKey = rewriteTemplateVars(decodedK, varRegistry, `query:${requestName}`);
        const cleanVal = secretVault.scrubQueryParam({
          key: cleanKey,
          value: decodedV,
          sourceFile,
          requestName,
        });
        return { key: cleanKey, value: cleanVal, enabled: true };
      });
    const rebuiltQuery = queryParams.map((q) => `${q.key}=${q.value}`).join('&');
    return {
      rawUrl: rebuiltQuery ? `${basePart}?${rebuiltQuery}` : basePart,
      baseUrl: basePart,
      queryParams,
      pathVars: [],
    };
  }

  let basePart = '';
  if (typeof urlField.raw === 'string' && urlField.raw.trim()) {
    const [beforeHash] = urlField.raw.split('#');
    const qIdx = beforeHash.indexOf('?');
    basePart = qIdx === -1 ? beforeHash : beforeHash.slice(0, qIdx);
  } else {
    const proto = urlField.protocol ? `${urlField.protocol}://` : '';
    const host = Array.isArray(urlField.host) ? urlField.host.join('.') : String(urlField.host ?? '');
    const port = urlField.port ? `:${urlField.port}` : '';
    const p = Array.isArray(urlField.path)
      ? urlField.path.join('/')
      : String(urlField.path ?? '').replace(/^\/+/, '');
    basePart = `${proto}${host}${port}${p ? `/${p}` : ''}`;
  }
  basePart = rewriteTemplateVars(basePart, varRegistry, `url:${requestName}`);

  const queryParams = [];
  if (Array.isArray(urlField.query)) {
    for (const q of urlField.query) {
      if (!q || q.key == null || String(q.key).trim() === '') continue;
      const enabled = resolveEnabledState(q, stats);
      const cleanKey = rewriteTemplateVars(String(q.key).trim(), varRegistry, `query:${requestName}`);
      const cleanVal = secretVault.scrubQueryParam({
        key: cleanKey,
        value: q.value ?? '',
        sourceFile,
        requestName,
      });
      queryParams.push({ key: cleanKey, value: cleanVal, enabled });
    }
  } else if (typeof urlField.raw === 'string' && urlField.raw.includes('?')) {
    return parsePostmanUrl(urlField.raw, { stats, secretVault, varRegistry, sourceFile, requestName });
  }

  const pathVars = [];
  if (Array.isArray(urlField.variable)) {
    for (const pv of urlField.variable) {
      if (!pv || pv.key == null || String(pv.key).trim() === '') continue;
      const enabled = resolveEnabledState(pv, stats);
      const cleanKey = rewriteTemplateVars(String(pv.key).trim(), varRegistry, `pathvar:${requestName}`);
      const cleanVal = secretVault.scrubInlineTokensInString(String(pv.value ?? ''), {
        sourceFile,
        location: `${requestName} -> path variable "${cleanKey}"`,
        suggestedPrefix: `path_${cleanKey}`,
      });
      pathVars.push({ key: cleanKey, value: cleanVal, enabled });
    }
  }

  const activeQuery = queryParams.filter((q) => q.enabled);
  const rebuiltQuery = activeQuery.map((q) => `${q.key}=${q.value}`).join('&');
  return {
    rawUrl: rebuiltQuery ? `${basePart}?${rebuiltQuery}` : basePart,
    baseUrl: basePart,
    queryParams,
    pathVars,
  };
}

function parseHeaders(headerField, { stats, secretVault, varRegistry, sourceFile, requestName }) {
  const headers = [];
  if (!headerField) return headers;

  if (typeof headerField === 'string') {
    for (const line of headerField.split(/\r?\n/)) {
      const idx = line.indexOf(':');
      if (idx <= 0) continue;
      const key = line.slice(0, idx).trim();
      const value = line.slice(idx + 1).trim();
      headers.push({
        key: rewriteTemplateVars(key, varRegistry, `header:${requestName}`),
        value: secretVault.scrubHeader({ key, value, sourceFile, requestName }),
        enabled: true,
      });
    }
    return headers;
  }

  if (Array.isArray(headerField)) {
    for (const h of headerField) {
      if (!h || (h.key == null && h.name == null)) continue;
      const rawKey = String(h.key ?? h.name ?? '').trim();
      if (!rawKey || rawKey.startsWith(':')) continue; // skip HTTP/2 pseudo-headers from HAR
      const enabled = resolveEnabledState(h, stats);
      const cleanKey = rewriteTemplateVars(rawKey, varRegistry, `header:${requestName}`);
      const cleanVal = secretVault.scrubHeader({
        key: cleanKey,
        value: h.value ?? '',
        sourceFile,
        requestName,
      });
      headers.push({ key: cleanKey, value: cleanVal, enabled });
    }
  }
  return headers;
}

function kvArrayToMap(arr) {
  const map = {};
  if (!Array.isArray(arr)) return map;
  for (const item of arr) {
    if (item && item.key) map[item.key] = item.value ?? '';
  }
  return map;
}

function parseAuthBlock(authField, { secretVault, varRegistry, sourceFile, scopeName }) {
  if (!authField || typeof authField !== 'object' || !authField.type || authField.type === 'noauth') {
    return { type: 'none' };
  }
  const type = String(authField.type).toLowerCase();
  if (type === 'inherit') return { type: 'inherit' };

  if (type === 'bearer') {
    const kv = Array.isArray(authField.bearer) ? kvArrayToMap(authField.bearer) : authField.bearer || {};
    const rawToken = String(kv.token ?? '');
    let token = rewriteTemplateVars(rawToken, varRegistry, `auth:${scopeName}`);
    if (rawToken.trim() && !isSafeNonSecretValue(rawToken)) {
      const kind = detectTokenKind(rawToken) || 'bearer_token';
      const vName = secretVault.registerSecret({
        rawSecret: rawToken,
        suggestedName: kind === 'jwt_token' ? 'auth_jwt_token' : 'auth_bearer_token',
        kind,
        sourceFile,
        location: `${scopeName} -> auth.bearer`,
      });
      token = `{{${vName}}}`;
    }
    return { type: 'bearer', token };
  }

  if (type === 'basic') {
    const kv = Array.isArray(authField.basic) ? kvArrayToMap(authField.basic) : authField.basic || {};
    const username = rewriteTemplateVars(String(kv.username ?? ''), varRegistry, `auth:${scopeName}`);
    const rawPass = String(kv.password ?? '');
    let password = rewriteTemplateVars(rawPass, varRegistry, `auth:${scopeName}`);
    if (rawPass.trim() && !isSafeNonSecretValue(rawPass)) {
      const vName = secretVault.registerSecret({
        rawSecret: rawPass,
        suggestedName: 'basic_auth_password',
        kind: 'basic_auth_password',
        sourceFile,
        location: `${scopeName} -> auth.basic.password`,
      });
      password = `{{${vName}}}`;
    }
    return { type: 'basic', username, password };
  }

  if (type === 'apikey') {
    const kv = Array.isArray(authField.apikey) ? kvArrayToMap(authField.apikey) : authField.apikey || {};
    const key = rewriteTemplateVars(String(kv.key ?? 'x-api-key'), varRegistry, `auth:${scopeName}`);
    const placement = kv.in === 'query' ? 'query' : 'header';
    const rawVal = String(kv.value ?? '');
    let value = rewriteTemplateVars(rawVal, varRegistry, `auth:${scopeName}`);
    if (rawVal.trim() && !isSafeNonSecretValue(rawVal)) {
      const kind = detectTokenKind(rawVal) || 'api_key_auth';
      const vName = secretVault.registerSecret({
        rawSecret: rawVal,
        suggestedName: `auth_${key}`,
        kind,
        sourceFile,
        location: `${scopeName} -> auth.apikey "${key}"`,
      });
      value = `{{${vName}}}`;
    }
    return { type: 'apikey', key, value, placement };
  }

  return { type: 'none' };
}

function parseBody(bodyField, headers, { stats, secretVault, varRegistry, sourceFile, requestName }) {
  if (!bodyField || bodyField.disabled === true) return { mode: 'none' };

  const contentTypeHeader =
    headers.find((h) => h.enabled && h.key.toLowerCase() === 'content-type')?.value.toLowerCase() || '';

  if (bodyField.mode === 'raw') {
    const rawStr = String(bodyField.raw ?? '');
    if (!rawStr.trim()) return { mode: 'none' };
    const langHint = bodyField.options?.raw?.language?.toLowerCase() || '';
    const looksJson =
      langHint === 'json' ||
      contentTypeHeader.includes('json') ||
      /^[\s]*[\[{]/.test(rawStr);

    if (looksJson) {
      try {
        const parsed = JSON.parse(rawStr);
        const scrubbed = secretVault.scrubBodyValue(parsed, { sourceFile, requestName, pathLabel: 'body' });
        return { mode: 'json', text: JSON.stringify(scrubbed, null, 2) };
      } catch {
        // JSON with unquoted {{template}} expressions: scrub inline tokens + rewrite template vars
        const scrubbedRaw = secretVault.scrubInlineTokensInString(rawStr, {
          sourceFile,
          location: `${requestName} -> body(raw-json)`,
          suggestedPrefix: 'body',
        });
        return { mode: 'json', text: scrubbedRaw };
      }
    }

    const scrubbedText = secretVault.scrubInlineTokensInString(rawStr, {
      sourceFile,
      location: `${requestName} -> body(raw)`,
      suggestedPrefix: 'body',
    });
    const mode = langHint === 'xml' || contentTypeHeader.includes('xml') ? 'xml' : 'text';
    return { mode, text: scrubbedText };
  }

  if (bodyField.mode === 'urlencoded' && Array.isArray(bodyField.urlencoded)) {
    const fields = [];
    for (const item of bodyField.urlencoded) {
      if (!item || item.key == null || String(item.key).trim() === '') continue;
      const enabled = resolveEnabledState(item, stats);
      const key = rewriteTemplateVars(String(item.key).trim(), varRegistry, `form:${requestName}`);
      const valStr = String(item.value ?? '');
      let value = rewriteTemplateVars(valStr, varRegistry, `form:${requestName}`);
      if (!isSafeNonSecretValue(valStr) && (detectTokenKind(valStr) || SENSITIVE_BODY_KEYS_RE.test(key))) {
        const vName = secretVault.registerSecret({
          rawSecret: valStr,
          suggestedName: `form_${key}`,
          kind: detectTokenKind(valStr) || 'sensitive_form_field',
          sourceFile,
          location: `${requestName} -> form "${key}"`,
        });
        value = `{{${vName}}}`;
      }
      fields.push({ key, value, enabled });
    }
    return { mode: 'urlencoded', fields };
  }

  if (bodyField.mode === 'formdata' && Array.isArray(bodyField.formdata)) {
    const fields = [];
    for (const item of bodyField.formdata) {
      if (!item || item.key == null || String(item.key).trim() === '') continue;
      const enabled = resolveEnabledState(item, stats);
      const key = rewriteTemplateVars(String(item.key).trim(), varRegistry, `multipart:${requestName}`);
      if (item.type === 'file') {
        const src = Array.isArray(item.src) ? item.src[0] || '' : String(item.src ?? '');
        fields.push({ key, value: `@file(${src || 'upload.bin'})`, isFile: true, fileSrc: src || 'upload.bin', enabled });
      } else {
        const valStr = String(item.value ?? '');
        const value = secretVault.scrubInlineTokensInString(valStr, {
          sourceFile,
          location: `${requestName} -> multipart "${key}"`,
          suggestedPrefix: `multipart_${key}`,
        });
        fields.push({ key, value, isFile: false, enabled });
      }
    }
    return { mode: 'multipart', fields };
  }

  if (bodyField.mode === 'graphql' && bodyField.graphql) {
    const query = rewriteTemplateVars(String(bodyField.graphql.query ?? ''), varRegistry, `graphql:${requestName}`);
    let variables = String(bodyField.graphql.variables ?? '').trim();
    if (variables) {
      variables = secretVault.scrubInlineTokensInString(variables, {
        sourceFile,
        location: `${requestName} -> graphql.variables`,
        suggestedPrefix: 'gql_vars',
      });
    }
    return { mode: 'graphql', query, variables };
  }

  return { mode: 'none' };
}

function indentBlock(text, spaces = 2) {
  const pad = ' '.repeat(spaces);
  return String(text)
    .split('\n')
    .map((line) => (line.length > 0 ? `${pad}${line}` : ''))
    .join('\n');
}

function renderBrunoRequest(req) {
  const methodLower = req.method.toLowerCase();
  const bodyModeMap = {
    none: 'none',
    json: 'json',
    xml: 'xml',
    text: 'text',
    urlencoded: 'form-urlencoded',
    multipart: 'multipart-form',
    graphql: 'graphql',
  };
  const authModeMap = {
    none: 'none',
    inherit: 'inherit',
    bearer: 'bearer',
    basic: 'basic',
    apikey: 'apikey',
  };

  const parts = [];
  parts.push(
    `meta {\n  name: ${req.name}\n  type: http\n  seq: ${req.seq}\n}`
  );
  parts.push(
    `${methodLower} {\n  url: ${req.url.rawUrl}\n  body: ${bodyModeMap[req.body.mode] || 'none'}\n  auth: ${authModeMap[req.auth.type] || 'none'}\n}`
  );

  if (req.url.queryParams.length > 0) {
    const lines = req.url.queryParams.map((q) => `  ${q.enabled ? '' : '~'}${q.key}: ${q.value}`);
    parts.push(`params:query {\n${lines.join('\n')}\n}`);
  }

  if (req.url.pathVars.length > 0) {
    const lines = req.url.pathVars.map((p) => `  ${p.enabled ? '' : '~'}${p.key}: ${p.value}`);
    parts.push(`params:path {\n${lines.join('\n')}\n}`);
  }

  if (req.headers.length > 0) {
    const lines = req.headers.map((h) => `  ${h.enabled ? '' : '~'}${h.key}: ${h.value}`);
    parts.push(`headers {\n${lines.join('\n')}\n}`);
  }

  if (req.auth.type === 'bearer') {
    parts.push(`auth:bearer {\n  token: ${req.auth.token}\n}`);
  } else if (req.auth.type === 'basic') {
    parts.push(`auth:basic {\n  username: ${req.auth.username}\n  password: ${req.auth.password}\n}`);
  } else if (req.auth.type === 'apikey') {
    parts.push(
      `auth:apikey {\n  key: ${req.auth.key}\n  value: ${req.auth.value}\n  placement: ${req.auth.placement}\n}`
    );
  }

  if (req.body.mode === 'json') {
    parts.push(`body:json {\n${indentBlock(req.body.text, 2)}\n}`);
  } else if (req.body.mode === 'xml') {
    parts.push(`body:xml {\n${indentBlock(req.body.text, 2)}\n}`);
  } else if (req.body.mode === 'text') {
    parts.push(`body:text {\n${indentBlock(req.body.text, 2)}\n}`);
  } else if (req.body.mode === 'urlencoded' && req.body.fields.length > 0) {
    const lines = req.body.fields.map((f) => `  ${f.enabled ? '' : '~'}${f.key}: ${f.value}`);
    parts.push(`body:form-urlencoded {\n${lines.join('\n')}\n}`);
  } else if (req.body.mode === 'multipart' && req.body.fields.length > 0) {
    const lines = req.body.fields.map((f) => `  ${f.enabled ? '' : '~'}${f.key}: ${f.value}`);
    parts.push(`body:multipart-form {\n${lines.join('\n')}\n}`);
  } else if (req.body.mode === 'graphql') {
    parts.push(`body:graphql {\n${indentBlock(req.body.query, 2)}\n}`);
    if (req.body.variables) {
      parts.push(`body:graphql:vars {\n${indentBlock(req.body.variables, 2)}\n}`);
    }
  }

  if (req.scripts.brunoAsserts.length > 0) {
    const lines = req.scripts.brunoAsserts.map((a) => `  ${a}`);
    parts.push(`assert {\n${lines.join('\n')}\n}`);
  }

  if (req.scripts.preRequestLines.length > 0) {
    parts.push(`script:pre-request {\n${indentBlock(req.scripts.preRequestLines.join('\n'), 2)}\n}`);
  }

  if (req.scripts.postResponseLines.length > 0) {
    parts.push(`script:post-response {\n${indentBlock(req.scripts.postResponseLines.join('\n'), 2)}\n}`);
  }

  if (req.scripts.testLines.length > 0) {
    parts.push(`tests {\n${indentBlock(req.scripts.testLines.join('\n'), 2)}\n}`);
  }

  return `${parts.join('\n\n')}\n`;
}

function renderHurlRequest(req, inheritedAuth) {
  const effectiveAuth = req.auth.type === 'inherit' && inheritedAuth ? inheritedAuth : req.auth;
  const lines = [];
  lines.push(`# ${req.folderPath ? `${req.folderPath} / ` : ''}${req.name}`);
  lines.push(`${req.method.toUpperCase()} ${req.url.baseUrl}`);

  const activeHeaders = req.headers.filter((h) => h.enabled);
  const hasAuthHeader = activeHeaders.some((h) => h.key.toLowerCase() === 'authorization');
  for (const h of activeHeaders) {
    lines.push(`${h.key}: ${h.value}`);
  }
  if (!hasAuthHeader && effectiveAuth?.type === 'bearer') {
    lines.push(`Authorization: Bearer ${effectiveAuth.token}`);
  }
  if (effectiveAuth?.type === 'apikey' && effectiveAuth.placement === 'header') {
    const alreadyPresent = activeHeaders.some((h) => h.key.toLowerCase() === effectiveAuth.key.toLowerCase());
    if (!alreadyPresent) {
      lines.push(`${effectiveAuth.key}: ${effectiveAuth.value}`);
    }
  }

  const activeQuery = [...req.url.queryParams.filter((q) => q.enabled)];
  if (effectiveAuth?.type === 'apikey' && effectiveAuth.placement === 'query') {
    activeQuery.push({ key: effectiveAuth.key, value: effectiveAuth.value, enabled: true });
  }
  if (activeQuery.length > 0) {
    lines.push('[QueryStringParams]');
    for (const q of activeQuery) {
      lines.push(`${q.key}: ${q.value}`);
    }
  }

  if (effectiveAuth?.type === 'basic') {
    lines.push('[BasicAuth]');
    lines.push(`${effectiveAuth.username}: ${effectiveAuth.password}`);
  }

  if (req.body.mode === 'urlencoded') {
    const activeFields = req.body.fields.filter((f) => f.enabled);
    if (activeFields.length > 0) {
      lines.push('[FormParams]');
      for (const f of activeFields) {
        lines.push(`${f.key}: ${f.value}`);
      }
    }
  } else if (req.body.mode === 'multipart') {
    const activeFields = req.body.fields.filter((f) => f.enabled);
    if (activeFields.length > 0) {
      lines.push('[MultipartFormData]');
      for (const f of activeFields) {
        lines.push(f.isFile ? `${f.key}: file,${f.fileSrc};` : `${f.key}: ${f.value}`);
      }
    }
  } else if (req.body.mode === 'json' || req.body.mode === 'xml' || req.body.mode === 'text') {
    lines.push(req.body.text);
  } else if (req.body.mode === 'graphql') {
    const gqlPayload = { query: req.body.query };
    if (req.body.variables) {
      try {
        gqlPayload.variables = JSON.parse(req.body.variables);
      } catch {
        gqlPayload.variables = req.body.variables;
      }
    }
    lines.push(JSON.stringify(gqlPayload, null, 2));
  }

  lines.push('');
  lines.push(req.scripts.exactStatus ? `HTTP ${req.scripts.exactStatus}` : 'HTTP *');

  if (req.scripts.hurlCaptures.length > 0) {
    lines.push('[Captures]');
    for (const cap of req.scripts.hurlCaptures) {
      lines.push(cap);
    }
  }

  if (req.scripts.hurlAsserts.length > 0) {
    lines.push('[Asserts]');
    for (const a of req.scripts.hurlAsserts) {
      lines.push(a);
    }
  }

  return `${lines.join('\n')}\n`;
}

function renderBrunoEnvironment(envModel) {
  const parts = [];
  if (envModel.vars.length > 0) {
    const lines = envModel.vars.map((v) => `  ${v.enabled ? '' : '~'}${v.key}: ${v.value}`);
    parts.push(`vars {\n${lines.join('\n')}\n}`);
  } else {
    parts.push('vars {\n}');
  }

  if (envModel.secretKeys.length > 0) {
    const lines = envModel.secretKeys.map((k) => `  ${k}`);
    parts.push(`vars:secret [\n${lines.join(',\n')}\n]`);
  }
  return `${parts.join('\n\n')}\n`;
}

export function detectInputDocumentType(parsedJson) {
  if (!parsedJson || typeof parsedJson !== 'object') return 'unknown';
  if (parsedJson.log && Array.isArray(parsedJson.log.entries)) return 'har';
  if (
    parsedJson._postman_variable_scope === 'environment' ||
    parsedJson._postman_variable_scope === 'globals' ||
    (Array.isArray(parsedJson.values) && !parsedJson.info && !parsedJson.item)
  ) {
    return 'environment';
  }
  if (parsedJson.info || Array.isArray(parsedJson.item) || Array.isArray(parsedJson.requests)) {
    return 'collection';
  }
  return 'unknown';
}

export function compileMigrationBundle({ inputs = [], projectName = '', onSecretDetected = null } = {}) {
  if (!Array.isArray(inputs) || inputs.length === 0) {
    throw new Error('At least one Postman Collection, Environment, or HTTP .har input is required.');
  }

  const varRegistry = createVarRegistry();
  const secretVault = createSecretVault(varRegistry, onSecretDetected);
  const stats = {
    collectionsCount: 0,
    environmentsCount: 0,
    harsCount: 0,
    requestsCount: 0,
    nullEnabledRepaired: 0,
  };

  const parsedDocs = inputs.map((inp, idx) => {
    const fileName = inp.fileName || `input-${idx + 1}.json`;
    const data = typeof inp.content === 'string' ? JSON.parse(inp.content) : inp.data;
    const kind = inp.kind || detectInputDocumentType(data);
    if (kind === 'unknown') {
      throw new Error(`Unrecognized document format in "${fileName}" (expected Postman Collection, Environment, or .har).`);
    }
    return { fileName, data, kind };
  });

  const allRequests = [];
  const manualReviewItems = [];
  const workflowEdges = [];
  const collectionVars = new Map();
  const environments = [];
  let collectionAuth = { type: 'none' };
  let collectionPreLines = [];
  let collectionTestLines = [];
  let inferredProjectName = projectName.trim();

  // 1. Process Environments first so variable names & secret flags are pre-registered
  for (const doc of parsedDocs.filter((d) => d.kind === 'environment')) {
    stats.environmentsCount += 1;
    const envName = String(doc.data.name || doc.fileName.replace(/\.[^.]+$/, '') || 'environment').trim();
    const vars = [];
    const secretSet = new Set();

    for (const rawEntry of doc.data.values || []) {
      if (!rawEntry || rawEntry.key == null || String(rawEntry.key).trim() === '') continue;
      const enabled = resolveEnabledState(rawEntry, stats);
      const classified = secretVault.classifyVariable({
        rawKey: String(rawEntry.key).trim(),
        rawValue: rawEntry.value ?? '',
        explicitSecretType: rawEntry.type === 'secret',
        sourceFile: doc.fileName,
        scopeLabel: `environment "${envName}"`,
      });
      if (classified.isSecret) {
        secretSet.add(classified.normKey);
      } else {
        vars.push({ key: classified.normKey, value: classified.value, enabled });
      }
    }
    environments.push({ name: envName, slug: slugify(envName, 'env'), vars, secretSet });
  }

  // 2. Process Postman Collections (v2.1 & v2.0)
  for (const doc of parsedDocs.filter((d) => d.kind === 'collection')) {
    stats.collectionsCount += 1;
    const col = doc.data;
    const colTitle = String(col.info?.name || col.name || doc.fileName.replace(/\.[^.]+$/, '')).trim();
    if (!inferredProjectName && colTitle) inferredProjectName = colTitle;

    if (Array.isArray(col.variable)) {
      for (const cv of col.variable) {
        if (!cv || cv.key == null || String(cv.key).trim() === '') continue;
        const enabled = resolveEnabledState(cv, stats);
        const classified = secretVault.classifyVariable({
          rawKey: String(cv.key).trim(),
          rawValue: cv.value ?? '',
          explicitSecretType: cv.type === 'secret',
          sourceFile: doc.fileName,
          scopeLabel: `collection "${colTitle}"`,
        });
        if (!classified.isSecret) {
          collectionVars.set(classified.normKey, { key: classified.normKey, value: classified.value, enabled });
        }
      }
    }

    if (col.auth) {
      collectionAuth = parseAuthBlock(col.auth, {
        secretVault,
        varRegistry,
        sourceFile: doc.fileName,
        scopeName: `collection "${colTitle}"`,
      });
    }

    if (Array.isArray(col.event)) {
      for (const ev of col.event) {
        if (!ev?.script?.exec) continue;
        const phase = ev.listen === 'prerequest' ? 'prerequest' : 'test';
        const res = transpilePostmanScript({
          exec: ev.script.exec,
          phase,
          sourceFile: doc.fileName,
          requestName: `[Collection] ${colTitle}`,
          varRegistry,
        });
        collectionPreLines.push(...res.preRequestLines);
        collectionTestLines.push(...res.postResponseLines, ...res.testLines);
        manualReviewItems.push(...res.manualReviewItems);
      }
    }

    const usedPaths = new Set();

    function walkItems(items, folderSegments, inheritedAuth, inheritedEvents) {
      if (!Array.isArray(items)) return;
      let localSeq = 0;

      for (const item of items) {
        if (!item || typeof item !== 'object') continue;
        const itemAuth = item.auth
          ? parseAuthBlock(item.auth, {
              secretVault,
              varRegistry,
              sourceFile: doc.fileName,
              scopeName: item.name || 'folder',
            })
          : inheritedAuth;
        const combinedEvents = [...inheritedEvents, ...(Array.isArray(item.event) ? item.event : [])];

        if (Array.isArray(item.item)) {
          const folderSlug = slugify(item.name || 'folder', 'folder');
          walkItems(item.item, [...folderSegments, folderSlug], itemAuth, combinedEvents);
          continue;
        }

        if (!item.request) continue;
        localSeq += 1;
        stats.requestsCount += 1;

        const reqName = String(item.name || `Request ${stats.requestsCount}`).trim();
        const reqObj = typeof item.request === 'string' ? { method: 'GET', url: item.request } : item.request;
        const method = String(reqObj.method || 'GET').toUpperCase();

        const url = parsePostmanUrl(reqObj.url, {
          stats,
          secretVault,
          varRegistry,
          sourceFile: doc.fileName,
          requestName: reqName,
        });
        const headers = parseHeaders(reqObj.header, {
          stats,
          secretVault,
          varRegistry,
          sourceFile: doc.fileName,
          requestName: reqName,
        });

        let reqAuth = reqObj.auth
          ? parseAuthBlock(reqObj.auth, {
              secretVault,
              varRegistry,
              sourceFile: doc.fileName,
              scopeName: reqName,
            })
          : itemAuth?.type && itemAuth.type !== 'none'
          ? { type: 'inherit' }
          : { type: 'none' };

        const body = parseBody(reqObj.body, headers, {
          stats,
          secretVault,
          varRegistry,
          sourceFile: doc.fileName,
          requestName: reqName,
        });

        const preExec = [];
        const testExec = [];
        for (const ev of combinedEvents) {
          if (!ev?.script?.exec) continue;
          const lines = Array.isArray(ev.script.exec) ? ev.script.exec : [String(ev.script.exec)];
          if (ev.listen === 'prerequest') preExec.push(...lines);
          else if (ev.listen === 'test') testExec.push(...lines);
        }

        const preCompiled = transpilePostmanScript({
          exec: preExec,
          phase: 'prerequest',
          sourceFile: doc.fileName,
          requestName: reqName,
          varRegistry,
        });
        const testCompiled = transpilePostmanScript({
          exec: testExec,
          phase: 'test',
          sourceFile: doc.fileName,
          requestName: reqName,
          varRegistry,
        });

        manualReviewItems.push(...preCompiled.manualReviewItems, ...testCompiled.manualReviewItems);
        for (const edge of [...preCompiled.nextRequests, ...testCompiled.nextRequests]) {
          workflowEdges.push({ from: reqName, to: edge.target, line: edge.line, sourceFile: doc.fileName });
        }

        const seqPrefix = String(localSeq).padStart(2, '0');
        const baseSlug = `${seqPrefix}-${slugify(reqName, 'request')}`;
        const folderRel = folderSegments.join('/');
        let relStem = folderRel ? `${folderRel}/${baseSlug}` : baseSlug;
        let dedup = 2;
        while (usedPaths.has(relStem)) {
          relStem = `${folderRel ? `${folderRel}/` : ''}${baseSlug}-${dedup++}`;
        }
        usedPaths.add(relStem);

        allRequests.push({
          name: reqName,
          seq: localSeq,
          method,
          folderPath: folderRel,
          relStem,
          url,
          headers,
          auth: reqAuth,
          effectiveParentAuth: itemAuth,
          body,
          scripts: {
            preRequestLines: preCompiled.preRequestLines,
            postResponseLines: testCompiled.postResponseLines,
            testLines: testCompiled.testLines,
            brunoAsserts: testCompiled.brunoAsserts,
            hurlCaptures: testCompiled.hurlCaptures,
            hurlAsserts: testCompiled.hurlAsserts,
            exactStatus: testCompiled.exactStatus,
          },
        });
      }
    }

    walkItems(col.item || [], [], collectionAuth, []);
  }

  // 3. Process HTTP .har Archives
  for (const doc of parsedDocs.filter((d) => d.kind === 'har')) {
    stats.harsCount += 1;
    if (!inferredProjectName) {
      inferredProjectName = doc.fileName.replace(/\.[^.]+$/, '') || 'har-capture';
    }
    const entries = doc.data.log?.entries || [];
    const origins = new Map();
    for (const e of entries) {
      try {
        const u = new URL(e.request?.url || '');
        if (u.protocol.startsWith('http')) {
          origins.set(u.origin, (origins.get(u.origin) || 0) + 1);
        }
      } catch {}
    }

    let primaryOrigin = null;
    let maxCount = 0;
    for (const [orig, cnt] of origins.entries()) {
      if (cnt > maxCount) {
        primaryOrigin = orig;
        maxCount = cnt;
      }
    }
    let baseVarName = null;
    if (primaryOrigin) {
      baseVarName = normalizeVarName('base_url', varRegistry, `har:${doc.fileName}`);
      collectionVars.set(baseVarName, { key: baseVarName, value: primaryOrigin, enabled: true });
    }

    const usedHarStems = new Set();
    let seq = 0;
    for (const entry of entries) {
      if (!entry?.request?.url) continue;
      seq += 1;
      stats.requestsCount += 1;
      const method = String(entry.request.method || 'GET').toUpperCase();
      let rawUrlStr = entry.request.url;
      let pathSlug = 'endpoint';
      try {
        const parsedU = new URL(rawUrlStr);
        pathSlug = slugify(parsedU.pathname.replace(/^\/+|\/+$/g, '') || 'root', 'root');
        if (primaryOrigin && parsedU.origin === primaryOrigin && baseVarName) {
          rawUrlStr = `{{${baseVarName}}}${parsedU.pathname}${parsedU.search}`;
        }
      } catch {}

      const reqName = `${method} ${pathSlug.replace(/-/g, '/')}`;
      const url = parsePostmanUrl(rawUrlStr, {
        stats,
        secretVault,
        varRegistry,
        sourceFile: doc.fileName,
        requestName: reqName,
      });

      const headers = parseHeaders(entry.request.headers || [], {
        stats,
        secretVault,
        varRegistry,
        sourceFile: doc.fileName,
        requestName: reqName,
      });

      // Also scrub explicit HAR cookies array if Cookie header wasn't already present
      if (Array.isArray(entry.request.cookies) && entry.request.cookies.length > 0) {
        const hasCookieHeader = headers.some((h) => h.key.toLowerCase() === 'cookie');
        if (!hasCookieHeader) {
          const rawCookieJoined = entry.request.cookies.map((c) => `${c.name}=${c.value}`).join('; ');
          const scrubbedCookie = secretVault.scrubHeader({
            key: 'Cookie',
            value: rawCookieJoined,
            sourceFile: doc.fileName,
            requestName: reqName,
          });
          headers.push({ key: 'Cookie', value: scrubbedCookie, enabled: true });
        }
      }

      let body = { mode: 'none' };
      if (entry.request.postData) {
        const pd = entry.request.postData;
        if (Array.isArray(pd.params) && pd.params.length > 0 && (pd.mimeType || '').includes('urlencoded')) {
          body = parseBody(
            {
              mode: 'urlencoded',
              urlencoded: pd.params.map((p) => ({ key: p.name, value: p.value ?? '', enabled: true })),
            },
            headers,
            { stats, secretVault, varRegistry, sourceFile: doc.fileName, requestName: reqName }
          );
        } else if (typeof pd.text === 'string' && pd.text.trim()) {
          body = parseBody(
            {
              mode: 'raw',
              raw: pd.text,
              options: { raw: { language: (pd.mimeType || '').includes('json') ? 'json' : 'text' } },
            },
            headers,
            { stats, secretVault, varRegistry, sourceFile: doc.fileName, requestName: reqName }
          );
        }
      }

      const respStatus = Number(entry.response?.status);
      const validStatus = Number.isInteger(respStatus) && respStatus >= 100 && respStatus < 600 ? respStatus : null;
      const brunoAsserts = validStatus ? [`res.status: eq ${validStatus}`] : [];
      const hurlAsserts = validStatus ? [`status == ${validStatus}`] : [];

      const stemBase = `har/${String(seq).padStart(2, '0')}-${method.toLowerCase()}-${pathSlug}`;
      let relStem = stemBase;
      let dup = 2;
      while (usedHarStems.has(relStem)) relStem = `${stemBase}-${dup++}`;
      usedHarStems.add(relStem);

      allRequests.push({
        name: reqName,
        seq,
        method,
        folderPath: 'har',
        relStem,
        url,
        headers,
        auth: { type: 'none' },
        effectiveParentAuth: { type: 'none' },
        body,
        scripts: {
          preRequestLines: [],
          postResponseLines: [],
          testLines: [],
          brunoAsserts,
          hurlCaptures: [],
          hurlAsserts,
          exactStatus: validStatus,
        },
      });
    }
  }

  const finalProjectName = inferredProjectName || 'postman-escaped-api';
  const files = [];

  // Ensure every scrubbed secret var appears in vars:secret [...] across Bruno environments
  if (environments.length === 0) {
    environments.push({
      name: 'default',
      slug: 'default',
      vars: Array.from(collectionVars.values()),
      secretSet: new Set(secretVault.secretVarNames),
    });
  } else {
    for (const env of environments) {
      for (const secKey of secretVault.secretVarNames) {
        env.secretSet.add(secKey);
      }
      env.vars = env.vars.filter((v) => !env.secretSet.has(v.key));
    }
  }

  // Bruno collection metadata
  files.push({
    path: 'bruno/bruno.json',
    content: `${JSON.stringify(
      {
        version: '1',
        name: finalProjectName,
        type: 'collection',
        ignore: ['node_modules', '.git', '.env'],
      },
      null,
      2
    )}\n`,
  });

  // Bruno collection.bru
  const colParts = [];
  if (collectionAuth.type === 'bearer') {
    colParts.push(`auth {\n  mode: bearer\n}\n\nauth:bearer {\n  token: ${collectionAuth.token}\n}`);
  } else if (collectionAuth.type === 'basic') {
    colParts.push(
      `auth {\n  mode: basic\n}\n\nauth:basic {\n  username: ${collectionAuth.username}\n  password: ${collectionAuth.password}\n}`
    );
  } else if (collectionAuth.type === 'apikey') {
    colParts.push(
      `auth {\n  mode: apikey\n}\n\nauth:apikey {\n  key: ${collectionAuth.key}\n  value: ${collectionAuth.value}\n  placement: ${collectionAuth.placement}\n}`
    );
  } else {
    colParts.push('auth {\n  mode: none\n}');
  }

  const nonSecretColVars = Array.from(collectionVars.values()).filter(
    (v) => !secretVault.secretVarNames.has(v.key)
  );
  if (nonSecretColVars.length > 0) {
    const vLines = nonSecretColVars.map((v) => `  ${v.enabled ? '' : '~'}${v.key}: ${v.value}`);
    colParts.push(`vars:pre-request {\n${vLines.join('\n')}\n}`);
  }
  if (collectionPreLines.length > 0) {
    colParts.push(`script:pre-request {\n${indentBlock(collectionPreLines.join('\n'), 2)}\n}`);
  }
  if (collectionTestLines.length > 0) {
    colParts.push(`tests {\n${indentBlock(collectionTestLines.join('\n'), 2)}\n}`);
  }
  files.push({
    path: 'bruno/collection.bru',
    content: `${colParts.join('\n\n')}\n`,
  });

  // Bruno environments/*.bru
  for (const env of environments) {
    files.push({
      path: `bruno/environments/${env.slug}.bru`,
      content: renderBrunoEnvironment({
        vars: env.vars,
        secretKeys: Array.from(env.secretSet).sort(),
      }),
    });
  }

  // Bruno requests & Hurl requests
  const hurlSuiteChunks = [];
  for (const req of allRequests) {
    files.push({
      path: `bruno/${req.relStem}.bru`,
      content: renderBrunoRequest(req),
    });
    const hurlContent = renderHurlRequest(req, req.effectiveParentAuth || collectionAuth);
    files.push({
      path: `hurl/${req.relStem}.hurl`,
      content: hurlContent,
    });
    hurlSuiteChunks.push(hurlContent.trimEnd());
  }

  if (hurlSuiteChunks.length > 0) {
    files.push({
      path: 'hurl/suite.hurl',
      content: `${hurlSuiteChunks.join('\n\n')}\n`,
    });
  }

  // Build sanitized .env.example & hurl/hurl.vars.example
  const primaryEnv = environments[0];
  const envExampleLines = [
    `# Generated by postman-escape-mcp for ${finalProjectName}`,
    '# Copy to .env locally and populate secret values (never commit .env to Git).',
    '',
  ];
  const hurlVarsLines = [
    `# Hurl variables template for ${finalProjectName}`,
    '# Copy to hurl/hurl.vars and pass --variables-file hurl/hurl.vars in CI.',
  ];

  const emittedVars = new Set();
  for (const v of [...nonSecretColVars, ...(primaryEnv?.vars || [])]) {
    if (emittedVars.has(v.key)) continue;
    emittedVars.add(v.key);
    envExampleLines.push(`${v.key}=${v.value}`);
    hurlVarsLines.push(`${v.key}=${v.value}`);
  }
  for (const secKey of Array.from(secretVault.secretVarNames).sort()) {
    envExampleLines.push(`${secKey}=<REDACTED_SECRET>`);
    hurlVarsLines.push(`${secKey}=<REDACTED_SECRET>`);
  }

  files.push({
    path: '.env.example',
    content: `${envExampleLines.join('\n')}\n`,
  });
  files.push({
    path: 'hurl/hurl.vars.example',
    content: `${hurlVarsLines.join('\n')}\n`,
  });
  files.push({
    path: '.gitignore',
    content: [
      '.env',
      '.env.*',
      '!.env.example',
      'hurl/hurl.vars',
      '*.secret.bru',
      '.DS_Store',
      '',
    ].join('\n'),
  });

  // Renamed variables list
  const renamedVariables = Array.from(varRegistry.entries.values())
    .filter((e) => e.changed)
    .map((e) => ({
      original: e.original,
      normalized: e.normalized,
      count: e.count,
      sources: Array.from(e.sources).sort(),
    }));

  const reportMd = renderMigrationReport({
    projectName: finalProjectName,
    stats,
    renamedVariables,
    rewrittenOccurrences: varRegistry.rewrittenOccurrences,
    secretFindings: secretVault.findings,
    secretVarNames: Array.from(secretVault.secretVarNames).sort(),
    workflowEdges,
    manualReviewItems,
  });

  files.push({
    path: 'MIGRATION_REPORT.md',
    content: reportMd,
  });

  return {
    projectName: finalProjectName,
    files,
    summary: {
      collectionsCount: stats.collectionsCount,
      environmentsCount: stats.environmentsCount,
      harsCount: stats.harsCount,
      requestsCount: stats.requestsCount,
      nullEnabledRepaired: stats.nullEnabledRepaired,
      renamedVariablesCount: renamedVariables.length,
      rewrittenVariableRefs: varRegistry.rewrittenOccurrences,
      scrubbedSecretsCount: secretVault.findings.length,
      secretVariablesCount: secretVault.secretVarNames.size,
      manualReviewCount: manualReviewItems.length,
      workflowEdgesCount: workflowEdges.length,
    },
    renamedVariables,
    scrubbedSecrets: secretVault.findings,
    manualReviewItems,
    workflowEdges,
    reportMarkdown: reportMd,
  };
}

function renderMigrationReport({
  projectName,
  stats,
  renamedVariables,
  rewrittenOccurrences,
  secretFindings,
  secretVarNames,
  workflowEdges,
  manualReviewItems,
}) {
  const lines = [];
  lines.push(`# Migration Audit Report — ${projectName}`);
  lines.push('');
  lines.push('Generated deterministically offline by `postman-escape-mcp`.');
  lines.push('');
  lines.push('## 1. Summary Metrics');
  lines.push('');
  lines.push('| Metric | Count |');
  lines.push('| :--- | ---: |');
  lines.push(`| Migrated HTTP Requests (\`.bru\` + \`.hurl\`) | ${stats.requestsCount} |`);
  lines.push(`| Input Collections / Environments / HARs | ${stats.collectionsCount} / ${stats.environmentsCount} / ${stats.harsCount} |`);
  lines.push(`| Bruno \`enabled: null\` Crash Fields Repaired (\`#8680\`) | ${stats.nullEnabledRepaired} |`);
  lines.push(`| Dotted / Non-Identifier Variable Names Normalized | ${renamedVariables.length} (${rewrittenOccurrences} refs) |`);
  lines.push(`| Live Secrets Scrubbed into \`vars:secret\` | ${secretFindings.length} (${secretVarNames.length} unique vars) |`);
  lines.push(`| Workflow \`setNextRequest\` Transitions | ${workflowEdges.length} |`);
  lines.push(`| Manual Review Items (\`--strict\` gate) | ${manualReviewItems.length} |`);
  lines.push('');

  lines.push('## 2. Scrubbed Secrets Inventory (Zero Plaintext Stored)');
  lines.push('');
  if (secretFindings.length === 0) {
    lines.push('No live credentials, JWTs, API keys, or session cookies were detected.');
  } else {
    lines.push('| Source File | Location | Category | Secret Variable (`vars:secret`) |');
    lines.push('| :--- | :--- | :--- | :--- |');
    for (const f of secretFindings) {
      lines.push(`| \`${f.sourceFile}\` | ${f.location} | \`${f.kind}\` | \`{{${f.secretVar}}}\` |`);
    }
  }
  lines.push('');

  lines.push('## 3. Variable Name Normalization Map');
  lines.push('');
  if (renamedVariables.length === 0) {
    lines.push('All variables already used clean identifier syntax.');
  } else {
    lines.push('| Original Postman Variable | Normalized Identifier | References Updated |');
    lines.push('| :--- | :--- | ---: |');
    for (const v of renamedVariables) {
      lines.push(`| \`${v.original}\` | \`${v.normalized}\` | ${v.count} |`);
    }
  }
  lines.push('');

  if (workflowEdges.length > 0) {
    lines.push('## 4. Request Chaining (`setNextRequest`)');
    lines.push('');
    lines.push('| Source File | From Request | Next Request Target | Script Line |');
    lines.push('| :--- | :--- | :--- | ---: |');
    for (const e of workflowEdges) {
      lines.push(`| \`${e.sourceFile}\` | ${e.from} | ${e.to === null ? '`(stop workflow)`' : `\`${e.to}\``} | ${e.line} |`);
    }
    lines.push('');
  }

  lines.push('## 5. Manual Review Gate (`pm.sendRequest` & Sandbox Globals)');
  lines.push('');
  if (manualReviewItems.length === 0) {
    lines.push('0 non-transpilable constructs found. Ready for automated Bruno & Hurl CI execution.');
  } else {
    lines.push('| Source File | Request | Phase & Line | Rule | Snippet | Action Required |');
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
    for (const item of manualReviewItems) {
      const safeSnippet = item.snippet.replace(/\|/g, '\\|').replace(/`/g, "'");
      lines.push(
        `| \`${item.sourceFile}\` | ${item.requestName} | \`${item.phase}:${item.line}\` | \`${item.ruleId}\` | \`${safeSnippet}\` | ${item.reason} |`
      );
    }
  }
  lines.push('');

  return lines.join('\n');
}
