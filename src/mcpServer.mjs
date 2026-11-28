/**
 * postman-escape-mcp — Model Context Protocol (MCP) Stdio Server
 * Zero external dependencies, deterministic offline compilation, non-root Docker ready.
 */

import { compileMigrationBundle, detectInputDocumentType } from './compiler.mjs';
import { auditPmScriptCompatibility, scanApiSecrets } from './audit.mjs';

export const SERVER_VERSION = '1.0.0';

export const SERVER_INSTRUCTIONS =
  'Postman Escape MCP server for deterministic, offline migration from Postman Collections (v2.0/v2.1), Environments, and HTTP .har captures to Git-native Bruno (.bru) workspaces and CI-runnable Hurl (.hurl) suites. Call scan_api_collection_secrets before committing API files to detect leaked Bearer tokens, JWTs, Basic passwords, Cookies, and API keys. Call audit_pm_script_compatibility to inspect pm.* pre-request/test scripts for non-transpilable pm.sendRequest or CryptoJS calls before running convert_postman_to_bruno or convert_postman_to_hurl.';

export const TOOLS = [
  {
    name: 'convert_postman_to_bruno',
    description:
      'Convert a Postman Collection (v2.0 or v2.1 JSON) and optional Postman Environment JSON into Git-friendly Bruno (.bru) request/collection/environment files, a scrubbed .env.example, .gitignore, and MIGRATION_REPORT.md. Automatically repairs Bruno #8680 enabled:null importer crashes, normalizes dotted/hyphenated variable names (e.g. api.base.url -> api_base_url), transpiles pm.* scripts, and moves live credentials into vars:secret.',
    annotations: {
      title: 'Convert Postman Collection to Bruno (.bru)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['collectionJson'],
      properties: {
        collectionJson: {
          type: 'string',
          minLength: 2,
          description: 'Postman Collection v2.0 or v2.1 JSON string to compile into Bruno (.bru) files.',
        },
        environmentJson: {
          type: 'string',
          description:
            'Optional Postman Environment or Globals JSON string used to generate environments/*.bru and scrub secret variables into vars:secret.',
        },
        projectName: {
          type: 'string',
          description: 'Optional collection/project name override for bruno.json and MIGRATION_REPORT.md.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'convert_postman_to_hurl',
    description:
      'Compile a Postman Collection (v2.0/v2.1 JSON) or browser HTTP Archive (.har JSON) into CI-runnable Hurl (.hurl) test files, combined hurl/suite.hurl, and scrubbed hurl/hurl.vars.example with deterministic [Captures], [Asserts], status checks, and secret-vault redaction.',
    annotations: {
      title: 'Convert Postman or HAR to Hurl (.hurl)',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['inputJson'],
      properties: {
        inputJson: {
          type: 'string',
          minLength: 2,
          description:
            'Postman Collection (v2.0/v2.1) or HTTP Archive (.har) JSON string to compile into CI-runnable .hurl suites.',
        },
        environmentJson: {
          type: 'string',
          description:
            'Optional Postman Environment or Globals JSON string used to populate hurl/hurl.vars.example and scrub live secrets.',
        },
        projectName: {
          type: 'string',
          description: 'Optional suite/project name override.',
        },
        includeIndividualFiles: {
          type: 'boolean',
          default: true,
          description: 'When true (default), returns individual per-request .hurl files alongside combined hurl/suite.hurl.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'scan_api_collection_secrets',
    description:
      'Audit Postman Collection/Environment JSON, HTTP .har captures, or Bruno .bru text for live Bearer tokens, JWTs, Basic auth credentials, session Cookies, AWS/Stripe/OpenAI/GitHub keys, and x-api-key headers before git commit. Returns exact 1-based line numbers, redacted previews, and suggested vars:secret identifiers without exposing raw secrets.',
    annotations: {
      title: 'Scan API Collections & .bru Files for Live Secrets',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['content'],
      properties: {
        content: {
          type: 'string',
          minLength: 1,
          description:
            'Raw Postman Collection/Environment JSON, HTTP .har JSON, or Bruno .bru text to scan for live credentials.',
        },
        fileName: {
          type: 'string',
          description:
            'Optional source filename (e.g. "checkout.postman_collection.json", "traffic.har", or "login.bru") for format detection and line annotations.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'audit_pm_script_compatibility',
    description:
      'Analyze Postman pm.* pre-request and test scripts (either a full Postman Collection JSON or a raw JavaScript snippet) to verify Bruno/Hurl transpilation coverage and flag non-transpilable constructs such as pm.sendRequest(...) or CryptoJS with exact line numbers and Bruno/Hurl migration code guidance.',
    annotations: {
      title: 'Audit Postman pm.* Script Compatibility',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      required: ['source'],
      properties: {
        source: {
          type: 'string',
          minLength: 1,
          description:
            'Either a full Postman Collection (v2.0/v2.1) JSON string or a raw Postman pm.* pre-request/test JavaScript snippet.',
        },
        phase: {
          type: 'string',
          enum: ['prerequest', 'test'],
          default: 'test',
          description: 'Script lifecycle phase when passing a raw JavaScript snippet (ignored when passing a full Collection JSON).',
        },
        fileName: {
          type: 'string',
          description: 'Optional filename label used in line-level compatibility diagnostics.',
        },
      },
      additionalProperties: false,
    },
  },
];

export const PROMPTS = [
  {
    name: 'migrate-postman-workspace',
    description:
      'Step-by-step workflow to audit a Postman Collection + Environment for leaked secrets and pm.* compatibility, then generate Bruno (.bru) and Hurl (.hurl) suites.',
    arguments: [
      {
        name: 'collectionJson',
        description: 'Postman Collection v2.0/v2.1 JSON string to migrate.',
        required: true,
      },
    ],
  },
  {
    name: 'pre-commit-api-secret-gate',
    description:
      'Audit staged Postman, HAR, or Bruno (.bru) files for live credentials before committing to Git.',
    arguments: [
      {
        name: 'content',
        description: 'Raw file contents of the staged .json, .har, or .bru file.',
        required: true,
      },
    ],
  },
];

export const RESOURCES = [
  {
    uri: 'postman-escape://guides/bruno-hurl-migration-rules',
    name: 'Postman to Bruno & Hurl Deterministic Migration Reference',
    description:
      'Reference table covering Bruno #8680 enabled:null repair, dotted variable normalization, vars:secret redaction, and pm.* script transpilation rules.',
    mimeType: 'text/markdown',
  },
  {
    uri: 'postman-escape://guides/github-action-setup',
    name: 'GitHub Action PR Secret & Script Gate Setup',
    description:
      'Copy-paste .github/workflows YAML for blocking leaked Postman/HAR/Bruno credentials in pull requests via z121245017-ai/postman-escape-mcp@v1.',
    mimeType: 'text/markdown',
  },
];

const RESOURCE_CONTENTS = {
  'postman-escape://guides/bruno-hurl-migration-rules': [
    '# Postman to Bruno (`.bru`) & Hurl (`.hurl`) Migration Rules',
    '',
    '1. **Bruno `#8680` Importer Crash Repair**: `"enabled": null` and `"disabled": null` entries in headers, query params, bodies, and environments are normalized to explicit booleans.',
    '2. **Identifier Normalization**: Non-identifier variable names (`api.base.url`, `auth-token`) are normalized consistently (`api_base_url`, `auth_token`) across URLs, headers, auth blocks, payloads, environments, and `pm.*` scripts.',
    '3. **Secret-Vault Scrubbing**: Live `Bearer`, `Basic`, `JWT` (`eyJ...`), `Cookie`, `x-api-key`, and provider keys (`AKIA...`, `sk_live_...`, `ghp_...`) are replaced with `{{secret_var}}` and moved to `vars:secret [...]` + `.env.example`.',
    '4. **`pm.*` Dual-Target Transpilation**: `pm.environment`, `pm.collectionVariables`, `pm.variables`, `pm.response.to.have.status(...)`, `pm.expect(...)`, and `pm.test(...)` compile into Bruno `script:*` / `tests` / `assert` and Hurl `[Captures]` / `[Asserts]`.',
    '5. **Explicit Manual Review Gate**: Dynamic `pm.sendRequest(...)` and `CryptoJS` sandbox calls are flagged with exact line numbers and migration snippets.',
  ].join('\n'),
  'postman-escape://guides/github-action-setup': [
    '# GitHub Action Setup (`z121245017-ai/postman-escape-mcp@v1`)',
    '',
    '```yaml',
    'name: API Secret & Migration Gate',
    'on: [pull_request, push]',
    'jobs:',
    '  audit-api-collections:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: z121245017-ai/postman-escape-mcp@v1',
    '        with:',
    "          paths: '.'",
    "          fail-on-secrets: 'true'",
    "          fail-on-incompatible-scripts: 'true'",
    '```',
  ].join('\n'),
};

function parseJsonObjectInput(raw, label) {
  if (raw && typeof raw === 'object' && !Array.isArray(raw)) return raw;
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error(`Missing or empty ${label} JSON string.`);
  }
  try {
    return JSON.parse(raw.replace(/^\uFEFF/, ''));
  } catch (err) {
    throw new Error(`Invalid JSON in ${label}: ${err.message}`);
  }
}

export async function executeTool(name, args = {}) {
  const cleanArgs = args && typeof args === 'object' ? args : {};

  if (name === 'convert_postman_to_bruno') {
    const colObj = parseJsonObjectInput(cleanArgs.collectionJson, 'collectionJson');
    const colKind = detectInputDocumentType(colObj);
    if (colKind !== 'collection') {
      throw new Error(
        `Expected a Postman Collection v2.0/v2.1 JSON in collectionJson, but detected "${colKind}".`
      );
    }

    const inputs = [{ fileName: 'collection.json', data: colObj, kind: 'collection' }];
    if (cleanArgs.environmentJson && String(cleanArgs.environmentJson).trim()) {
      const envObj = parseJsonObjectInput(cleanArgs.environmentJson, 'environmentJson');
      inputs.push({ fileName: 'environment.json', data: envObj, kind: 'environment' });
    }

    const bundle = compileMigrationBundle({
      inputs,
      projectName: cleanArgs.projectName || '',
    });

    const brunoFiles = bundle.files.filter(
      (f) =>
        f.path.startsWith('bruno/') ||
        f.path === '.env.example' ||
        f.path === '.gitignore' ||
        f.path === 'MIGRATION_REPORT.md'
    );

    return {
      projectName: bundle.projectName,
      summary: bundle.summary,
      files: Object.fromEntries(brunoFiles.map((f) => [f.path, f.content])),
      renamedVariables: bundle.renamedVariables,
      scrubbedSecrets: bundle.scrubbedSecrets,
      manualReviewItems: bundle.manualReviewItems,
    };
  }

  if (name === 'convert_postman_to_hurl') {
    const mainObj = parseJsonObjectInput(cleanArgs.inputJson, 'inputJson');
    const mainKind = detectInputDocumentType(mainObj);
    if (mainKind !== 'collection' && mainKind !== 'har') {
      throw new Error(
        `Expected a Postman Collection or HTTP .har JSON in inputJson, but detected "${mainKind}".`
      );
    }

    const inputs = [
      {
        fileName: mainKind === 'har' ? 'capture.har' : 'collection.json',
        data: mainObj,
        kind: mainKind,
      },
    ];
    if (cleanArgs.environmentJson && String(cleanArgs.environmentJson).trim()) {
      const envObj = parseJsonObjectInput(cleanArgs.environmentJson, 'environmentJson');
      inputs.push({ fileName: 'environment.json', data: envObj, kind: 'environment' });
    }

    const bundle = compileMigrationBundle({
      inputs,
      projectName: cleanArgs.projectName || '',
    });

    const includeIndividual = cleanArgs.includeIndividualFiles !== false;
    const hurlFiles = bundle.files.filter((f) => {
      if (f.path === 'hurl/suite.hurl' || f.path === 'hurl/hurl.vars.example' || f.path === '.env.example') {
        return true;
      }
      if (includeIndividual && f.path.startsWith('hurl/') && f.path.endsWith('.hurl')) {
        return true;
      }
      return false;
    });

    return {
      projectName: bundle.projectName,
      sourceFormat: mainKind,
      summary: bundle.summary,
      files: Object.fromEntries(hurlFiles.map((f) => [f.path, f.content])),
      renamedVariables: bundle.renamedVariables,
      scrubbedSecrets: bundle.scrubbedSecrets,
      manualReviewItems: bundle.manualReviewItems,
    };
  }

  if (name === 'scan_api_collection_secrets') {
    return scanApiSecrets({
      content: cleanArgs.content,
      fileName: cleanArgs.fileName || 'input',
    });
  }

  if (name === 'audit_pm_script_compatibility') {
    return auditPmScriptCompatibility({
      source: cleanArgs.source,
      phase: cleanArgs.phase || 'test',
      fileName: cleanArgs.fileName || 'collection.json',
    });
  }

  throw new Error(`Unknown tool: ${name}`);
}

export function createJsonRpcHandler() {
  return async function handleMessage(msg) {
    if (!msg || typeof msg !== 'object' || !msg.method) return null;
    const { id, method, params } = msg;

    // Notifications (no id) produce no JSON-RPC response
    if (id === undefined || id === null) {
      return null;
    }

    try {
      if (method === 'initialize') {
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: params?.protocolVersion || '2024-11-05',
            capabilities: { tools: {}, prompts: {}, resources: {} },
            serverInfo: { name: 'postman-escape-mcp', version: SERVER_VERSION },
            instructions: SERVER_INSTRUCTIONS,
          },
        };
      }
      if (method === 'ping' || method === 'logging/setLevel') {
        return { jsonrpc: '2.0', id, result: {} };
      }
      if (method === 'tools/list') {
        return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
      }
      if (method === 'prompts/list') {
        return { jsonrpc: '2.0', id, result: { prompts: PROMPTS } };
      }
      if (method === 'prompts/get') {
        const promptName = params?.name;
        const found = PROMPTS.find((p) => p.name === promptName);
        if (!found) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown prompt: ${promptName}` },
          };
        }
        const argVal =
          promptName === 'migrate-postman-workspace'
            ? params?.arguments?.collectionJson || '<paste Postman Collection JSON>'
            : params?.arguments?.content || '<paste .json, .har, or .bru content>';
        const userText =
          promptName === 'migrate-postman-workspace'
            ? `Audit this Postman Collection with scan_api_collection_secrets and audit_pm_script_compatibility, then generate scrubbed Bruno (.bru) and Hurl (.hurl) files:\n\n${argVal}`
            : `Run scan_api_collection_secrets on the following API file before git commit and explain how to remediate any findings:\n\n${argVal}`;
        return {
          jsonrpc: '2.0',
          id,
          result: {
            description: found.description,
            messages: [{ role: 'user', content: { type: 'text', text: userText } }],
          },
        };
      }
      if (method === 'resources/list') {
        return { jsonrpc: '2.0', id, result: { resources: RESOURCES } };
      }
      if (method === 'resources/read') {
        const uri = params?.uri;
        const meta = RESOURCES.find((r) => r.uri === uri);
        if (!meta || !(uri in RESOURCE_CONTENTS)) {
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32602, message: `Unknown resource URI: ${uri}` },
          };
        }
        return {
          jsonrpc: '2.0',
          id,
          result: {
            contents: [
              {
                uri: meta.uri,
                mimeType: meta.mimeType,
                text: RESOURCE_CONTENTS[uri],
              },
            ],
          },
        };
      }
      if (method === 'resources/templates/list') {
        return { jsonrpc: '2.0', id, result: { resourceTemplates: [] } };
      }
      if (method === 'tools/call') {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        const output = await executeTool(toolName, toolArgs);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
          },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32601, message: `Method not found: ${method}` },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32000, message: err?.message || String(err) },
      };
    }
  };
}

export function startStdioServer(stdin = process.stdin, stdout = process.stdout) {
  const handle = createJsonRpcHandler();
  let buffer = Buffer.alloc(0);
  let processing = false;

  function writeReply(reply) {
    if (!reply) return;
    stdout.write(`${JSON.stringify(reply)}\n`);
  }

  async function processBuffer() {
    if (processing) return;
    processing = true;
    try {
      while (buffer.length > 0) {
        const asStr = buffer.toString('utf8');
        if (asStr.startsWith('Content-Length:')) {
          const sepIdx = buffer.indexOf('\r\n\r\n');
          if (sepIdx === -1) return;
          const headerText = buffer.subarray(0, sepIdx).toString('utf8');
          const m = headerText.match(/Content-Length:\s*(\d+)/i);
          if (!m) {
            buffer = Buffer.alloc(0);
            return;
          }
          const len = Number(m[1]);
          const bodyStart = sepIdx + 4;
          if (buffer.length < bodyStart + len) return;
          const bodyBuf = buffer.subarray(bodyStart, bodyStart + len);
          buffer = buffer.subarray(bodyStart + len);
          const msg = JSON.parse(bodyBuf.toString('utf8'));
          const reply = await handle(msg);
          if (reply) {
            const payload = Buffer.from(JSON.stringify(reply), 'utf8');
            stdout.write(`Content-Length: ${payload.length}\r\n\r\n`);
            stdout.write(payload);
          }
        } else {
          const nlIdx = buffer.indexOf('\n');
          if (nlIdx === -1) return;
          const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
          buffer = buffer.subarray(nlIdx + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          const reply = await handle(msg);
          writeReply(reply);
        }
      }
    } finally {
      processing = false;
    }
  }

  stdin.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
    processBuffer().catch((err) => {
      process.stderr.write(`postman-escape-mcp error: ${err?.stack || err}\n`);
    });
  });
}
