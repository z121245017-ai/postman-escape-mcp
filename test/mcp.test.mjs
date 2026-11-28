import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { PROMPTS, RESOURCES, TOOLS, createJsonRpcHandler, executeTool } from '../src/mcpServer.mjs';
import { runGitHubAction } from '../bin/github-action.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const MCP_BIN = path.join(ROOT_DIR, 'bin', 'postman-escape-mcp.mjs');
const ACTION_BIN = path.join(ROOT_DIR, 'bin', 'github-action.mjs');

// Dynamically assembled synthetic tokens so static Git scanners never flag test source
const SYNTH_JWT = [
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
  'eyJzdWIiOiJtZXJjaGFudF80MiIsInJvbGUiOiJhZG1pbiJ9',
  'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
].join('.');
const SYNTH_STRIPE = ['sk', 'live', 'fixture9988776655443322'].join('_');
const SYNTH_GH_PAT = ['ghp', 'fixtureTokenAlphaBetaGamma123456'].join('_');
const SYNTH_AWS = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
const SYNTH_BEARER = ['live', 'bearer', 'tok', '9988776655'].join('_');

function startEmptyEnvMcpProcess() {
  const child = spawn(process.execPath, [MCP_BIN], {
    env: { PATH: process.env.PATH || '' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let buf = '';
  const waiters = new Map();

  child.stdout.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      const resolve = waiters.get(msg.id);
      if (resolve) resolve(msg);
    }
  });

  function rpc(id, method, params = {}) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`RPC timeout id=${id} ${method}`)), 5000);
      waiters.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  return { child, rpc };
}

test('1. Dockerfile, glama.json, action.yml, and README.md meet Glama A+ & GitHub Marketplace specs', () => {
  const glama = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'glama.json'), 'utf8'));
  assert.equal(glama.$schema, 'https://glama.ai/mcp/schemas/server.json');
  assert.deepEqual(glama.maintainers, ['z121245017-ai']);

  const dockerfile = fs.readFileSync(path.join(ROOT_DIR, 'Dockerfile'), 'utf8');
  assert.match(dockerfile, /^FROM node:22-alpine/m);
  assert.match(dockerfile, /^USER node/m);
  assert.match(dockerfile, /ENTRYPOINT \["node", "\/app\/bin\/postman-escape-mcp\.mjs"\]/);

  for (const rel of [
    'package.json',
    'LICENSE',
    'README.md',
    'glama.json',
    'action.yml',
    'bin/postman-escape-mcp.mjs',
    'bin/github-action.mjs',
    'src/mcpServer.mjs',
    'src/compiler.mjs',
    'src/audit.mjs',
  ]) {
    assert.equal(fs.existsSync(path.join(ROOT_DIR, rel)), true, `Missing required file ${rel}`);
  }

  // Ensure paid offline browser workbench is NOT included in the public open-core repository
  assert.equal(fs.existsSync(path.join(ROOT_DIR, 'web', 'postman-escape-studio.html')), false);
  assert.equal(fs.existsSync(path.join(ROOT_DIR, 'postman-escape-studio.html')), false);

  const actionYml = fs.readFileSync(path.join(ROOT_DIR, 'action.yml'), 'utf8');
  assert.match(actionYml, /^name:\s*'Postman Escape Secret & Migration Gate'/m);
  const descMatch = actionYml.match(/^description:\s*'([^']+)'/m);
  assert.ok(descMatch, 'action.yml must contain single-quoted description');
  assert.ok(descMatch[1].length <= 125, `Marketplace description must be <= 125 chars, got ${descMatch[1].length}`);
  assert.match(actionYml, /using:\s*'node20'/);
  assert.match(actionYml, /main:\s*'bin\/github-action\.mjs'/);

  const readme = fs.readFileSync(path.join(ROOT_DIR, 'README.md'), 'utf8');
  assert.match(
    readme,
    /https:\/\/glama\.ai\/mcp\/servers\/z121245017-ai\/postman-escape-mcp\/badges\/score\.svg/
  );
  assert.match(readme, /uses:\s*z121245017-ai\/postman-escape-mcp@v1/);
});

test('2. JSON-RPC handler initializes with SERVER_INSTRUCTIONS and lists all 4 annotated tools', async () => {
  const handle = createJsonRpcHandler();
  const initRes = await handle({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(initRes.result.serverInfo.name, 'postman-escape-mcp');
  assert.equal(initRes.result.serverInfo.version, '1.0.0');
  assert.ok(initRes.result.instructions.includes('scan_api_collection_secrets'));
  assert.deepEqual(initRes.result.capabilities, { tools: {}, prompts: {}, resources: {} });

  const listRes = await handle({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.equal(listRes.result.tools.length, 4);
  assert.deepEqual(
    listRes.result.tools.map((t) => t.name),
    [
      'convert_postman_to_bruno',
      'convert_postman_to_hurl',
      'scan_api_collection_secrets',
      'audit_pm_script_compatibility',
    ]
  );

  for (const tool of TOOLS) {
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.destructiveHint, false);
    assert.equal(tool.annotations.idempotentHint, true);
    assert.equal(tool.annotations.openWorldHint, false);
    assert.equal(tool.inputSchema.additionalProperties, false);
  }
});

test('3. JSON-RPC handler serves prompts/list, prompts/get, resources/list, resources/read, and resources/templates/list', async () => {
  const handle = createJsonRpcHandler();

  const promptsRes = await handle({ jsonrpc: '2.0', id: 3, method: 'prompts/list' });
  assert.equal(promptsRes.result.prompts.length, PROMPTS.length);

  const promptGet = await handle({
    jsonrpc: '2.0',
    id: 4,
    method: 'prompts/get',
    params: { name: 'pre-commit-api-secret-gate', arguments: { content: 'headers {\n  x-api-key: demo\n}' } },
  });
  assert.equal(promptGet.result.messages.length, 1);
  assert.match(promptGet.result.messages[0].content.text, /scan_api_collection_secrets/);

  const resourcesRes = await handle({ jsonrpc: '2.0', id: 5, method: 'resources/list' });
  assert.equal(resourcesRes.result.resources.length, RESOURCES.length);

  const resourceRead = await handle({
    jsonrpc: '2.0',
    id: 6,
    method: 'resources/read',
    params: { uri: 'postman-escape://guides/bruno-hurl-migration-rules' },
  });
  assert.match(resourceRead.result.contents[0].text, /#8680/);

  const templatesRes = await handle({ jsonrpc: '2.0', id: 7, method: 'resources/templates/list' });
  assert.deepEqual(templatesRes.result, { resourceTemplates: [] });
});

test('4. empty-env stdio MCP server answers newline-delimited JSON-RPC initialize, tools/list, prompts/list, and resources/list', async () => {
  const { child, rpc } = startEmptyEnvMcpProcess();
  try {
    const init = await rpc(10, 'initialize', { protocolVersion: '2024-11-05' });
    assert.equal(init.result.serverInfo.name, 'postman-escape-mcp');
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);

    const tools = await rpc(11, 'tools/list', {});
    assert.equal(tools.result.tools.length, 4);

    const prompts = await rpc(12, 'prompts/list', {});
    assert.equal(prompts.result.prompts.length, 2);

    const resources = await rpc(13, 'resources/list', {});
    assert.equal(resources.result.resources.length, 2);

    const callRes = await rpc(14, 'tools/call', {
      name: 'scan_api_collection_secrets',
      arguments: {
        fileName: 'clean.bru',
        content: 'headers {\n  Authorization: Bearer {{auth_bearer_token}}\n}\n',
      },
    });
    const parsed = JSON.parse(callRes.result.content[0].text);
    assert.equal(parsed.clean, true);
    assert.equal(parsed.totalFindings, 0);
  } finally {
    child.kill();
  }
});

test('5. empty-env stdio MCP server answers Content-Length framed JSON-RPC messages', async () => {
  const child = spawn(process.execPath, [MCP_BIN], {
    env: { PATH: process.env.PATH || '' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  try {
    const reqPayload = Buffer.from(
      JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'ping', params: {} }),
      'utf8'
    );
    const responsePromise = new Promise((resolve, reject) => {
      let raw = Buffer.alloc(0);
      const timer = setTimeout(() => reject(new Error('Content-Length timeout')), 5000);
      child.stdout.on('data', (chunk) => {
        raw = Buffer.concat([raw, chunk]);
        const sep = raw.indexOf('\r\n\r\n');
        if (sep === -1) return;
        const header = raw.subarray(0, sep).toString('utf8');
        const m = header.match(/Content-Length:\s*(\d+)/i);
        if (!m) return;
        const len = Number(m[1]);
        if (raw.length < sep + 4 + len) return;
        clearTimeout(timer);
        const body = JSON.parse(raw.subarray(sep + 4, sep + 4 + len).toString('utf8'));
        resolve(body);
      });
    });

    child.stdin.write(`Content-Length: ${reqPayload.length}\r\n\r\n`);
    child.stdin.write(reqPayload);
    const reply = await responsePromise;
    assert.equal(reply.id, 99);
    assert.deepEqual(reply.result, {});
  } finally {
    child.kill();
  }
});

test('6. tools/call convert_postman_to_bruno repairs Bruno #8680 enabled:null, normalizes dotted vars, and scrubs secrets', async () => {
  const collection = {
    info: { name: 'Checkout Gateway' },
    variable: [{ key: 'api.base.url', value: 'https://api.checkout.example', enabled: null }],
    item: [
      {
        name: 'Create Charge',
        request: {
          method: 'POST',
          header: [
            { key: 'Content-Type', value: 'application/json', enabled: null },
            { key: 'Authorization', value: `Bearer ${SYNTH_JWT}`, enabled: true },
            { key: 'x-api-key', value: SYNTH_STRIPE, enabled: null },
          ],
          body: {
            mode: 'raw',
            raw: JSON.stringify({ merchantId: '{{merchant.account.id}}' }),
          },
          url: {
            raw: '{{api.base.url}}/v1/charges?region=us',
            query: [{ key: 'region', value: 'us', enabled: null }],
          },
        },
      },
    ],
  };

  const environment = {
    name: 'Staging',
    _postman_variable_scope: 'environment',
    values: [
      { key: 'merchant.account.id', value: 'acct_01', enabled: null },
      { key: 'aws.secret.token', value: SYNTH_AWS, type: 'secret', enabled: null },
    ],
  };

  const out = await executeTool('convert_postman_to_bruno', {
    collectionJson: JSON.stringify(collection),
    environmentJson: JSON.stringify(environment),
  });

  assert.equal(out.projectName, 'Checkout Gateway');
  assert.equal(out.summary.requestsCount, 1);
  assert.equal(out.summary.nullEnabledRepaired, 6);
  assert.ok(out.summary.scrubbedSecretsCount >= 3);

  const bruReq = out.files['bruno/01-create-charge.bru'];
  assert.match(bruReq, /url: \{\{api_base_url\}\}\/v1\/charges\?region=us/);
  assert.match(bruReq, /Authorization: Bearer \{\{auth_jwt_token\}\}/);
  assert.match(bruReq, /"merchantId": "\{\{merchant_account_id\}\}"/);

  for (const content of Object.values(out.files)) {
    assert.equal(content.includes(SYNTH_JWT), false);
    assert.equal(content.includes(SYNTH_STRIPE), false);
    assert.equal(content.includes(SYNTH_AWS), false);
  }
});

test('7. tools/call convert_postman_to_hurl compiles Postman v2.1 scripts into [Captures] and [Asserts]', async () => {
  const collection = {
    info: { name: 'Auth Flow' },
    item: [
      {
        name: 'Issue Token',
        event: [
          {
            listen: 'test',
            script: {
              exec: [
                'const data = pm.response.json();',
                "pm.environment.set('session.token', data.auth.accessToken);",
                "pm.test('200 and admin role', () => {",
                '  pm.response.to.have.status(200);',
                "  pm.expect(data.auth.role).to.equal('admin');",
                '});',
              ],
            },
          },
        ],
        request: {
          method: 'POST',
          url: 'https://auth.example/v1/login',
        },
      },
    ],
  };

  const out = await executeTool('convert_postman_to_hurl', {
    inputJson: JSON.stringify(collection),
  });

  assert.equal(out.sourceFormat, 'collection');
  const suite = out.files['hurl/suite.hurl'];
  assert.match(suite, /POST https:\/\/auth\.example\/v1\/login/);
  assert.match(suite, /HTTP 200/);
  assert.match(suite, /\[Captures\]\nsession_token: jsonpath "\$\.auth\.accessToken"/);
  assert.match(suite, /\[Asserts\]\nstatus == 200\njsonpath "\$\.auth\.role" == "admin"/);
});

test('8. tools/call convert_postman_to_hurl imports HTTP .har captures, extracts {{base_url}}, and scrubs cookies/tokens', async () => {
  const har = {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'POST',
            url: 'https://api.har-demo.example/v1/orders?api_key=live_query_secret_9090',
            cookies: [{ name: 'sid', value: 'live_cookie_xyz987' }],
            headers: [
              { name: 'Content-Type', value: 'application/json' },
              { name: 'Authorization', value: `Bearer ${SYNTH_BEARER}` },
            ],
            postData: {
              mimeType: 'application/json',
              text: JSON.stringify({ orderId: 'ord_1', access_token: 'inline_tok_777' }),
            },
          },
          response: { status: 202 },
        },
      ],
    },
  };

  const out = await executeTool('convert_postman_to_hurl', {
    inputJson: JSON.stringify(har),
    includeIndividualFiles: false,
  });

  assert.equal(out.sourceFormat, 'har');
  assert.equal(out.summary.scrubbedSecretsCount, 4);
  assert.equal(Object.keys(out.files).includes('hurl/suite.hurl'), true);
  assert.match(out.files['hurl/suite.hurl'], /POST \{\{base_url\}\}\/v1\/orders/);
  assert.match(out.files['hurl/suite.hurl'], /HTTP 202/);
  assert.equal(out.files['hurl/suite.hurl'].includes(SYNTH_BEARER), false);
  assert.equal(out.files['hurl/suite.hurl'].includes('live_cookie_xyz987'), false);
});

test('9. tools/call scan_api_collection_secrets detects Bearer JWT, Basic, x-api-key, Cookie, and env secrets with exact lines and zero plaintext leaks', async () => {
  const collectionJson = JSON.stringify(
    {
      info: { name: 'Leak Check API' },
      item: [
        {
          name: 'Get Secret Resource',
          request: {
            method: 'GET',
            auth: {
              type: 'basic',
              basic: [
                { key: 'username', value: 'svc_user' },
                { key: 'password', value: 'LiveBasicPass!2026' },
              ],
            },
            header: [
              { key: 'Authorization', value: `Bearer ${SYNTH_JWT}` },
              { key: 'x-api-key', value: SYNTH_GH_PAT },
              { key: 'Cookie', value: 'sid=live_session_cookie_555' },
            ],
            url: 'https://api.example/v1/secret',
          },
        },
      ],
    },
    null,
    2
  );

  const scan = await executeTool('scan_api_collection_secrets', {
    content: collectionJson,
    fileName: 'leak.postman_collection.json',
  });

  assert.equal(scan.clean, false);
  assert.equal(scan.format, 'postman_collection');
  assert.equal(scan.totalFindings, 4);
  for (const f of scan.findings) {
    assert.ok(f.line > 1, `Expected line > 1, got ${f.line}`);
  }

  const serialized = JSON.stringify(scan);
  assert.equal(serialized.includes(SYNTH_JWT), false);
  assert.equal(serialized.includes(SYNTH_GH_PAT), false);
  assert.equal(serialized.includes('LiveBasicPass!2026'), false);
  assert.equal(serialized.includes('live_session_cookie_555'), false);
});

test('10. tools/call scan_api_collection_secrets audits Bruno .bru files (flags live secrets, passes clean {{var}} + vars:secret)', async () => {
  const dirtyBru = [
    'meta {',
    '  name: Dirty Login',
    '  type: http',
    '  seq: 1',
    '}',
    '',
    'post {',
    '  url: {{api_base_url}}/v1/login?api_key=live_qkey_123456',
    '  body: json',
    '  auth: basic',
    '}',
    '',
    'headers {',
    `  Authorization: Bearer ${SYNTH_JWT}`,
    '  Cookie: sid=raw_cookie_value_999',
    '}',
    '',
    'auth:basic {',
    '  username: admin',
    '  password: RawBrunoPassword!99',
    '}',
  ].join('\n');

  const dirtyRes = await executeTool('scan_api_collection_secrets', {
    content: dirtyBru,
    fileName: 'dirty-login.bru',
  });
  assert.equal(dirtyRes.clean, false);
  assert.equal(dirtyRes.format, 'bruno_bru');
  assert.equal(dirtyRes.totalFindings, 4);
  assert.deepEqual(
    dirtyRes.findings.map((f) => f.line),
    [8, 14, 15, 20]
  );

  const cleanEnvBru = [
    'vars {',
    '  api_base_url: https://staging.api.example',
    '}',
    '',
    'vars:secret [',
    '  auth_jwt_token,',
    '  basic_auth_password',
    ']',
  ].join('\n');

  const cleanRes = await executeTool('scan_api_collection_secrets', {
    content: cleanEnvBru,
    fileName: 'staging.bru',
  });
  assert.equal(cleanRes.clean, true);
  assert.equal(cleanRes.totalFindings, 0);
});

test('11. tools/call audit_pm_script_compatibility flags pm.sendRequest and CryptoJS in both Collection JSON and raw JS snippets', async () => {
  const rawScript = [
    "const hmac = CryptoJS.HmacSHA256('payload', pm.environment.get('signing.secret'));",
    "pm.sendRequest('https://auth.example/oauth', function (err, res) {",
    "  pm.environment.set('oauth.token', res.json().token);",
    '});',
  ].join('\n');

  const rawAudit = await executeTool('audit_pm_script_compatibility', {
    source: rawScript,
    phase: 'prerequest',
    fileName: 'prereq.js',
  });

  assert.equal(rawAudit.compatible, false);
  assert.equal(rawAudit.inputKind, 'raw_pm_script');
  assert.equal(rawAudit.summary.manualReviewCount, 2);
  assert.equal(rawAudit.manualReviewItems[0].ruleId, 'SANDBOX_CRYPTOJS');
  assert.equal(rawAudit.manualReviewItems[0].line, 1);
  assert.ok(rawAudit.manualReviewItems[0].migrationGuide.bruno.includes('node:crypto'));
  assert.equal(rawAudit.manualReviewItems[1].ruleId, 'PM_SEND_REQUEST');
  assert.equal(rawAudit.manualReviewItems[1].line, 2);

  const colJson = JSON.stringify(
    {
      info: { name: 'Legacy Callback Collection' },
      item: [
        {
          name: 'Signed Webhook',
          event: [
            {
              listen: 'prerequest',
              script: {
                exec: [
                  "pm.environment.set('nonce', '123');",
                  "pm.sendRequest('https://token.example', () => {});",
                ],
              },
            },
          ],
          request: { method: 'POST', url: 'https://api.example/webhook' },
        },
      ],
    },
    null,
    2
  );

  const colAudit = await executeTool('audit_pm_script_compatibility', {
    source: colJson,
    fileName: 'legacy.postman_collection.json',
  });
  assert.equal(colAudit.compatible, false);
  assert.equal(colAudit.inputKind, 'postman_collection');
  assert.equal(colAudit.summary.manualReviewCount, 1);
  assert.ok(colAudit.manualReviewItems[0].line > 5);
});

test('12. CLI --list and --cli execute deterministically from child process', () => {
  const listRun = spawnSync(process.execPath, [MCP_BIN, '--list'], { encoding: 'utf8' });
  assert.equal(listRun.status, 0);
  const tools = JSON.parse(listRun.stdout);
  assert.equal(tools.length, 4);

  const cliRun = spawnSync(
    process.execPath,
    [
      MCP_BIN,
      '--cli',
      'audit_pm_script_compatibility',
      JSON.stringify({ source: 'pm.response.to.have.status(201);', phase: 'test' }),
    ],
    { encoding: 'utf8' }
  );
  assert.equal(cliRun.status, 0);
  const parsed = JSON.parse(cliRun.stdout);
  assert.equal(parsed.compatible, true);
  assert.deepEqual(parsed.transpiledPreview.hurlAsserts, ['status == 201']);
});

test('13. GitHub Action exits 1 with ::error file=...,line=...:: annotations, GITHUB_OUTPUT, and GITHUB_STEP_SUMMARY on leaked secrets & pm.sendRequest', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'postman-escape-action-dirty-'));
  try {
    const dirtyColPath = path.join(tmpDir, 'checkout.postman_collection.json');
    fs.writeFileSync(
      dirtyColPath,
      JSON.stringify(
        {
          info: { name: 'Dirty PR Collection' },
          item: [
            {
              name: 'Fetch Token',
              event: [
                {
                  listen: 'prerequest',
                  script: { exec: ["pm.sendRequest('https://auth.example/token', () => {});"] },
                },
              ],
              request: {
                method: 'GET',
                header: [{ key: 'Authorization', value: `Bearer ${SYNTH_JWT}` }],
                url: 'https://api.example/v1/profile',
              },
            },
          ],
        },
        null,
        2
      ),
      'utf8'
    );

    // Unrelated package.json must be ignored automatically without false positives
    fs.writeFileSync(path.join(tmpDir, 'package.json'), JSON.stringify({ name: 'demo-repo' }), 'utf8');

    const ghOutput = path.join(tmpDir, 'gh_output.txt');
    const ghSummary = path.join(tmpDir, 'gh_summary.md');

    let capturedOut = '';
    const exitCode = runGitHubAction({
      argv: [],
      env: {
        GITHUB_WORKSPACE: tmpDir,
        'INPUT_PATHS': '.',
        'INPUT_FAIL-ON-SECRETS': 'true',
        'INPUT_FAIL-ON-INCOMPATIBLE-SCRIPTS': 'true',
        GITHUB_OUTPUT: ghOutput,
        GITHUB_STEP_SUMMARY: ghSummary,
      },
      stdout: { write: (s) => (capturedOut += s) },
      stderr: { write: () => {} },
    });

    assert.equal(exitCode, 1);
    assert.match(
      capturedOut,
      /::error file=checkout\.postman_collection\.json,line=\d+,col=\d+,title=Leaked API Secret \(jwt_token\)::/
    );
    assert.match(
      capturedOut,
      /::error file=checkout\.postman_collection\.json,line=\d+,col=\d+,title=Incompatible pm\.\* Script \(PM_SEND_REQUEST\)::/
    );
    assert.equal(capturedOut.includes(SYNTH_JWT), false);

    const outKv = fs.readFileSync(ghOutput, 'utf8');
    assert.match(outKv, /^scanned-files=1$/m);
    assert.match(outKv, /^secrets-found=1$/m);
    assert.match(outKv, /^script-issues-found=1$/m);

    const summaryMd = fs.readFileSync(ghSummary, 'utf8');
    assert.match(summaryMd, /BLOCKED/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('14. GitHub Action exits 0 on clean Bruno/Postman workspace and honors fail-on-incompatible-scripts=false', () => {
  const cleanRun = spawnSync(
    process.execPath,
    [ACTION_BIN, '--workspace', ROOT_DIR, '--paths', 'examples/clean-bruno'],
    { encoding: 'utf8' }
  );
  assert.equal(cleanRun.status, 0);
  assert.match(cleanRun.stdout, /PASS: scanned 1 API file\(s\), 0 leaked secret\(s\)/);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'postman-escape-action-lenient-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, 'script-only.postman_collection.json'),
      JSON.stringify({
        info: { name: 'Script Only' },
        item: [
          {
            name: 'Subreq',
            event: [{ listen: 'test', script: { exec: ["pm.sendRequest('https://x.example', () => {});"] } }],
            request: { method: 'GET', url: '{{base_url}}/ping' },
          },
        ],
      }),
      'utf8'
    );

    let out = '';
    const code = runGitHubAction({
      argv: [],
      env: {
        GITHUB_WORKSPACE: tmpDir,
        'INPUT_PATHS': '.',
        'INPUT_FAIL-ON-SECRETS': 'true',
        'INPUT_FAIL-ON-INCOMPATIBLE-SCRIPTS': 'false',
      },
      stdout: { write: (s) => (out += s) },
      stderr: { write: () => {} },
    });
    assert.equal(code, 0);
    assert.match(out, /PASS: scanned 1 API file\(s\), 0 leaked secret\(s\), 1 incompatible pm\.\* script item\(s\)/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
