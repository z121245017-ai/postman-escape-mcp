#!/usr/bin/env node
import { SERVER_VERSION, TOOLS, executeTool, startStdioServer } from '../src/mcpServer.mjs';

const args = process.argv.slice(2);

if (args.includes('--help') || args.includes('-h')) {
  console.log(
    `postman-escape-mcp v${SERVER_VERSION} — MCP Server & CLI for Postman / HAR -> Bruno (.bru) & Hurl (.hurl)\n\nUsage:\n  postman-escape-mcp                       Start MCP stdio server\n  postman-escape-mcp --list                List available MCP tools\n  postman-escape-mcp --cli <tool> [json]   Invoke one tool directly and print JSON\n  postman-escape-mcp --version             Print version\n`
  );
  process.exit(0);
}

if (args.includes('--version') || args.includes('-v')) {
  console.log(SERVER_VERSION);
  process.exit(0);
}

if (args.includes('--list')) {
  console.log(JSON.stringify(TOOLS, null, 2));
  process.exit(0);
}

const cliIdx = args.indexOf('--cli');
if (cliIdx !== -1) {
  const toolName = args[cliIdx + 1];
  const rawJson = args[cliIdx + 2] || '{}';
  if (!toolName) {
    console.error('Missing tool name after --cli');
    process.exit(1);
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    console.error(`Invalid JSON arguments: ${err.message}`);
    process.exit(1);
  }
  executeTool(toolName, parsed)
    .then((res) => {
      console.log(JSON.stringify(res, null, 2));
    })
    .catch((err) => {
      console.error(err?.message || String(err));
      process.exit(1);
    });
} else {
  startStdioServer();
}
