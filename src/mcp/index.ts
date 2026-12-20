// SPDX-License-Identifier: MIT
// Copyright (c) 2026 mosnin
//
// The BlackFortress MCP server (stdio).

export { McpServer, serveStdio, startStdioServer, SUPPORTED_PROTOCOL_VERSIONS, LATEST_PROTOCOL_VERSION, MAX_MESSAGE_BYTES, RPC } from "./server.js";
export type { McpServerOptions, RpcResponse } from "./server.js";
export { TOOLS, UNTRUSTED_NOTICE, MAX_TOOL_FINDINGS, describeTool, filterFindings, okResult, errorResult, ToolError } from "./tools.js";
export type { ToolDef, ToolContext, ToolResult, ToolAnnotations, ScanFn } from "./tools.js";
export { allowedRootsFromEnv, resolveAllowedDir, isInside, RootError, ALLOWED_ROOTS_ENV } from "./roots.js";
export { lastScanPath, saveLastScan, loadLastScan, readScanFile, parseScanResult, ScanFileError, STATE_DIR, LAST_SCAN_FILE } from "./lastscan.js";
export { buildIgnoreRule, isFingerprint, AcceptError, MAX_ACCEPT_DAYS } from "./accept.js";
export type { AcceptInput } from "./accept.js";
export { loadHarness, setHarnessForTests, isInputError, HarnessUnavailableError, AGENT_TARGETS } from "./harness-bridge.js";
export type { HarnessApi, AgentTarget, HookDecision } from "./harness-bridge.js";
export { lookupRule, allRules } from "./catalog.js";
export type { RuleInfo } from "./catalog.js";
export { checkSchema } from "./schema.js";
export type { JsonSchema } from "./schema.js";
