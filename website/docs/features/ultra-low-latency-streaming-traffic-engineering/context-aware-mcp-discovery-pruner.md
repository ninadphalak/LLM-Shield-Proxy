# Tool Catalog Policy Filter (MCP Discovery)

## Overview
The **Tool Catalog Policy Filter** prunes disallowed tools from Model Context Protocol (MCP) `tools/list` discovery responses on `/v1/mcp` before they reach the model. The proxy applies tenant-specific Role-Based Access Control (RBAC) to ensure agents only "see" tools they are authorized to execute.

## Architectural Mechanics
* **Policy Filtering:** When the proxy intercepts a `tools/list` response, it checks each tool name against the tool rules of the caller's role. Unauthorized tools are stripped from the payload.
* **No cache:** The proxy does not cache the tool list. Each `tools/list` request goes to the tool server, and its answer is filtered.

## Practical Effect
This pruner acts as a filter on discovery. By hiding disallowed tools from the agent's context window, it shrinks the catalog size, saving tokens and reducing the attack surface. It does not intelligently rank tools based on user intent; it strictly enforces authorization bounds.
