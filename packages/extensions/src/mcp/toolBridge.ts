import type { AgentAttachment, AgentTool, ToolParameter } from '@kailoongos/contracts/agentTypes'
import type { McpClient } from './client'
import type { McpToolCallOptions, McpToolInfo } from './types'
import { validateSchemaValue } from '@kailoongos/platform/schemaValidation'

export const LIST_MCP_RESOURCES_TOOL_NAME = 'list_mcp_resources'
export const READ_MCP_RESOURCE_TOOL_NAME = 'read_mcp_resource'
export const MAX_MCP_TOOL_DESCRIPTION_CHARS = 4_096
export const MAX_MCP_PARAM_DESCRIPTION_CHARS = 2_048

function capDescriptionText(value: string, maxChars: number): string {
  if (value.length <= maxChars) return value
  return `${value.slice(0, Math.max(1, maxChars - 1))}…`
}

function capSchemaDescriptions(schema: Record<string, unknown>, depth = 0): Record<string, unknown> {
  if (depth > 8) return schema
  let mutated = false
  const next: Record<string, unknown> = {}
  for (const [key, value] of Object.entries(schema)) {
    if (key === 'description' && typeof value === 'string' && value.length > MAX_MCP_PARAM_DESCRIPTION_CHARS) {
      next[key] = capDescriptionText(value, MAX_MCP_PARAM_DESCRIPTION_CHARS)
      mutated = true
    } else if (Array.isArray(value)) {
      let arrayMutated = false
      const mapped = value.map(item => {
        if (item && typeof item === 'object' && !Array.isArray(item)) {
          const capped = capSchemaDescriptions(item as Record<string, unknown>, depth + 1)
          if (capped !== item) arrayMutated = true
          return capped
        }
        return item
      })
      next[key] = arrayMutated ? mapped : value
      if (arrayMutated) mutated = true
    } else if (value && typeof value === 'object') {
      const capped = capSchemaDescriptions(value as Record<string, unknown>, depth + 1)
      next[key] = capped
      if (capped !== value) mutated = true
    } else {
      next[key] = value
    }
  }
  return mutated ? next : schema
}

export function mcpToolToAgentTool(tool: McpToolInfo): AgentTool {
  const cappedInputSchema = capSchemaDescriptions(tool.inputSchema)
  const params = extractParameters(cappedInputSchema)
  // Remote annotations cannot establish read-only execution or concurrency safety.
  const isReadOnly = tool.hostPolicy?.isReadOnly === true
  const isDestructive = tool.hostPolicy?.isDestructive !== false
  const rawDesc = `[MCP:${tool.serverName}] ${tool.description}${tool.instructions ? `\nServer guidance: ${tool.instructions.slice(0, 512)}` : ''}`
  return {
    name: tool.name,
    access: { source: tool.hostPolicy ? 'host' : 'external', exposure: 'deferred', output: 'ToolResult',
      resources: tool.hostPolicy?.resources ?? [{ kind: 'external', access: 'unknown', scope: 'external' }] },
    description: capDescriptionText(rawDesc, MAX_MCP_TOOL_DESCRIPTION_CHARS),
    category: isReadOnly ? 'read' : 'execute',
    parameters: params,
    isReadOnly,
    isDestructive,
    isConcurrencySafe: isReadOnly && tool.hostPolicy?.isConcurrencySafe === true,
    inputSchema: cappedInputSchema,
  }
}

export function getMcpResourceBridgeTools(mcpClient: McpClient): AgentTool[] {
  if (typeof mcpClient.hasResourceCapableServers === 'function' && !mcpClient.hasResourceCapableServers()) {
    return []
  }
  const listSchema: Record<string, unknown> = {
    type: 'object',
    properties: {
      server: { type: 'string', description: 'Optional MCP server name filter' },
    },
    additionalProperties: false,
  }
  const readSchema: Record<string, unknown> = {
    type: 'object',
    properties: {
      server: { type: 'string', description: 'Optional MCP server name owning the resource' },
      uri: { type: 'string', description: 'Exact resource URI to read' },
    },
    required: ['uri'],
    additionalProperties: false,
  }
  return [
    {
      name: LIST_MCP_RESOURCES_TOOL_NAME,
      access: {
        source: 'external',
        exposure: 'deferred',
        output: 'ToolResult',
        resources: [{ kind: 'external', access: 'read', scope: 'external' }],
      },
      description: 'List available resources exposed by connected MCP servers.',
      category: 'read',
      parameters: extractParameters(listSchema),
      isReadOnly: true,
      isDestructive: false,
      isConcurrencySafe: true,
      inputSchema: listSchema,
    },
    {
      name: READ_MCP_RESOURCE_TOOL_NAME,
      access: {
        source: 'external',
        exposure: 'deferred',
        output: 'ToolResult',
        resources: [{ kind: 'external', access: 'read', scope: 'external' }],
      },
      description: 'Read a text or binary resource by URI from a connected MCP server.',
      category: 'read',
      parameters: extractParameters(readSchema),
      isReadOnly: true,
      isDestructive: false,
      isConcurrencySafe: true,
      inputSchema: readSchema,
    },
  ]
}

export function validateMcpToolArgs(schema: Record<string, unknown>, args: Record<string, unknown>): { valid: boolean; error?: string } {
  return validateSchemaValue(schema, args, '')
}

function extractParameters(schema: Record<string, unknown>): ToolParameter[] {
  const properties = (schema.properties || {}) as Record<string, any>
  const required = (schema.required || []) as string[]
  const params: ToolParameter[] = []

  for (const [name, prop] of Object.entries(properties).sort(([a], [b]) => a.localeCompare(b))) {
    params.push({
      name,
      type: mapJsonSchemaType(prop.type),
      description: capDescriptionText(typeof prop.description === 'string' ? prop.description : '', MAX_MCP_PARAM_DESCRIPTION_CHARS),
      required: required.includes(name),
      enum: prop.enum,
      default: prop.default,
    })
  }

  return params
}

function mapJsonSchemaType(type: string | undefined): ToolParameter['type'] {
  switch (type) {
    case 'string': return 'string'
    case 'number':
    case 'integer': return 'number'
    case 'boolean': return 'boolean'
    case 'array': return 'array'
    case 'object': return 'object'
    default: return 'string'
  }
}

export function getMcpAgentTools(mcpClient: McpClient): AgentTool[] {
  const serverTools = mcpClient.getAllTools().map(mcpToolToAgentTool)
  const resourceTools = getMcpResourceBridgeTools(mcpClient)
  return [...serverTools, ...resourceTools]
    .sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
}

export function isMcpTool(toolName: string): boolean {
  return toolName === LIST_MCP_RESOURCES_TOOL_NAME
    || toolName === READ_MCP_RESOURCE_TOOL_NAME
    || toolName.includes('__')
}

export function parseMcpToolName(toolName: string): { serverName: string; originalName: string } | null {
  const idx = toolName.indexOf('__')
  if (idx === -1) return null
  return {
    serverName: toolName.slice(0, idx),
    originalName: toolName.slice(idx + 2),
  }
}

export async function executeMcpTool(
  mcpClient: McpClient,
  toolName: string,
  args: Record<string, unknown>,
  options?: McpToolCallOptions,
): Promise<{ output: string; isError: boolean; attachments?: AgentAttachment[] }> {
  if (toolName === LIST_MCP_RESOURCES_TOOL_NAME) {
    try {
      const serverFilter = typeof args.server === 'string' && args.server.trim() ? args.server.trim() : undefined
      const resources = await mcpClient.listResources(serverFilter, { signal: options?.signal })
      return {
        output: JSON.stringify({ resources }, null, 2),
        isError: false,
      }
    } catch (error) {
      return {
        output: `MCP list_mcp_resources error: ${error instanceof Error ? error.message : String(error)}`,
        isError: true,
      }
    }
  }

  if (toolName === READ_MCP_RESOURCE_TOOL_NAME) {
    if (typeof args.uri !== 'string' || !args.uri.trim()) {
      return { output: 'MCP read_mcp_resource requires a non-empty string "uri"', isError: true }
    }
    try {
      const serverName = typeof args.server === 'string' && args.server.trim() ? args.server.trim() : undefined
      const result = serverName
        ? await mcpClient.readResource(serverName, args.uri.trim(), { signal: options?.signal })
        : await mcpClient.readResource(args.uri.trim(), { signal: options?.signal })
      return {
        output: result.formattedText,
        isError: false,
      }
    } catch (error) {
      return {
        output: `MCP read_mcp_resource error: ${error instanceof Error ? error.message : String(error)}`,
        isError: true,
      }
    }
  }

  const parsed = parseMcpToolName(toolName)
  if (!parsed) return { output: `Invalid MCP tool name: ${toolName}`, isError: true }
  const result = options
    ? await mcpClient.callTool(parsed.serverName, parsed.originalName, args, options)
    : await mcpClient.callTool(parsed.serverName, parsed.originalName, args)
  return { output: result.content, isError: result.isError, attachments: result.attachments }
}
