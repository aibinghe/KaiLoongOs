import type { ToolAccessContract, ToolResourceAccess } from '@kailoongos/contracts/toolAccess'

const residentToolNames = new Set([
  'call_tool',
  'edit_file',
  'read_file',
  'run_command',
  'tool_search',
  'write_file',
])

export function isResidentToolName(name: string): boolean { return residentToolNames.has(name) }

// Exact tool names, not command-prefix inference. Dynamic effects remain unknown.
const resources = new Map<string, readonly ToolResourceAccess[]>()
function declare(names: string, ...access: ToolResourceAccess[]): void {
  for (const name of names.split(' ')) {
    if (resources.has(name)) throw new Error(`Duplicate tool access declaration: ${name}`)
    resources.set(name, access)
  }
}

declare('read_file', { kind: 'filesystem', access: 'read', scope: 'workspace', argument: 'path' })
declare('edit_file write_file', { kind: 'filesystem', access: 'write', scope: 'workspace', argument: 'path' })
declare('run_command', { kind: 'process', access: 'execute', scope: 'host' }, { kind: 'filesystem', access: 'unknown', scope: 'unknown' }, { kind: 'network', access: 'unknown', scope: 'unknown' })
declare('ask_user', { kind: 'session', access: 'write', scope: 'run' })
declare('tool_search call_tool use_skill', { kind: 'session', access: 'write', scope: 'run' })
declare('terminal', { kind: 'process', access: 'write', scope: 'run' })
declare('web', { kind: 'network', access: 'read', scope: 'external' }, { kind: 'memory', access: 'write', scope: 'run' })
declare('memory', { kind: 'memory', access: 'write', scope: 'profile' })
declare('agent', { kind: 'session', access: 'write', scope: 'run' }, { kind: 'external', access: 'unknown', scope: 'unknown' })

export function builtInToolAccess(name: string): ToolAccessContract {
  const access = resources.get(name)
  if (!access) throw new Error(`Missing tool access declaration: ${name}`)
  return { source: 'builtin', exposure: isResidentToolName(name) ? 'resident' : 'deferred', output: 'ToolResult', resources: access }
}

export function declaredBuiltInToolNames(): string[] { return [...resources.keys()].sort() }
