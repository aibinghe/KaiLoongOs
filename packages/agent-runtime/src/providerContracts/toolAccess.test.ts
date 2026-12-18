import { describe, expect, it } from 'vitest'
import { getToolsForMode } from '@kailoongos/tools/toolRegistry'
import { toolsToAnthropicFormat, toolsToOpenAIFormat } from '@kailoongos/models/toolSchemas'

describe('declared tool catalog contracts', () => {
  it('preserves the legitimate vibe tool surface across protocol adapters', () => {
    const tools = getToolsForMode('vibe')
    const expected = tools.map(tool => tool.name)
    const chat = toolsToOpenAIFormat(tools) as Array<{ function: { name: string } }>
    const messages = toolsToAnthropicFormat(tools) as Array<{ name: string }>
    expect(chat.map(tool => tool.function.name)).toEqual(expected)
    expect(messages.map(tool => tool.name)).toEqual(expected)
    for (const name of ['run_command', 'edit_file', 'write_file', 'read_file', 'ask_user', 'tool_search', 'call_tool', 'terminal', 'web', 'memory', 'agent', 'use_skill']) {
      expect(expected).toContain(name)
    }
  })
})
