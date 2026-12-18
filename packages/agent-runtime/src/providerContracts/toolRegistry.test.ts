import { describe, expect, it } from 'vitest'
import { getAllTools, getResidentToolsForMode, getToolByName, getToolsForMode, validateToolArgs } from '@kailoongos/tools/toolRegistry'
import { toolsToAnthropicFormat, toolsToOpenAIFormat } from '@kailoongos/models/toolSchemas'

describe('run_command concurrency safety', () => {
  it.each([
    'echo first > same.txt', 'echo second >> same.txt', 'cat input.txt > same.txt',
    'git diff --output=same.txt', 'git branch new-branch', 'git status; echo changed > same.txt',
    'ls && echo changed > same.txt', 'pwd || echo changed > same.txt',
    'cat input.txt | tee same.txt', 'echo $(touch same.txt)', 'echo `touch same.txt`',
    'pwd\necho changed > same.txt', 'Get-Content input.txt | Set-Content same.txt',
    'Get-ChildItem; Remove-Item same.txt', 'node --version', 'git status --short',
    'unrecognized-tool argument',
  ])('keeps arbitrary shell serial: %s', command => {
    const tool = getToolByName('run_command')!
    const safe = tool.isConcurrencySafeFor ? tool.isConcurrencySafeFor({ command }) : tool.isConcurrencySafe
    expect(safe).toBe(false)
  })
})

describe('orthogonal tool catalog contracts', () => {
  it('exposes the 6 resident primitives and 6 deferred tools (12 total)', () => {
    expect(getAllTools().map(t => t.name).sort()).toEqual([
      'agent',
      'ask_user',
      'call_tool',
      'edit_file',
      'memory',
      'read_file',
      'run_command',
      'terminal',
      'tool_search',
      'use_skill',
      'web',
      'write_file',
    ])
    expect(getResidentToolsForMode('vibe').map(t => t.name)).toEqual([
      'call_tool',
      'edit_file',
      'read_file',
      'run_command',
      'tool_search',
      'write_file',
    ])
    expect(getToolByName('git_status')).toBeUndefined()
  })

  it('emits closed schemas and strict nullable optionals for OpenAI', () => {
    const tools = toolsToOpenAIFormat(getToolsForMode('vibe'), { strict: true }) as any[]
    const runCommand = tools.find(tool => tool.function.name === 'run_command')
    const readFile = tools.find(tool => tool.function.name === 'read_file')
    const editFile = tools.find(tool => tool.function.name === 'edit_file')

    expect(readFile.function.strict).toBe(true)
    expect(readFile.function.parameters.additionalProperties).toBe(false)
    expect(runCommand.function.parameters.required).toEqual([
      'command', 'cwd', 'timeout',
    ])
    const editItemSchema = editFile.function.parameters.properties.edits.items
    expect(editItemSchema.additionalProperties).toBe(false)
  })

  it('includes array item schemas for Anthropic and rejects extra arguments', () => {
    const tools = toolsToAnthropicFormat(getToolsForMode('vibe')) as any[]
    const web = tools.find(tool => tool.name === 'web')

    expect(web.input_schema.properties.domains.items).toEqual({ type: 'string' })
    expect(validateToolArgs('read_file', { path: 'a.png', surprise: true })).toEqual({ valid: false, error: 'Unexpected parameter: surprise' })
    expect(validateToolArgs('read_file', { path: 'a.png' })).toEqual({ valid: true })
  })

  it('validates consolidated domain tool arguments', () => {
    expect(validateToolArgs('terminal', { action: 'read', terminal_id: 'term-1', wait_ms: 1000 })).toEqual({ valid: true })
    expect(validateToolArgs('terminal', { action: 'invalid' })).toMatchObject({ valid: false })
    expect(validateToolArgs('web', { action: 'search', query: 'kailoongos' })).toEqual({ valid: true })
    expect(validateToolArgs('memory', { action: 'list' })).toEqual({ valid: true })
    expect(validateToolArgs('agent', { action: 'spawn', agent_type: 'research', objective: 'inspect' }).valid).toBe(false)
    expect(validateToolArgs('agent', { action: 'spawn', name: 'reader', agent_type: 'research', objective: 'inspect' })).toEqual({ valid: true })
    expect(validateToolArgs('terminal', { action: 'read', terminal_id: 't', input: 'stdin' }).valid).toBe(false)
    expect(validateToolArgs('terminal', { action: 'write', terminal_id: 't', chars: '\n' })).toEqual({ valid: true })
    expect(validateToolArgs('edit_file', { path: 'a.ts', edits: [{ old_text: 'a', new_text: 'b' }] })).toEqual({ valid: true })
  })
})
