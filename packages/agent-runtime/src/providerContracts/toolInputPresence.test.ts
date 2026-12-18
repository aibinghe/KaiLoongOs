import { describe, expect, it } from 'vitest'
import { validateSchemaValue } from '@kailoongos/platform/schemaValidation'
import { validateToolArgs, getToolsForMode } from '@kailoongos/tools/toolRegistry'
import { toolsToAnthropicFormat, toolsToOpenAIFormat } from '@kailoongos/models/toolSchemas'
import { normalizeBuiltInToolArguments } from '@kailoongos/tools/toolArgumentNormalization'

type Schema = Record<string, unknown>
const schemas = (name: string): Schema[] => [
  ...(toolsToOpenAIFormat(getToolsForMode('vibe')) as Array<{ function: { name: string; parameters: Schema } }>).filter(t => t.function.name === name).map(t => t.function.parameters),
  ...(toolsToOpenAIFormat(getToolsForMode('vibe'), { strict: true }) as Array<{ function: { name: string; parameters: Schema } }>).filter(t => t.function.name === name).map(t => t.function.parameters),
  ...(toolsToAnthropicFormat(getToolsForMode('vibe')) as Array<{ name: string; input_schema: Schema }>).filter(t => t.name === name).map(t => t.input_schema),
]

// Strict protocols require nullable optionals to be present, including nested ones.
function fillNullable(schema: Schema, value: unknown): unknown {
  const alternatives = schema.anyOf as Schema[] | undefined
  if (alternatives) return fillNullable(alternatives.find(s => s.type !== 'null')!, value)
  if (Array.isArray(value)) return value.map(item => fillNullable(schema.items as Schema, item))
  if (!value || typeof value !== 'object' || !schema.properties) return value
  const result = { ...value } as Record<string, unknown>
  for (const [key, property] of Object.entries(schema.properties as Record<string, Schema>)) {
    if (key in result) result[key] = fillNullable(property, result[key])
    else if ((schema.required as string[] | undefined)?.includes(key) && validateSchemaValue(property, null).valid) result[key] = null
  }
  return result
}

const validCases: Array<[string, Record<string, unknown>]> = [
  ['write_file', { path: 'a.txt', content: 'hello' }],
  ['edit_file', { path: 'a.txt', edits: [{ old_text: 'a', new_text: 'b' }] }],
  ['read_file', { path: 'a.png' }],
  ['ask_user', { question: 'Proceed?' }],
  ['tool_search', { query: 'terminal' }],
  ['call_tool', { name: 'terminal', arguments: { action: 'list' } }],
  ['run_command', { command: 'fixture', cwd: '.', timeout: 5000 }],
  ['web', { action: 'search', query: 'fixture', domains: [] }],
  ['terminal', { action: 'read', terminal_id: 'term-1' }],
  ['memory', { action: 'list' }],
  ['agent', { action: 'list' }],
  ['use_skill', { skill: 'demo' }],
]
const invalidCases: Array<[string, Record<string, unknown>]> = [
  ['write_file', {}],
  ['write_file', { path: '', content: 'x' }],
  ['write_file', { path: null, content: 'x' }],
  ['edit_file', { path: 'a.txt', edits: [] }],
  ['read_file', {}],
  ['read_file', { path: '' }],
  ['read_file', { path: null }],
  ['ask_user', {}],
  ['ask_user', { question: '' }],
  ['tool_search', {}],
  ['tool_search', { query: '' }],
  ['run_command', { command: '' }],
  ['run_command', { command: null }],
  ['run_command', { command: 'fixture', cwd: '' }],
  ['run_command', { command: 'fixture', timeout: '' }],
  ['web', { action: 'fetch', urls: [] }],
  ['web', { action: 'fetch', urls: [''] }],
  ['terminal', { action: 'read', terminal_id: '' }],
  ['use_skill', { skill: '' }],
]

describe('field presence and explicit constraints', () => {
  it.each(validCases)('accepts %s %j across schema and runtime', (name, args) => {
    expect(validateToolArgs(name, args)).toEqual({ valid: true })
    for (const schema of schemas(name)) {
      const represented = fillNullable(schema, args) as Record<string, unknown>
      expect(validateSchemaValue(schema, represented)).toEqual({ valid: true })
      expect(validateToolArgs(name, represented)).toEqual({ valid: true })
    }
  })
  it.each(invalidCases)('rejects %s %j before dispatch', (name, args) => {
    expect(validateToolArgs(name, args).valid).toBe(false)
    for (const schema of schemas(name)) expect(validateSchemaValue(schema, fillNullable(schema, args)).valid).toBe(false)
  })
  it('distinguishes missing, explicit null and empty string without inherited parameters', () => {
    expect(validateToolArgs('write_file', { path: undefined, content: 'x' })).toEqual({ valid: false, error: 'Missing required parameter: path' })
    expect(validateToolArgs('write_file', { path: null, content: 'x' })).toEqual({ valid: false, error: 'Invalid type for path: expected string' })
    expect(validateToolArgs('write_file', Object.assign(Object.create({ path: 'inherited', content: 'x' }), {}))).toEqual({ valid: false, error: 'Missing required parameter: path' })
    expect(validateToolArgs('run_command', { command: 'echo hi', cwd: null })).toEqual({ valid: true })
  })
  it.each(invalidCases.filter(([name]) => ['write_file', 'read_file', 'run_command'].includes(name)))('does not normalize invalid %s arguments into valid ones: %j', (name, args) => {
    const normalized = normalizeBuiltInToolArguments(name, args)
    expect(validateToolArgs(name, normalized).valid).toBe(false)
  })
})
