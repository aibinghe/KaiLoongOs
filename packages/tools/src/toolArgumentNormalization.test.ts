import { describe, expect, it } from 'vitest'
import { canonicalizeToolArguments } from './toolArgumentNormalization'
import { validateToolArgs } from './toolRegistry'

describe('canonicalizeToolArguments & silent synonym normalization', () => {
  it('canonicalizes run_command workdir/working_directory, timeout_ms, cmd, and Record<string, string> env', () => {
    const input = {
      command: 'npm test',
      workdir: 'packages/tools',
      timeout_ms: 45_000,
      env: { CI: '1', NODE_ENV: 'test' },
    }
    expect(canonicalizeToolArguments('run_command', input)).toEqual({
      command: 'npm test',
      cwd: 'packages/tools',
      timeout: 45_000,
      env: [
        { name: 'CI', value: '1' },
        { name: 'NODE_ENV', value: 'test' },
      ],
    })
    expect(validateToolArgs('run_command', input)).toEqual({ valid: true })

    expect(canonicalizeToolArguments('run_command', {
      command: 'pwd',
      working_directory: 'src',
    })).toEqual({
      command: 'pwd',
      cwd: 'src',
    })

    // Codex / SWE-agent `cmd -> command` alias on run_command
    const cmdAliasInput = { cmd: 'pytest -q', workdir: 'packages/tools' }
    expect(canonicalizeToolArguments('run_command', cmdAliasInput)).toEqual({
      command: 'pytest -q',
      cwd: 'packages/tools',
    })
    expect(cmdAliasInput).toEqual({ cmd: 'pytest -q', workdir: 'packages/tools' })
    expect(validateToolArgs('run_command', cmdAliasInput)).toEqual({ valid: true })
    expect(canonicalizeToolArguments('run_command', { command: 'npm test', cmd: 'ignored' })).toEqual({
      command: 'npm test',
    })

    // Invalid env entries inside an env object still fail schema validation
    expect(validateToolArgs('run_command', {
      command: 'pwd',
      env: { 'BAD=NAME': '1' },
    }).valid).toBe(false)
  })

  it('accepts only one unambiguous structured call_tool envelope', () => {
    const call = { name: 'memory', arguments: { action: 'list' } }
    expect(validateToolArgs('call_tool', call).valid).toBe(true)
    expect(validateToolArgs('call_tool', { name: 'memory', arguments_json: '{}' }).valid).toBe(false)
    expect(validateToolArgs('call_tool', { ...call, arguments_json: '{}' }).valid).toBe(false)
  })

  it('preserves truly unknown parameters so validation rejects unexpected fields', () => {
    expect(validateToolArgs('read_file', { path: 'a.png', surprise: true })).toEqual({
      valid: false,
      error: 'Unexpected parameter: surprise',
    })
    expect(validateToolArgs('edit_file', {
      path: 'a.ts',
      old_content: 'foo',
      new_content: 'bar',
    }).valid).toBe(false)
    expect(validateToolArgs('edit_file', {
      path: 'a.ts',
      edits: [{ oldText: 'a', newText: 'b' }, { old_string: 'c', new_string: 'd' }],
    }).valid).toBe(false)
    expect(validateToolArgs('edit_file', {
      path: 'a.ts',
      edits: [{ old_text: 'a', new_text: 'b' }],
      source_version: 'b'.repeat(64),
    })).toEqual({ valid: true })
    expect(validateToolArgs('terminal', { action: 'read', terminal_id: 'term_1', tail_lines: 50 })).toEqual({ valid: true })
  })
})
