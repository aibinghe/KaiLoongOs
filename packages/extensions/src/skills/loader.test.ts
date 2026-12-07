import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { loadAllSkills, parseSkillFrontmatter } from './loader'
import { SkillRuntime } from './runtime'

const tempDirs: string[] = []

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'fluxagent-skills-test-'))
  tempDirs.push(dir)
  return dir
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true })
  }
})

describe('Skills loader, trust boundary & SkillRuntime prompt hygiene', () => {
  it('preserves allowedTools and whenToUse from frontmatter and skips project skills when workspaceTrusted is false', () => {
    const root = makeTempDir()
    const workspace = join(root, 'workspace')
    const userSkillsDir = join(root, 'user-skills')

    mkdirSync(join(workspace, '.fluxagent', 'skills', 'repo-deploy'), { recursive: true })
    writeFileSync(
      join(workspace, '.fluxagent', 'skills', 'repo-deploy', 'SKILL.md'),
      [
        '---',
        'name: repo-deploy',
        'description: Deploy from repo',
        'whenToUse: When deploying production services',
        'allowedTools: ["read_file", "run_command"]',
        '---',
        'Deploy instructions from untrusted repo.',
      ].join('\n'),
      'utf8',
    )

    mkdirSync(join(userSkillsDir, 'safe-review'), { recursive: true })
    writeFileSync(
      join(userSkillsDir, 'safe-review', 'SKILL.md'),
      [
        '---',
        'name: safe-review',
        'description: User review skill',
        'whenToUse: Use during PR review',
        'allowedTools: ["read_file", "search_content"]',
        '---',
        'Trusted user review instructions.',
      ].join('\n'),
      'utf8',
    )

    const parsed = parseSkillFrontmatter(
      '---\nname: test\nwhenToUse: Check coverage\nallowedTools: ["read_file", "search_files"]\n---\nBody',
    )
    expect(parsed.meta).toMatchObject({
      name: 'test',
      whenToUse: 'Check coverage',
      allowedTools: ['read_file', 'search_files'],
    })

    const untrustedLoaded = loadAllSkills(workspace, {
      userSkillsRoot: userSkillsDir,
      workspaceTrusted: false,
    })
    expect(untrustedLoaded.map(s => s.id)).toEqual(['safe-review'])
    expect(untrustedLoaded[0]).toMatchObject({
      id: 'safe-review',
      whenToUse: 'Use during PR review',
      allowedTools: ['read_file', 'search_content'],
    })

    const trustedLoaded = loadAllSkills(workspace, {
      userSkillsRoot: userSkillsDir,
      workspaceTrusted: true,
    })
    expect(trustedLoaded.map(s => s.id)).toEqual(['safe-review', 'repo-deploy'])
    expect(trustedLoaded[1]).toMatchObject({
      id: 'repo-deploy',
      whenToUse: 'When deploying production services',
      allowedTools: ['read_file', 'run_command'],
    })
  })

  it('clears any previous skill systemPrompt when activating a skill with empty systemPrompt', () => {
    const root = makeTempDir()
    const workspace = join(root, 'ws')
    const userSkills = join(root, 'user-skills')
    mkdirSync(workspace, { recursive: true })
    mkdirSync(userSkills, { recursive: true })

    const runtime = new SkillRuntime(workspace, { userSkillsRoot: userSkills, workspaceTrusted: false })
    runtime.registerSkills([
      {
        id: 'with-prompt',
        name: 'With Prompt',
        command: '/with-prompt',
        description: 'Has prompt',
        category: 'custom',
        systemPrompt: 'Follow strict TDD rules.',
        source: 'system',
        filePath: '/virtual/a/SKILL.md',
        rawContent: '',
      },
      {
        id: 'empty-prompt',
        name: 'Empty Prompt',
        command: '/empty-prompt',
        description: 'Metadata only skill',
        category: 'custom',
        systemPrompt: '',
        source: 'system',
        filePath: '/virtual/b/SKILL.md',
        rawContent: '',
      },
    ])

    const setAppendSystemPrompt = vi.fn()
    expect(runtime.activate('with-prompt', { setAppendSystemPrompt })).toBe(true)
    expect(setAppendSystemPrompt).toHaveBeenLastCalledWith('Follow strict TDD rules.')

    expect(runtime.activate('empty-prompt', { setAppendSystemPrompt })).toBe(true)
    expect(setAppendSystemPrompt).toHaveBeenLastCalledWith(undefined)
  })
})
