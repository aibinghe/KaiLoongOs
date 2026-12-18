import { afterEach, describe, expect, it, vi } from 'vitest'
import { SYSTEM_STATIC_BOUNDARY, splitSystemStaticBoundary } from '@kailoongos/models'
import { countTextTokens } from '@kailoongos/models/tokenCounter'
import { buildSystemPrompt, resolveDefaultShell } from './systemPrompt'

describe('buildSystemPrompt', () => {
  afterEach(() => {
    vi.useRealTimers()
  })
  it('identifies the assistant as KaiLoong Harness with a minimal static identity', () => {
    const prompt = buildSystemPrompt('vibe')
    const [staticPart] = splitSystemStaticBoundary(prompt)
    expect(staticPart).toBe('You are KaiLoong Harness.')
    expect(prompt).not.toContain('You are KaiLoongOs,')
  })

  it('keeps the static prefix before SYSTEM_STATIC_BOUNDARY byte-identical across workspace configurations', () => {
    const vibePrompt = buildSystemPrompt('vibe', {
      workspacePath: '/workspace/project',
      workspaceName: 'project',
      provider: 'deepseek',
      modelId: 'deepseek-chat',
    })
    const otherPrompt = buildSystemPrompt('vibe', {
      workspacePath: '/workspace/other',
      workspaceName: 'other',
      provider: 'openai',
      modelId: 'gpt-5',
    })

    expect(vibePrompt).toContain(SYSTEM_STATIC_BOUNDARY)
    expect(otherPrompt).toContain(SYSTEM_STATIC_BOUNDARY)

    const [staticA, dynamicA] = splitSystemStaticBoundary(vibePrompt)
    const [staticB] = splitSystemStaticBoundary(otherPrompt)

    expect(Buffer.from(staticA, 'utf8').equals(Buffer.from(staticB, 'utf8'))).toBe(true)
    expect(staticA).toBe('You are KaiLoong Harness.')
    expect(staticA).not.toContain('<collaboration_mode')
    expect(dynamicA).toContain('<collaboration_mode name="vibe">')
  })

  it('keeps the static prefix minimal and free of tool-duplicated or legacy prompt bloat', () => {
    const prompt = buildSystemPrompt('vibe', {
      provider: 'deepseek',
      modelId: 'deepseek-chat',
    })
    const [staticPart] = splitSystemStaticBoundary(prompt)

    expect(staticPart).toBe('You are KaiLoong Harness.')
    expect(prompt).not.toContain('<contracts>')
    expect(prompt).not.toContain('<exploration>')
    expect(prompt).not.toContain('<tool_selection>')
    expect(prompt).not.toContain('<tool_rules>')
    expect(prompt).not.toContain('<response_density>')
    expect(countTextTokens(staticPart).tokens).toBeLessThanOrEqual(10)
  })

  it('infers default shell cleanly across POSIX (zsh) and Windows (powershell)', () => {
    expect(resolveDefaultShell(undefined, 'darwin')).toBe('zsh')
    expect(resolveDefaultShell(undefined, 'linux')).toBe('zsh')
    expect(resolveDefaultShell(undefined, 'win32')).toBe('powershell')
    expect(resolveDefaultShell('bash', 'win32')).toBe('bash')

    const macPrompt = buildSystemPrompt('vibe', { platform: 'darwin' })
    const winPrompt = buildSystemPrompt('vibe', { platform: 'win32' })
    expect(macPrompt).toContain('<shell>zsh</shell>')
    expect(winPrompt).toContain('<shell>powershell</shell>')
  })

  it('treats the configured workspace as authoritative and injects profile & activated skills', () => {
    const activatedSkills = Array.from({ length: 6 }, (_, index) => ({
      id: `skill-${index}`,
      name: `Skill ${index}`,
      command: `/skill-${index}`,
      description: `Description ${index}`,
      systemPrompt: `<skill-rule-${index}>Full instructions ${index}</skill-rule-${index}>`,
    }))

    const prompt = buildSystemPrompt('vibe', {
      workspacePath: 'C:\\Users\\Administrator',
      workspaceName: 'Administrator',
      profileSystemPrompt: '<fluxagent_profile>profile rules</fluxagent_profile>',
      activatedSkills,
    })

    expect(prompt).toContain('This path is the authoritative current workspace')
    expect(prompt).toContain('Historical mentions of other projects do not change it')
    expect(prompt).toContain('<fluxagent_profile>profile rules</fluxagent_profile>')
    for (let index = 0; index < activatedSkills.length; index += 1) {
      expect(prompt).toContain(`<skill-rule-${index}>Full instructions ${index}</skill-rule-${index}>`)
    }
  })

  it('evaluates sessionDate dynamically at call time and respects explicit sessionDate override without mutating static cache', () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date(2026, 4, 1, 23, 59, 45))

    const dayOnePrompt = buildSystemPrompt('vibe', { workspacePath: '/repo' })
    const [dayOneStatic, dayOneDynamic] = splitSystemStaticBoundary(dayOnePrompt)
    expect(dayOneDynamic).toContain('<date>2026-05-01</date>')

    // Roll past midnight in a long-running daemon/desktop process
    vi.setSystemTime(new Date(2026, 4, 2, 0, 0, 10))
    const dayTwoPrompt = buildSystemPrompt('vibe', { workspacePath: '/repo' })
    const [dayTwoStatic, dayTwoDynamic] = splitSystemStaticBoundary(dayTwoPrompt)
    expect(dayTwoDynamic).toContain('<date>2026-05-02</date>')
    expect(dayTwoStatic).toBe(dayOneStatic)

    // Explicit sessionDate takes precedence while keeping static prefix byte-identical
    const pinnedPrompt = buildSystemPrompt('vibe', {
      workspacePath: '/repo',
      sessionDate: '2026-12-31',
    })
    const [pinnedStatic, pinnedDynamic] = splitSystemStaticBoundary(pinnedPrompt)
    expect(pinnedDynamic).toContain('<date>2026-12-31</date>')
    expect(pinnedStatic).toBe(dayOneStatic)
  })

  it('omits dynamic collaboration_mode, environment, and available_skills when mode and environment fields are omitted for KV-cache-invariant callers', () => {
    const prompt = buildSystemPrompt(undefined, {
      provider: 'openai',
      modelId: 'gpt-4o',
    })
    expect(prompt).toBe('You are KaiLoong Harness.')
    expect(prompt).not.toContain(SYSTEM_STATIC_BOUNDARY)
    expect(prompt).not.toContain('<collaboration_mode')
    expect(prompt).not.toContain('<environment>')
    expect(prompt).not.toContain('<available_skills>')
  })
})
