import type { AgentMode } from '@kailoongos/contracts/agentTypes'
import { SYSTEM_STATIC_BOUNDARY } from '@kailoongos/models'

let _staticCacheValue: string | null = null

export function invalidateStaticPromptCache(): void {
  _staticCacheValue = null
}

function getLocalISODate(date = new Date()): string {
  const year = date.getFullYear()
  const month = String(date.getMonth() + 1).padStart(2, '0')
  const day = String(date.getDate()).padStart(2, '0')
  return `${year}-${month}-${day}`
}

export type PromptSkill = {
  id: string
  name: string
  command: string
  description: string
  whenToUse?: string
  capabilities?: { can?: string[]; cannot?: string[] }
  principles?: string[]
  systemPrompt?: string
}

export interface SystemPromptOptions {
  workspacePath?: string
  workspaceName?: string
  systemPromptOverride?: string
  profileSystemPrompt?: string
  workspaceMemory?: string
  gitStatus?: string
  enabledSkills?: PromptSkill[]
  activatedSkills?: PromptSkill[]
  provider?: string
  modelId?: string
  shell?: string
  platform?: NodeJS.Platform
  sessionDate?: string
}

export function resolveDefaultShell(
  shell?: string,
  platform: NodeJS.Platform = process.platform,
): string {
  const trimmed = shell?.trim()
  if (trimmed) return trimmed
  return platform === 'win32' ? 'powershell' : 'zsh'
}

// ---------------------------------------------------------------------------
// Mode-invariant static prefix (100% byte-identical across vibe & plan)
// ---------------------------------------------------------------------------

function buildStaticSections(): string {
  if (_staticCacheValue !== null) {
    return _staticCacheValue
  }

  _staticCacheValue = 'You are KaiLoong Harness.'
  return _staticCacheValue
}

// ---------------------------------------------------------------------------
// Dynamic sections (after SYSTEM_STATIC_BOUNDARY)
// ---------------------------------------------------------------------------

function buildCollaborationModeSection(_mode: AgentMode): string {
  return `<collaboration_mode name="vibe">
- Autonomous execution: understand -> gather minimal evidence -> modify -> run targeted verification -> deliver outcome.
- Ask via \`ask_user\` once only before irreversible, destructive, or high-risk architectural decisions; never ask confirmation for routine reads, searches, or obvious next steps.
- Match requested depth and stop as soon as the requested scope is implemented and verified.
</collaboration_mode>`
}

function buildEnvironmentSection(options: SystemPromptOptions): string {
  const date = options.sessionDate?.trim() || getLocalISODate()
  const shell = resolveDefaultShell(options.shell, options.platform)
  const workspace = options.workspacePath
    ? `<workspace path="${options.workspacePath}" name="${options.workspaceName ?? ''}">
This path is the authoritative current workspace. Historical mentions of other projects do not change it. Resolve relative filesystem paths from this workspace.
</workspace>`
    : '<workspace>None</workspace>'
  return `<environment>
<date>${date}</date>
<shell>${shell}</shell>
${workspace}
</environment>`
}

function buildSkillsSection(
  skills: NonNullable<SystemPromptOptions['enabledSkills']>,
): string {
  if (skills.length === 0) return ''
  const orderedSkills = [...skills].sort((a, b) => {
    const left = a.command || a.name || a.id
    const right = b.command || b.name || b.id
    return left.localeCompare(right)
  })
  const items = orderedSkills.map(skill => {
    const line = `${skill.command} - ${skill.description}`
    return skill.whenToUse ? `${line}\n  (${skill.whenToUse})` : line
  })
  return `<available_skills>\n${items.join('\n')}\n\nInvoke with the slash command, e.g. /skill-name [args].\n</available_skills>`
}

export function buildActivatedSkillsContext(skills: PromptSkill[]): string {
  const unique = [...new Map(skills.map(skill => [skill.id, skill])).values()]
  if (unique.length === 0) return ''
  const sections = unique.map(skill => {
    const details = [
      `<skill id=${JSON.stringify(skill.id)} name=${JSON.stringify(skill.name)}>`,
      skill.systemPrompt?.trim() || skill.description.trim(),
    ]
    if (skill.principles?.length) details.push('<principles>', ...skill.principles.map(item => `- ${item}`), '</principles>')
    if (skill.capabilities?.can?.length) details.push('<can>', ...skill.capabilities.can.map(item => `- ${item}`), '</can>')
    if (skill.capabilities?.cannot?.length) details.push('<cannot>', ...skill.capabilities.cannot.map(item => `- ${item}`), '</cannot>')
    details.push('</skill>')
    return details.join('\n')
  })
  return `<activated_skills>\nThese skills were explicitly selected for the current task. Apply all of their instructions together. A later selected skill supplements earlier skills; it does not silently replace them.\n\n${sections.join('\n\n')}\n</activated_skills>`
}

function buildGitStatusSection(gitStatus: string): string {
  return `<git_status>\n${gitStatus.trim()}\n</git_status>`
}

function buildWorkspaceMemorySection(memory: string): string {
  return `<workspace_memory>\n${memory.trim()}\n</workspace_memory>`
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export function buildSystemPrompt(mode?: AgentMode, options: SystemPromptOptions = {}): string {
  if (options.systemPromptOverride) {
    return options.systemPromptOverride
  }

  const staticPart = buildStaticSections()

  const dynamicSections: string[] = []
  if (mode !== undefined) {
    dynamicSections.push(buildCollaborationModeSection(mode))
  }

  const hasExplicitEnvironment = options.workspacePath !== undefined
    || options.workspaceName !== undefined
    || options.shell !== undefined
    || options.platform !== undefined
    || options.sessionDate !== undefined
  if (mode !== undefined || hasExplicitEnvironment) {
    dynamicSections.push(buildEnvironmentSection(options))
  }

  if (options.profileSystemPrompt?.trim()) {
    dynamicSections.push(options.profileSystemPrompt.trim())
  }

  if (options.enabledSkills && options.enabledSkills.length > 0) {
    dynamicSections.push(buildSkillsSection(options.enabledSkills))
  }

  if (options.activatedSkills && options.activatedSkills.length > 0) {
    dynamicSections.push(buildActivatedSkillsContext(options.activatedSkills))
  }

  if (options.gitStatus?.trim()) {
    dynamicSections.push(buildGitStatusSection(options.gitStatus))
  }

  if (options.workspaceMemory?.trim()) {
    dynamicSections.push(buildWorkspaceMemorySection(options.workspaceMemory))
  }

  const dynamicPart = dynamicSections.filter(Boolean).join('\n\n')
  if (!dynamicPart) return staticPart
  return `${staticPart}${SYSTEM_STATIC_BOUNDARY}${dynamicPart}`
}
