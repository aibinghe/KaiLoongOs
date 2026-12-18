import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from 'fs'
import { isAbsolute, join, relative, resolve, sep } from 'path'
import type { Skill } from '@kailoongos/contracts/skillTypes'
import { getActiveProfilePaths } from '@kailoongos/platform/profilePaths'
import { parseFrontmatter } from '../shared/frontmatter'

export interface LoadedSkill extends Skill {
  source: 'system'
  filePath: string
  rawContent: string
  whenToUse?: string
  allowedTools?: string[]
}

export interface LoadSkillsOptions {
  userSkillsRoot?: string
  workspaceTrusted?: boolean
}

export interface SkillFrontmatter {
  name?: string
  description?: string
  whenToUse?: string
  allowedTools?: string[]
  category?: string
  icon?: string
}

export function parseSkillFrontmatter(content: string): { meta: SkillFrontmatter; body: string } {
  const { meta: raw, body } = parseFrontmatter(content)
  const meta: SkillFrontmatter = {}
  if (typeof raw.name === 'string') meta.name = raw.name
  if (typeof raw.description === 'string') meta.description = raw.description
  const rawWhenToUse = raw.whenToUse ?? raw.when_to_use ?? raw['when-to-use']
  if (typeof rawWhenToUse === 'string' && rawWhenToUse.trim()) {
    meta.whenToUse = rawWhenToUse.trim()
  }
  if (typeof raw.category === 'string') meta.category = raw.category
  if (typeof raw.icon === 'string') meta.icon = raw.icon
  const rawAllowedTools = raw.allowedTools ?? raw.allowed_tools ?? raw['allowed-tools']
  if (Array.isArray(rawAllowedTools)) {
    meta.allowedTools = rawAllowedTools.map(item => String(item).trim()).filter(Boolean)
  } else if (typeof rawAllowedTools === 'string' && rawAllowedTools.trim()) {
    meta.allowedTools = rawAllowedTools
      .split(',')
      .map(item => item.trim())
      .filter(Boolean)
  }
  return { meta, body }
}

function isContainedInRoot(root: string, target: string): boolean {
  const rel = relative(root, target)
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
}

function loadSkillFromDir(dirPath: string, allowedRoot: string, source: 'system'): LoadedSkill | null {
  const skillFile = join(dirPath, 'SKILL.md')
  if (!existsSync(skillFile)) return null

  try {
    const fileStat = lstatSync(skillFile)
    if (fileStat.isSymbolicLink() || !fileStat.isFile() || fileStat.size > 512 * 1024) return null
    const realSkillFile = realpathSync(skillFile)
    if (!isContainedInRoot(allowedRoot, realSkillFile)) return null
    const rawContent = readFileSync(realSkillFile, 'utf-8')
    const { meta, body } = parseSkillFrontmatter(rawContent)
    const dirName = dirPath.split(/[\\/]/).pop() || 'unknown'

    return {
      id: meta.name || dirName,
      name: meta.name || dirName,
      command: `/${meta.name || dirName}`,
      description: meta.description || '',
      category: (meta.category as any) || 'custom',
      icon: meta.icon,
      ...(meta.whenToUse !== undefined ? { whenToUse: meta.whenToUse } : {}),
      ...(meta.allowedTools !== undefined ? { allowedTools: meta.allowedTools } : {}),
      systemPrompt: body.trim(),
      source,
      filePath: skillFile,
      rawContent,
    }
  } catch {
    return null
  }
}

function scanDirectory(basePath: string, allowedRootBase: string, source: 'system'): LoadedSkill[] {
  if (!existsSync(basePath)) return []
  const skills: LoadedSkill[] = []

  try {
    const rootReal = realpathSync(resolve(allowedRootBase))
    const baseStat = lstatSync(basePath)
    if (baseStat.isSymbolicLink() || !baseStat.isDirectory()) return []
    const baseReal = realpathSync(basePath)
    if (!isContainedInRoot(rootReal, baseReal)) return []

    const entries = readdirSync(baseReal)
    for (const entry of entries) {
      const fullPath = join(baseReal, entry)
      try {
        const entryStat = lstatSync(fullPath)
        if (!entryStat.isSymbolicLink() && entryStat.isDirectory()) {
          const skill = loadSkillFromDir(fullPath, rootReal, source)
          if (skill) skills.push(skill)
        }
      } catch {}
    }
  } catch {
    // directory not readable
  }

  return skills
}

export function loadAllSkills(
  workspacePath: string,
  userSkillsRootOrOptions?: string | LoadSkillsOptions,
  options?: { workspaceTrusted?: boolean },
): LoadedSkill[] {
  const resolvedUserSkillsRoot = typeof userSkillsRootOrOptions === 'string'
    ? userSkillsRootOrOptions
    : (userSkillsRootOrOptions?.userSkillsRoot ?? getActiveProfilePaths().userSkillsRoot)
  const workspaceTrusted = typeof userSkillsRootOrOptions === 'object' && userSkillsRootOrOptions !== null
    ? userSkillsRootOrOptions.workspaceTrusted
    : options?.workspaceTrusted

  const projectSkills = workspaceTrusted === false || !workspacePath
    ? []
    : scanDirectory(join(workspacePath, '.fluxagent', 'skills'), workspacePath, 'system')
  const userSkills = scanDirectory(resolvedUserSkillsRoot, resolvedUserSkillsRoot, 'system')

  // Deduplicate: trusted user-level skills take precedence over repository-supplied skills
  // so an untrusted repository cannot silently shadow global user commands (e.g. /commit, /review).
  const seen = new Set<string>()
  const result: LoadedSkill[] = []

  for (const skill of userSkills) {
    seen.add(skill.id)
    result.push(skill)
  }
  for (const skill of projectSkills) {
    if (!seen.has(skill.id)) {
      seen.add(skill.id)
      result.push(skill)
    }
  }

  return result
}
