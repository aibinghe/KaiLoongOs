import { statSync } from 'node:fs'
import { basename, dirname, isAbsolute, relative, resolve, sep } from 'node:path'
import { Minimatch } from 'minimatch'
import type { Result, SearchContentHit, SearchContentOptions, SearchContentPage, SearchFilesOptions, SearchFilesPage, SearchIncompleteReason } from '@kailoongos/contracts/toolExecutor'
import { matchesDenyReadGlob } from '@kailoongos/platform/sandbox'

import { SearchError, SearchSnapshotStore, searchFailure, type SearchCacheLimits } from './searchSnapshotStore'
import { createSearchCapture, type SearchCaptureBackend } from './workspaceSearchCapture'
const INTERNAL_DIRECTORIES = ['.git', '.hg', '.svn', '.fluxagent']
const ENV_TEMPLATES = new Set(['.env.example', '.env.sample', '.env.template', '.env.defaults'])
const SENSITIVE_CREDENTIAL_FILENAMES = new Set([
  'connections.secrets.json',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  '.netrc',
  '.npmrc',
  '.pypirc',
])
const GLOB_SYNTAX_RE = /[*?[\]{}]/

export interface SearchDenyReadContext {
  readonly rules: readonly string[]
  readonly workspaceRoot?: string
}

export function searchable(path: string, denyRead?: SearchDenyReadContext): boolean {
  const name = basename(path).toLowerCase()
  if (name.startsWith('.env') && !ENV_TEMPLATES.has(name)) return false
  if (SENSITIVE_CREDENTIAL_FILENAMES.has(name)) return false
  if (denyRead && denyRead.rules.length > 0) {
    const absTarget = denyRead.workspaceRoot && !isAbsolute(path)
      ? resolve(denyRead.workspaceRoot, path)
      : resolve(path)
    const caseInsensitive = process.platform === 'darwin' || process.platform === 'win32'
    for (const rawRule of denyRead.rules) {
      const rule = rawRule.trim()
      if (!rule) continue
      if (GLOB_SYNTAX_RE.test(rule)) {
        if (matchesDenyReadGlob(absTarget, rule, caseInsensitive)) return false
      } else {
        const expandedRule = rule === '~'
          ? (process.env.HOME || process.env.USERPROFILE || rule)
          : rule.startsWith('~/') || rule.startsWith('~\\')
            ? resolve(process.env.HOME || process.env.USERPROFILE || '', rule.slice(2))
            : denyRead.workspaceRoot && !isAbsolute(rule)
              ? resolve(denyRead.workspaceRoot, rule)
              : resolve(rule)
        const cmpRule = caseInsensitive ? expandedRule.toLowerCase() : expandedRule
        const cmpTarget = caseInsensitive ? absTarget.toLowerCase() : absTarget
        if (cmpTarget === cmpRule || cmpTarget.startsWith(`${cmpRule}${sep}`)) {
          return false
        }
      }
    }
  }
  return true
}

function searchArguments(includeIgnored: boolean): string[] {
  return [
    '--no-config', '--hidden', '--no-require-git', '--sort=path',
    ...(includeIgnored ? ['--no-ignore'] : []),
    ...INTERNAL_DIRECTORIES.map(directory => `--glob=!**/${directory}/**`),
  ]
}

function globMatcher(pattern: string): Minimatch {
  return new Minimatch(pattern.replace(/\\/g, '/'), { dot: true, matchBase: true, nonegate: true, nocomment: true })
}

export function splitCommaSeparatedGlobs(raw: string): string[] {
  const parts: string[] = []
  let current = ''
  let braceDepth = 0
  let bracketOpen = false
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!
    if (ch === '\\' && i + 1 < raw.length) {
      current += ch + raw[i + 1]!
      i += 1
      continue
    }
    if (ch === '[' && !bracketOpen) {
      bracketOpen = true
    } else if (ch === ']' && bracketOpen) {
      bracketOpen = false
    } else if (!bracketOpen) {
      if (ch === '{') {
        braceDepth += 1
      } else if (ch === '}' && braceDepth > 0) {
        braceDepth -= 1
      } else if (ch === ',' && braceDepth === 0) {
        const trimmed = current.trim()
        if (trimmed) parts.push(trimmed)
        current = ''
        continue
      }
    }
    current += ch
  }
  const tail = current.trim()
  if (tail) parts.push(tail)
  return parts
}

function toSafeRipgrepFilesGlob(pattern: string): string | null {
  const normalized = pattern.trim().replace(/\\/g, '/').replace(/^\.\//, '')
  if (!normalized || normalized === '*' || normalized === '**' || normalized === '**/*') {
    return null
  }
  if (normalized.startsWith('!') || /[\0\r\n]/.test(normalized)) {
    return null
  }
  // Extglob syntax (@(...), +(...), *(...), ?(...), !(...)) is Minimatch-specific.
  if (/(?:^|[^\\])[@+*?!]\(/.test(normalized)) {
    return null
  }
  let braceDepth = 0
  let bracketOpen = false
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i]!
    if (ch === '\\' && i + 1 < normalized.length) {
      i += 1
      continue
    }
    if (ch === '[' && !bracketOpen) bracketOpen = true
    else if (ch === ']' && bracketOpen) bracketOpen = false
    else if (!bracketOpen) {
      if (ch === '{') braceDepth += 1
      else if (ch === '}') {
        braceDepth -= 1
        if (braceDepth < 0) return null
      } else if (ch === ',' && braceDepth === 0) {
        return null
      }
    }
  }
  if (braceDepth !== 0 || bracketOpen) return null
  return normalized
}

function compileMultiGlobFilter(filePattern: string): {
  rgGlobs: string[]
  matches: (relPath: string) => boolean
} {
  const tokens = splitCommaSeparatedGlobs(filePattern)
  const rgGlobs: string[] = []
  const positives: Minimatch[] = []
  const negatives: Minimatch[] = []

  for (const rawToken of tokens) {
    const slashNormalized = rawToken.replace(/\\/g, '/').trim()
    if (!slashNormalized || /[\0\r\n]/.test(slashNormalized)) continue
    const negated = slashNormalized.startsWith('!')
    const body = (negated ? slashNormalized.slice(1).trim() : slashNormalized).replace(/^\.\//, '')
    if (!body) continue
    rgGlobs.push(negated ? `!${body}` : body)
    const matcher = globMatcher(body)
    if (negated) negatives.push(matcher)
    else positives.push(matcher)
  }

  return {
    rgGlobs,
    matches: (relPath: string): boolean => {
      const cleanRel = relPath.replace(/\\/g, '/').replace(/^\.\//, '')
      const posOk = positives.length === 0 || positives.some(m => m.match(cleanRel))
      if (!posOk) return false
      return !negatives.some(m => m.match(cleanRel))
    },
  }
}

function boundedInteger(value: number | undefined, fallback: number, min: number, max: number): number {
  return Number.isFinite(value) ? Math.max(min, Math.min(max, Math.floor(value!))) : fallback
}

function terminatedRecords(output: string, delimiter: string, reasons: SearchIncompleteReason[]): string[] {
  const records = output.split(delimiter)
  if (records.pop()) reasons.push('decode_error')
  return records
}

interface SearchEvent {
  type: 'match' | 'context'
  file: string
  line: number
  endLine: number
  text: string
}

function rgText(value: { text?: string; bytes?: string } | undefined): string {
  return value?.text ?? (value?.bytes ? Buffer.from(value.bytes, 'base64').toString('utf8') : '')
}

export class WorkspaceSearch {
  private readonly snapshots: SearchSnapshotStore
  private denyReadProvider?: () => SearchDenyReadContext | undefined

  constructor(private readonly capture: SearchCaptureBackend = createSearchCapture(), limits: SearchCacheLimits = {}) {
    this.snapshots = new SearchSnapshotStore(limits)
  }

  setDenyReadProvider(provider: (() => SearchDenyReadContext | undefined) | undefined): void {
    this.denyReadProvider = provider
  }

  async files(pattern: string, scope: string, options: SearchFilesOptions = {}): Promise<Result<SearchFilesPage>> {
    try {
      this.snapshots.validateRequest(options)
      if (!pattern.trim()) throw new SearchError('File search pattern is required', 'validation')
      const denyRead = this.denyReadProvider?.()
      const denyKey = denyRead && denyRead.rules.length > 0 ? denyRead.rules : null
      const key = JSON.stringify(['files', pattern, scope, options.includeIgnored === true, ...(denyKey ? [denyKey] : [])])
      if (options.cursor !== undefined) {
        const { selected, ...pagination } = this.snapshots.continue<string>(key, options)
        return { success: true, data: { matches: selected, ...pagination } }
      }
      const capturedAt = Date.now()
      if (!statSync(scope).isDirectory()) throw new SearchError('File search path must be a directory', 'validation')
      const matcher = globMatcher(pattern)
      const rgGlob = toSafeRipgrepFilesGlob(pattern)
      const rgArgs = [
        ...searchArguments(options.includeIgnored === true),
        ...(rgGlob ? ['--glob', rgGlob] : []),
        '--files',
        '--null',
        '--',
        '.',
      ]
      const captured = await this.capture(rgArgs, scope, options.signal)
      const records = terminatedRecords(captured.output, '\0', captured.reasons)
      const files = records
        .filter(relPath => matcher.match(relPath.replace(/\\/g, '/').replace(/^\.\//, '')))
        .map(relPath => resolve(scope, relPath))
        .filter(fullPath => searchable(fullPath, denyRead))
      const { selected, ...pagination } = this.snapshots.start(key, files, path => path, captured.reasons, capturedAt, options, path => path.length + 1)
      return { success: true, data: { matches: selected, ...pagination } }
    } catch (error) {
      return searchFailure(error)
    }
  }

  async content(
    pattern: string, scope: string, filePattern?: string, caseInsensitive = true, options: SearchContentOptions = {},
  ): Promise<Result<SearchContentPage>> {
    try {
      this.snapshots.validateRequest(options)
      if (!pattern) throw new SearchError('Content search pattern is required', 'validation')
      const outputMode = options.outputMode ?? 'content'
      if (!['content', 'files', 'count'].includes(outputMode)) throw new SearchError('Invalid output mode', 'validation')
      const before = boundedInteger(options.contextBefore, 0, 0, 20)
      const after = boundedInteger(options.contextAfter, 0, 0, 20)
      const maxColumns = boundedInteger(options.maxColumns, 500, 120, 2_000)
      const denyRead = this.denyReadProvider?.()
      const denyKey = denyRead && denyRead.rules.length > 0 ? denyRead.rules : null
      const key = JSON.stringify(['content', pattern, scope, filePattern ?? null, caseInsensitive, outputMode,
        before, after, maxColumns, options.includeIgnored === true, options.fixedStrings === true, options.multiline === true, options.fileType ?? null,
        ...(denyKey ? [denyKey] : [])])
      if (options.cursor !== undefined) {
        const { selected, ...pagination } = this.snapshots.continue<SearchContentHit | { file: string; count?: number }>(key, options)
        return { success: true, data: { hits: outputMode === 'content' ? selected as SearchContentHit[] : [],
          ...(outputMode !== 'content' ? { files: selected } : {}), outputMode, ...pagination } }
      }
      const capturedAt = Date.now()
      const fileScope = statSync(scope).isFile()
      if (fileScope && !searchable(scope, denyRead)) throw new SearchError('Environment secrets are excluded from search', 'validation')
      const cwd = fileScope ? dirname(scope) : scope
      const target = fileScope ? basename(scope) : '.'
      const compiledGlob = filePattern ? compileMultiGlobFilter(filePattern) : undefined
      const args = searchArguments(options.includeIgnored === true)
      args.push(outputMode === 'files' ? '--files-with-matches' : '--json')
      if (outputMode === 'files') args.push('--null')
      if (caseInsensitive) args.push('--ignore-case')
      if (options.fixedStrings) args.push('--fixed-strings')
      if (options.multiline) args.push('--multiline', '--multiline-dotall')
      if (options.fileType) args.push('--type', options.fileType)
      if (compiledGlob) {
        for (const globArg of compiledGlob.rgGlobs) {
          args.push('--glob', globArg)
        }
      }
      if (outputMode === 'content') args.push('-B', String(before), '-A', String(after))
      args.push('--', pattern, target)
      const captured = await this.capture(args, cwd, options.signal)
      const accepts = (path: string) => searchable(path, denyRead) && (!compiledGlob || compiledGlob.matches(relative(cwd, path).replace(/\\/g, '/')))
      if (outputMode === 'files') {
        const records = terminatedRecords(captured.output, '\0', captured.reasons)
        const files = records.map(path => ({ file: resolve(cwd, path) })).filter(item => accepts(item.file))
        const { selected, ...pagination } = this.snapshots.start(key, files, item => item, captured.reasons, capturedAt, options, item => item.file.length + 1)
        return { success: true, data: { hits: [], files: selected, outputMode, ...pagination } }
      }

      const events: SearchEvent[] = []
      const reasons = [...captured.reasons]
      const records = terminatedRecords(captured.output, '\n', reasons)
      for (const record of records) {
        if (!record) continue
        try {
          const event = JSON.parse(record)
          if (event.type !== 'match' && event.type !== 'context') continue
          const file = resolve(cwd, rgText(event.data.path))
          if (!accepts(file)) continue
          const line = Number(event.data.line_number)
          if (!Number.isFinite(line)) throw new Error('Missing match line')
          const text = rgText(event.data.lines).replace(/\r?\n$/, '')
          events.push({ type: event.type, file, line, endLine: line + text.split('\n').length - 1, text })
        } catch {
          reasons.push('decode_error')
        }
      }
      const matches = events.filter(event => event.type === 'match')
      if (outputMode === 'count') {
        const counts = new Map<string, number>()
        for (const match of matches) counts.set(match.file, (counts.get(match.file) || 0) + 1)
        const files = [...counts].map(([file, count]) => ({ file, count }))
        const { selected, ...pagination } = this.snapshots.start(key, files, item => item, reasons, capturedAt, options, item => item.file.length + 20)
        return { success: true, data: { hits: [], files: selected, outputMode, ...pagination } }
      }
      const byFile = new Map<string, SearchEvent[]>()
      if (before || after) {
        for (const event of events) {
          const fileEvents = byFile.get(event.file) || []
          fileEvents.push(event)
          byFile.set(event.file, fileEvents)
        }
      }
      const toHit = (match: SearchEvent) => {
        const fileEvents = byFile.get(match.file) || []
        // Ripgrep emits each file in line order. Bind context to this capture once.
        let low = 0
        let high = fileEvents.length
        while (low < high) {
          const middle = Math.floor((low + high) / 2)
          if (fileEvents[middle].endLine < match.line - before) low = middle + 1
          else high = middle
        }
        const contextLines: Array<{ line: number; text: string; matched: boolean }> = []
        let contextChars = 0
        let textTruncated = match.text.length > maxColumns
        for (let index = low; index < fileEvents.length && fileEvents[index].line <= match.endLine + after; index++) {
          const event = fileEvents[index]
          if (event === match) continue
          for (const [offset, text] of event.text.split('\n').entries()) {
            const line = event.line + offset
            if (line < match.line - before || line > match.endLine + after) continue
            const boundedText = text.slice(0, maxColumns)
            contextChars += boundedText.length + 20
            if (contextChars <= 8_000) contextLines.push({ line, text: boundedText, matched: event.type === 'match' })
            else textTruncated = true
            textTruncated ||= text.length > maxColumns
          }
        }
        const context = contextLines.map(item => `${item.line}: ${item.text}`).join('\n')
        return {
          file: match.file, line: match.line, endLine: match.endLine, text: match.text.slice(0, maxColumns),
          ...(context ? { context, contextLines } : {}),
          ...(textTruncated ? { textTruncated: true } : {}),
        }
      }
      const { selected, ...pagination } = this.snapshots.start(key, matches, toHit, reasons, capturedAt, options,
        hit => hit.file.length + hit.text.length + (hit.context?.length || 0) + 160)
      return { success: true, data: { hits: selected, outputMode, ...pagination } }
    } catch (error) {
      return searchFailure(error)
    }
  }
}
