import { execFile, execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync, linkSync, lstatSync, mkdtempSync, readFileSync, renameSync, rmSync,
  mkdirSync,
  realpathSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { hashText } from '@kailoongos/platform/fileIO'
import { homedir, tmpdir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { SHADOW_CHECKPOINT_EXCLUDE_PATTERNS } from './workspacePathPolicy'

export interface WorkspaceCheckpointReceipt {
  treeHash: string
  capturedAt: number
  shadowGitDir: string
}

export interface WorkspaceCheckpointDiff {
  filesChanged: string[]
  addedPaths: string[]
  modifiedPaths: string[]
  deletedPaths: string[]
  insertions: number
  deletions: number
}

export interface WorkspaceCheckpointRestoreResult {
  restoredFiles: string[]
  deletedNewFiles: string[]
  skippedFiles: string[]
}

const HEX_TREE_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i

export function defaultCheckpointsRoot(): string {
  return join(tmpdir(), 'fluxagent-checkpoints')
}

export function resolveShadowGitDir(workspacePath: string, checkpointsRoot = defaultCheckpointsRoot()): string {
  let canonical: string
  try {
    canonical = realpathSync.native(resolve(workspacePath))
  } catch {
    canonical = resolve(workspacePath)
  }
  const key = createHash('sha256').update(canonical).digest('hex').slice(0, 24)
  return join(resolve(checkpointsRoot), key, 'git')
}

function isUnsafeBroadRoot(canonicalPath: string): boolean {
  const normalized = canonicalPath.replace(/[\\/]+$/, '')
  if (!normalized || normalized === '' || /^[A-Za-z]:$/.test(normalized)) return true
  const lower = normalized.toLowerCase()
  if (
    lower === '/tmp'
    || lower === '/private/tmp'
    || lower === '/var'
    || lower === '/private/var'
    || lower === '/var/tmp'
    || lower === '/private/var/tmp'
  ) {
    return true
  }
  try {
    const home = realpathSync.native(homedir()).replace(/[\\/]+$/, '')
    if (normalized === home) return true
  } catch {
    // ignore
  }
  try {
    const sysTmp = realpathSync.native(tmpdir()).replace(/[\\/]+$/, '')
    if (normalized === sysTmp) return true
  } catch {
    // ignore
  }
  return false
}

function buildShadowGitEnv(shadowGitDir: string, workTreePath?: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    GIT_INDEX_FILE: join(shadowGitDir, 'index'),
    GIT_DIR: shadowGitDir,
    ...(workTreePath ? { GIT_WORK_TREE: workTreePath } : {}),
    GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null',
    GIT_AUTHOR_NAME: 'KaiLoong Harness',
    GIT_AUTHOR_EMAIL: 'checkpoint@fluxagent.local',
    GIT_COMMITTER_NAME: 'KaiLoong Harness',
    GIT_COMMITTER_EMAIL: 'checkpoint@fluxagent.local',
    GIT_CONFIG_COUNT: '3',
    GIT_CONFIG_KEY_0: 'core.fsmonitor',
    GIT_CONFIG_VALUE_0: 'false',
    GIT_CONFIG_KEY_1: 'core.autocrlf',
    GIT_CONFIG_VALUE_1: 'false',
    GIT_CONFIG_KEY_2: 'gc.auto',
    GIT_CONFIG_VALUE_2: '0',
  }
}

function execGitAsync(
  args: string[],
  options: { cwd?: string; env?: NodeJS.ProcessEnv; timeoutMs?: number },
): Promise<{ ok: boolean; stdout: string; stderr: string }> {
  return new Promise(resolveOut => {
    execFile(
      'git',
      args,
      {
        cwd: options.cwd,
        env: options.env,
        encoding: 'utf8',
        maxBuffer: 8 * 1024 * 1024,
        timeout: options.timeoutMs ?? 5_000,
      },
      (err, stdout, stderr) => {
        resolveOut({
          ok: !err,
          stdout: stdout ?? '',
          stderr: stderr ?? '',
        })
      },
    )
  })
}

function execGitSyncSafe(
  args: string[],
  options: { cwd?: string; env?: NodeJS.ProcessEnv; timeoutMs?: number },
): { ok: boolean; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync('git', args, {
      cwd: options.cwd,
      env: options.env,
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024,
      timeout: options.timeoutMs ?? 5_000,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    return { ok: true, stdout: stdout ?? '', stderr: '' }
  } catch (err) {
    const e = err as { stdout?: string | Buffer; stderr?: string | Buffer; message?: string }
    return {
      ok: false,
      stdout: typeof e.stdout === 'string' ? e.stdout : Buffer.isBuffer(e.stdout) ? e.stdout.toString('utf8') : '',
      stderr: typeof e.stderr === 'string' ? e.stderr : Buffer.isBuffer(e.stderr) ? e.stderr.toString('utf8') : (e.message ?? ''),
    }
  }
}

/**
 * Zero-intrusion Shadow Git Checkpoint Store.
 *
 * Captures and restores workspace trees in an external bare Git repository
 * (`GIT_DIR=<shadowGitDir>`, `GIT_WORK_TREE=<workspacePath>`) without creating
 * or mutating `.git` inside the user's workspace.
 */
export class WorkspaceCheckpointStore {
  readonly workspaceRoot: string
  readonly shadowGitDir: string

  constructor(workspacePath: string, checkpointsRoot = defaultCheckpointsRoot()) {
    try {
      this.workspaceRoot = realpathSync.native(resolve(workspacePath))
    } catch {
      this.workspaceRoot = resolve(workspacePath)
    }
    this.shadowGitDir = resolveShadowGitDir(this.workspaceRoot, checkpointsRoot)
  }

  private ensureInitializedSync(): boolean {
    if (!existsSync(this.workspaceRoot)) return false
    try {
      if (!statSync(this.workspaceRoot).isDirectory()) return false
    } catch {
      return false
    }
    if (isUnsafeBroadRoot(this.workspaceRoot)) return false

    const headPath = join(this.shadowGitDir, 'HEAD')
    if (!existsSync(headPath)) {
      mkdirSync(this.shadowGitDir, { recursive: true, mode: 0o700 })
      const init = execGitSyncSafe(['init', '--bare', '--quiet', this.shadowGitDir], {
        env: buildShadowGitEnv(this.shadowGitDir),
        timeoutMs: 4_000,
      })
      if (!init.ok) return false
    }
    const excludeDir = join(this.shadowGitDir, 'info')
    mkdirSync(excludeDir, { recursive: true, mode: 0o700 })
    const ensureStaticFile = (name: string, content: string) => {
      const target = join(excludeDir, name)
      try {
        if (existsSync(target) && readFileSync(target, 'utf8') === content) return
      } catch {
        // Fall through to atomic write.
      }
      const tempPath = join(excludeDir, `.${name}.${process.pid}.${Math.random().toString(36).slice(2)}.tmp`)
      writeFileSync(tempPath, content, 'utf8')
      try {
        renameSync(tempPath, target)
      } catch {
        rmSync(tempPath, { force: true })
      }
    }
    ensureStaticFile('exclude', SHADOW_CHECKPOINT_EXCLUDE_PATTERNS)
    // Content hashes must describe disk bytes, including CRLF and any BOM.
    ensureStaticFile('attributes', '* -text -filter -ident -working-tree-encoding\n')
    return true
  }

  async captureCheckpoint(): Promise<WorkspaceCheckpointReceipt | null> {
    if (!this.ensureInitializedSync()) return null
    // Parallel sessions share objects, never a mutable index between add and write-tree.
    const scratch = mkdtempSync(join(this.shadowGitDir, 'capture-'))
    try {
      const env = { ...buildShadowGitEnv(this.shadowGitDir, this.workspaceRoot), GIT_INDEX_FILE: join(scratch, 'index') }
      const cwd = this.workspaceRoot
      const added = await execGitAsync(['add', '-A', '--', '.', ':(exclude)**/.git'], { cwd, env })
      if (!added.ok) return null
      const written = await execGitAsync(['write-tree'], { cwd, env, timeoutMs: 3000 })
      const treeHash = written.stdout.trim()
      if (!written.ok || !HEX_TREE_RE.test(treeHash)) return null
      return { treeHash, capturedAt: Date.now(), shadowGitDir: this.shadowGitDir }
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  }

  captureCheckpointSync(): WorkspaceCheckpointReceipt | null {
    if (!this.ensureInitializedSync()) return null
    // Parallel sessions share objects, never a mutable index between add and write-tree.
    const scratch = mkdtempSync(join(this.shadowGitDir, 'capture-'))
    try {
      const env = { ...buildShadowGitEnv(this.shadowGitDir, this.workspaceRoot), GIT_INDEX_FILE: join(scratch, 'index') }
      const cwd = this.workspaceRoot
      const added = execGitSyncSafe(['add', '-A', '--', '.', ':(exclude)**/.git'], { cwd, env })
      if (!added.ok) return null
      const written = execGitSyncSafe(['write-tree'], { cwd, env, timeoutMs: 3000 })
      const treeHash = written.stdout.trim()
      if (!written.ok || !HEX_TREE_RE.test(treeHash)) return null
      return { treeHash, capturedAt: Date.now(), shadowGitDir: this.shadowGitDir }
    } finally {
      rmSync(scratch, { recursive: true, force: true })
    }
  }

  hasTreeSync(treeHash: string): boolean {
    if (!HEX_TREE_RE.test(treeHash) || !existsSync(join(this.shadowGitDir, 'HEAD'))) {
      return false
    }
    const res = execGitSyncSafe(['cat-file', '-t', treeHash], {
      env: buildShadowGitEnv(this.shadowGitDir),
      timeoutMs: 2_000,
    })
    return res.ok && res.stdout.trim() === 'tree'
  }

  diffTreesSync(fromTree: string, toTree?: string): WorkspaceCheckpointDiff | null {
    if (!this.hasTreeSync(fromTree)) return null
    if (toTree !== undefined && !this.hasTreeSync(toTree)) return null
    const targetTree = toTree ?? this.captureCheckpointSync()?.treeHash
    if (!targetTree) return null
    if (fromTree === targetTree) {
      return {
        filesChanged: [],
        addedPaths: [],
        modifiedPaths: [],
        deletedPaths: [],
        insertions: 0,
        deletions: 0,
      }
    }

    const env = buildShadowGitEnv(this.shadowGitDir)
    const statusRes = execGitSyncSafe(['diff-tree', '-r', '-z', '--name-status', fromTree, targetTree], {
      env,
      timeoutMs: 4_000,
    })
    const numstatRes = execGitSyncSafe(['diff-tree', '-r', '--numstat', fromTree, targetTree], {
      env,
      timeoutMs: 4_000,
    })
    if (!statusRes.ok) return null

    const addedPaths: string[] = []
    const modifiedPaths: string[] = []
    const deletedPaths: string[] = []
    const filesChanged: string[] = []

    const tokens = statusRes.stdout.split('\0').filter(Boolean)
    for (let i = 0; i < tokens.length; i += 2) {
      const status = tokens[i] ?? ''
      const filePath = (tokens[i + 1] ?? '').replace(/\\/g, '/')
      if (!filePath) continue
      filesChanged.push(filePath)
      if (status.startsWith('A')) addedPaths.push(filePath)
      else if (status.startsWith('D')) deletedPaths.push(filePath)
      else modifiedPaths.push(filePath)
    }

    let insertions = 0
    let deletions = 0
    if (numstatRes.ok) {
      for (const line of numstatRes.stdout.split(/\r?\n/)) {
        if (!line.trim()) continue
        const [ins, del] = line.split('\t')
        const nIns = Number(ins)
        const nDel = Number(del)
        if (Number.isFinite(nIns)) insertions += nIns
        if (Number.isFinite(nDel)) deletions += nDel
      }
    }

    return {
      filesChanged,
      addedPaths,
      modifiedPaths,
      deletedPaths,
      insertions,
      deletions,
    }
  }

  private readonly commandChanges = new Map<string, readonly WorkspaceCommandChange[]>()

  /** Read only recorded command boundaries. Never diff a past command against the current disk. */
  commandChangesSync(before: string, after: string): readonly WorkspaceCommandChange[] | null {
    const key = before + ':' + after
    const cached = this.commandChanges.get(key)
    if (cached) return cached
    if (!HEX_TREE_RE.test(before) || !HEX_TREE_RE.test(after)) return null
    const env = buildShadowGitEnv(this.shadowGitDir)
    const raw = execGitSyncSafe(['diff-tree', '--no-renames', '-r', '-z', '--raw', '--no-abbrev', before, after], { env })
    if (!raw.ok) return null
    const tokens = raw.stdout.split('\0')
    const records: Array<{ path: string; from: string; to: string; mode: number }> = []
    const ids = new Set<string>()
    if (tokens.length > 257) return null
    for (let i = 0; i < tokens.length - 1; i += 2) {
      const match = /^:(000000|100644|100755) (000000|100644|100755) ([0-9a-f]+) ([0-9a-f]+) [AMD]$/.exec(tokens[i]!)
      const path = tokens[i + 1]!
      if (!match || !safeRelativePath(path) || path.includes('\ufffd')) return null
      const [, oldMode, newMode, from, to] = match
      if (oldMode !== '000000' && newMode !== '000000' && oldMode !== newMode) return null
      records.push({ path, from: from!, to: to!, mode: oldMode === '100755' ? 0o700 : 0o600 })
      for (const id of [from!, to!]) if (!/^0+$/.test(id)) ids.add(id)
    }
    if (!records.length) return []
    const blobs = new Map<string, string>()
    try {
      const output = execFileSync('git', ['cat-file', '--batch'], {
        env, input: [...ids].join('\n') + '\n', timeout: 5000, maxBuffer: 8 * 1024 * 1024,
        stdio: ['pipe', 'pipe', 'pipe'],
      })
      let offset = 0
      for (const id of ids) {
        const newline = output.indexOf(10, offset)
        const [oid, kind, size] = output.toString('ascii', offset, newline).split(' ')
        if (oid !== id || kind !== 'blob' || !size || !/^\d+$/.test(size)) return null
        const data = output.subarray(newline + 1, newline + 1 + Number(size))
        const text = data.toString('utf8')
        if (data.length !== Number(size) || data.includes(0) || !Buffer.from(text).equals(data)) return null
        blobs.set(id, text)
        offset = newline + 2 + data.length
      }
    } catch { return null }
    const changes = records.map(({ path, from, to, mode }) => ({
      path, mode, before: blobs.get(from) ?? null,
      afterVersion: blobs.has(to) ? hashText(blobs.get(to)!) : null,
    }))
    // Keep only a bounded number of small immutable diffs for the timeline.
    if (raw.stdout.length + [...blobs.values()].reduce((n, text) => n + text.length, 0) <= 256 * 1024) {
      if (this.commandChanges.size >= 32) this.commandChanges.delete(this.commandChanges.keys().next().value!)
      this.commandChanges.set(key, changes)
    }
    return changes
  }

  /** Recover an oversized pre-image only when the receipt authenticates its bytes. */
  readCheckpointText(tree: string, path: string, version: string): string | undefined {
    if (!HEX_TREE_RE.test(tree) || !safeRelativePath(path)) return undefined
    const blob = execGitSyncSafe(['cat-file', 'blob', tree + ':' + path], {
      env: buildShadowGitEnv(this.shadowGitDir),
    })
    return blob.ok && hashText(blob.stdout) === version ? blob.stdout : undefined
  }

  /** A tree is evidence, never authority to overwrite the entire working directory. */
  restoreCheckpointSync(entries: readonly WorkspaceRestoreEntry[], commit?: () => void): WorkspaceCheckpointRestoreResult {
    if (!entries.length || isUnsafeBroadRoot(this.workspaceRoot)) throw new Error('No verified file changes to restore')
    const seen = new Set<string>()
    const plan = entries.map(entry => {
      if (!safeRelativePath(entry.path) || seen.has(entry.path)) throw new Error('Invalid rewind path: ' + entry.path)
      seen.add(entry.path)
      const path = join(this.workspaceRoot, entry.path)
      const check = () => {
        if (realpathSync.native(dirname(path)) !== dirname(path)) throw new Error('Rewind path changed: ' + entry.path)
        const file = lstatSync(path, { throwIfNoEntry: false })
        if (file && (!file.isFile() || file.nlink !== 1)) throw new Error('Unsafe rewind target: ' + entry.path)
        if ((file ? fileVersion(path) : null) !== entry.afterVersion) {
          throw new Error('File changed outside this edit. Rewind cancelled: ' + entry.path)
        }
        return file
      }
      const initial = check()
      return { ...entry, path, check, mode: initial ? initial.mode & 0o777 : entry.mode === 0o700 ? 0o700 : 0o600 }
    })
    const staged: Array<{ directory: string; path: string; moved: boolean; installed: boolean; keep: boolean }> = []
    try {
      // Prepare every replacement before moving the first original. Same-directory links
      // publish exclusively, so a concurrent create cannot be silently overwritten.
      for (const item of plan) {
        item.check()
        const directory = mkdtempSync(join(dirname(item.path), '.fluxagent-rewind-'))
        staged.push({ directory, path: item.path, moved: false, installed: false, keep: false })
        if (item.before !== null) {
          writeFileSync(join(directory, 'next'), item.before, { flag: 'wx', mode: item.mode, flush: true })
        }
      }
      for (const [i, item] of plan.entries()) {
        const state = staged[i]!
        if (item.check()) {
          const original = join(state.directory, 'original')
          renameSync(item.path, original)
          state.moved = true
          if (!lstatSync(original).isFile() || fileVersion(original) !== item.afterVersion) {
            throw new Error('Rewind conflict: ' + item.path)
          }
        }
        if (item.before !== null) {
          linkSync(join(state.directory, 'next'), item.path)
          state.installed = true
        }
      }
      commit?.()
    } catch (error) {
      const retained: string[] = []
      for (const [i, state] of Array.from(staged.entries()).reverse()) {
        try {
          if (realpathSync.native(dirname(state.path)) !== dirname(state.path)) throw new Error('Parent changed')
          if (state.installed) {
            const published = lstatSync(state.path)
            const prepared = lstatSync(join(state.directory, 'next'))
            if (published.ino !== prepared.ino || published.dev !== prepared.dev
              || fileVersion(state.path) !== hashText(plan[i]!.before!)) throw new Error('Concurrent edit')
            unlinkSync(state.path)
          }
          if (state.moved) linkSync(join(state.directory, 'original'), state.path)
        } catch {
          state.keep = true
          retained.push(state.directory)
        }
      }
      if (retained.length) throw new Error('Rewind interrupted by another edit. Backups retained at ' + retained.join(', '), { cause: error })
      throw error
    } finally {
      for (const state of staged) {
        if (state.keep) continue
        try {
          if (realpathSync.native(dirname(state.path)) === dirname(state.path)) {
            rmSync(state.directory, { recursive: true, force: true })
          }
        } catch { /* A cleanup failure must not change the committed result. */ }
      }
    }
    return {
      restoredFiles: entries.map(entry => entry.path),
      deletedNewFiles: entries.filter(entry => entry.before === null).map(entry => entry.path),
      skippedFiles: [],
    }
  }
}

export interface WorkspaceCommandChange extends WorkspaceRestoreEntry { readonly mode: number }

export interface WorkspaceRestoreEntry {
  readonly mode?: number
  /** Canonical workspace-relative path, with '/' separators. */
  readonly path: string
  /** Null means that this operation created the file. */
  readonly before: string | null
  /** Null means that this operation deleted the file. */
  readonly afterVersion: string | null
}

function fileVersion(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

function safeRelativePath(path: string): boolean {
  return !isAbsolute(path) && !path.includes('\\') && ![...path].some(char => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127)
    && path.split('/').every(part => !!part && part !== '.' && part !== '..' && part.toLowerCase() !== '.git')
}
