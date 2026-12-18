import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, rmSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

function defaultRunCompiler(compiler, args, cwd) {
  try {
    const proc = spawnSync(compiler, args, {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 30_000,
      windowsHide: true,
    })
    return {
      status: proc.status,
      error: proc.error,
      stderr: typeof proc.stderr === 'string' ? proc.stderr : '',
    }
  } catch (error) {
    return {
      status: null,
      error: error instanceof Error ? error : new Error(String(error)),
      stderr: '',
    }
  }
}

/**
 * Best-effort, strictly non-failing native sandbox helper compiler invoked during
 * `@kailoongos/platform` build. Compiles `fluxsbx-linux-landlock` on Linux or `fluxsbx-win.exe`
 * on Windows when a local C compiler (`cc`/`gcc`/`clang`/`cl`) is installed.
 */
export function buildNativeHelpers(options = {}) {
  const platform = options.platform ?? process.platform
  const scriptDir = dirname(fileURLToPath(import.meta.url))
  const nativeDir = options.nativeDir ?? resolve(scriptDir, '..', 'native')
  const runCompiler = options.runCompiler ?? defaultRunCompiler
  const checkExists = options.fileExists ?? existsSync

  if (platform === 'linux') {
    const sourcePath = join(nativeDir, 'fluxsbx-linux-landlock.c')
    const outputPath = join(nativeDir, 'fluxsbx-linux-landlock')
    if (!checkExists(sourcePath)) {
      return { built: false, skipped: true, reason: `Source not found: ${sourcePath}` }
    }
    const compilers = [...new Set([process.env.CC, 'cc', 'gcc', 'clang'].map(v => v?.trim()).filter(Boolean))]
    for (const compiler of compilers) {
      const res = runCompiler(
        compiler,
        ['-O2', '-Wall', '-Wextra', '-o', outputPath, sourcePath],
        nativeDir,
      )
      if (!res.error && res.status === 0) {
        try {
          chmodSync(outputPath, 0o755)
        } catch {}
        return { built: true, skipped: false, compiler, outputPath }
      }
    }
    return { built: false, skipped: true, reason: 'No working C compiler (cc/gcc/clang) available on Linux host' }
  }

  if (platform === 'win32') {
    const sourcePath = join(nativeDir, 'fluxsbx-win.c')
    const outputPath = join(nativeDir, 'fluxsbx-win.exe')
    if (!checkExists(sourcePath)) {
      return { built: false, skipped: true, reason: `Source not found: ${sourcePath}` }
    }

    // 1. Try MSVC cl.exe
    const msvcRes = runCompiler(
      'cl.exe',
      ['/nologo', '/O2', '/W4', `/Fe:${outputPath}`, sourcePath, 'advapi32.lib', 'userenv.lib', 'kernel32.lib'],
      nativeDir,
    )
    if (!msvcRes.error && msvcRes.status === 0) {
      try {
        rmSync(join(nativeDir, 'fluxsbx-win.obj'), { force: true })
      } catch {}
      return { built: true, skipped: false, compiler: 'cl.exe', outputPath }
    }

    // 2. Try MinGW / GCC / Clang
    for (const compiler of ['x86_64-w64-mingw32-gcc', 'gcc', 'clang']) {
      const res = runCompiler(
        compiler,
        ['-O2', '-Wall', '-Wextra', '-o', outputPath, sourcePath, '-ladvapi32', '-luserenv', '-lkernel32'],
        nativeDir,
      )
      if (!res.error && res.status === 0) {
        return { built: true, skipped: false, compiler, outputPath }
      }
    }

    return { built: false, skipped: true, reason: 'No working Win32 C compiler (cl.exe/mingw-gcc/clang) available' }
  }

  return { built: false, skipped: true, reason: `No native sandbox helper compilation needed on ${platform}` }
}

const isDirectEntry =
  typeof process.argv[1] === 'string'
  && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))

if (isDirectEntry) {
  try {
    buildNativeHelpers()
  } catch {
    // Strictly non-failing build step
  }
}
