import { randomUUID } from 'node:crypto'
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { dirname } from 'node:path'
import type { ProfileContext } from './types'

const SECRET_FIELD =
  /^(?:api[_-]?key|.*(?:[_-]api[_-]?key|ApiKey)|.*(?:secret|password|passwd|passphrase|authorization|credential|private[_-]?key).*|(?:(?:access|refresh|api|auth|bearer|session|id|oauth|client|bot|webhook|service|personal[_-]?access)[_-]?)?token)$/iu

export function redactProfileSettingsSecrets(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactProfileSettingsSecrets)
  if (!value || typeof value !== 'object') return value
  return Object.fromEntries(Object.entries(value).flatMap(([key, child]) => (
    SECRET_FIELD.test(key) ? [] : [[key, redactProfileSettingsSecrets(child)]]
  )))
}

async function writeAtomicProfileSettingsFile(targetPath: string, content: string): Promise<void> {
  await mkdir(dirname(targetPath), { recursive: true, mode: 0o700 })
  const temporaryPath = `${targetPath}.${process.pid}.${randomUUID()}.tmp`
  try {
    await writeFile(temporaryPath, content, { encoding: 'utf8', mode: 0o600, flag: 'wx' })
    await rename(temporaryPath, targetPath)
  } finally {
    await rm(temporaryPath, { force: true }).catch(() => {})
  }
}

export async function copyNonSecretProfileSettings(source: ProfileContext, target: ProfileContext): Promise<void> {
  for (const [sourcePath, targetPath] of [
    [source.storage.configPath, target.storage.configPath],
    [source.storage.personaPath, target.storage.personaPath],
    [source.storage.settingsPath, target.storage.settingsPath],
  ]) {
    try {
      const document: unknown = JSON.parse(await readFile(sourcePath, 'utf8'))
      await writeAtomicProfileSettingsFile(
        targetPath,
        `${JSON.stringify(redactProfileSettingsSecrets(document), null, 2)}\n`,
      )
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    }
  }
}
