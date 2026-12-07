import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { InstallationProfileRegistry } from './profileRegistry'
import { copyNonSecretProfileSettings, redactProfileSettingsSecrets } from './profileSettingsCopyService'

const roots: string[] = []

afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true })
})

describe('profile settings copy', () => {
  it('removes secret fields recursively without mutating the source', () => {
    const source = { model: 'gpt', apiKey: 'secret', nested: { accessToken: 'token', theme: 'dark' }, list: [{ password: 'hidden', value: 1 }] }

    expect(redactProfileSettingsSecrets(source)).toEqual({ model: 'gpt', nested: { theme: 'dark' }, list: [{ value: 1 }] })
    expect(source.apiKey).toBe('secret')
  })

  it('copies only config and persona documents to a blank profile', async () => {
    const root = mkdtempSync(join(tmpdir(), 'fluxagent-profile-copy-'))
    roots.push(root)
    const registry = new InstallationProfileRegistry(root, { createId: (() => { const ids = ['profile-source-0001', 'profile-target-0002']; return () => ids.shift()! })() })
    registry.initialize()
    const source = registry.activeContext()
    const target = registry.create({ displayName: 'Target' })
    writeFileSync(source.storage.configPath, JSON.stringify({ theme: 'dark', apiKey: 'source-secret' }))
    writeFileSync(source.storage.personaPath, JSON.stringify({ name: 'Writer', authorization: 'Bearer source-secret' }))

    await copyNonSecretProfileSettings(source, target)

    expect(JSON.parse(readFileSync(target.storage.configPath, 'utf8'))).toEqual({ theme: 'dark' })
    expect(JSON.parse(readFileSync(target.storage.personaPath, 'utf8'))).toEqual({ name: 'Writer' })
    expect(readFileSync(source.storage.configPath, 'utf8')).toContain('source-secret')
  })

  it('preserves maxTokens, maxOutputTokens, contextWindowTokens, and reasoningBudgetTokens while stripping real secret token keys and copying settingsPath', async () => {
    const sample = {
      model: 'claude-sonnet',
      maxTokens: 8192,
      maxOutputTokens: 16384,
      contextWindowTokens: 200000,
      reasoningBudgetTokens: 4096,
      apiKey: 'sk-1',
      openaiApiKey: 'sk-2',
      accessToken: 'at-1',
      refreshToken: 'rt-1',
      apiToken: 'apit-1',
      authToken: 'autht-1',
      bearerToken: 'bt-1',
      sessionToken: 'st-1',
      token: 'raw-token',
      oauth: {
        clientId: 'pub-client',
        clientSecret: 'priv-secret',
        tokenUrl: 'https://auth.example.com/oauth/token',
      },
    }

    expect(redactProfileSettingsSecrets(sample)).toEqual({
      model: 'claude-sonnet',
      maxTokens: 8192,
      maxOutputTokens: 16384,
      contextWindowTokens: 200000,
      reasoningBudgetTokens: 4096,
      oauth: {
        clientId: 'pub-client',
        tokenUrl: 'https://auth.example.com/oauth/token',
      },
    })

    const root = mkdtempSync(join(tmpdir(), 'fluxagent-profile-settings-copy-'))
    roots.push(root)
    const ids = ['profile-src-1', 'profile-dst-2']
    const registry = new InstallationProfileRegistry(root, { createId: () => ids.shift()! })
    registry.initialize()
    const source = registry.activeContext()
    const target = registry.create({ displayName: 'Target 2' })
    writeFileSync(
      source.storage.settingsPath,
      JSON.stringify({ maxOutputTokens: 4096, mcpServers: { docs: { enabled: true, env: { apiToken: 'secret' } } } }),
    )

    await copyNonSecretProfileSettings(source, target)
    expect(JSON.parse(readFileSync(target.storage.settingsPath, 'utf8'))).toEqual({
      maxOutputTokens: 4096,
      mcpServers: { docs: { enabled: true, env: {} } },
    })
  })
})
