import { describe, expect, it } from 'vitest'
import { normalizeSentinelGrantScope } from '@kailoongos/contracts/personalAgentTypes'
import {
  buildDraftDiffLines,
  createThreeLayerProjector,
  extractGenerativeEnvelope,
  humanizeToolActivity,
} from './personalAgentProjection'

describe('personalAgentProjection', () => {
  describe('normalizeSentinelGrantScope', () => {
    it('normalizes screaming snake case, kebab case, and explicit deny overrides', () => {
      expect(normalizeSentinelGrantScope('ALLOW_ONCE', 'allow')).toBe('allow-once')
      expect(normalizeSentinelGrantScope('ALLOW_FOR_TASK')).toBe('allow-for-task')
      expect(normalizeSentinelGrantScope('ALLOW_FOR_SITE')).toBe('allow-for-site')
      expect(normalizeSentinelGrantScope('ALWAYS_ALLOW')).toBe('always-allow')
      expect(normalizeSentinelGrantScope('DENY')).toBe('deny')
      expect(normalizeSentinelGrantScope('ALWAYS_ALLOW', 'deny')).toBe('deny')
      expect(normalizeSentinelGrantScope(undefined, 'allow')).toBe('allow-once')
      expect(normalizeSentinelGrantScope('unknown-value')).toBe('deny')
    })
  })

  describe('humanizeToolActivity', () => {
    it('humanizes browser, search, fetch, shell, file, patch, and MCP tools without terminal jargon', () => {
      const browse = humanizeToolActivity('browse_url', {
        url: 'https://www.github.com/kailoongos/core',
        title: 'KaiLoongOs Repo',
      })
      expect(browse.emoji).toBe('🌐')
      expect(browse.summary).toBe('正在浏览 github.com')
      expect(browse.viewport).toEqual({
        url: 'https://www.github.com/kailoongos/core',
        title: 'KaiLoongOs Repo',
        domain: 'github.com',
        actionSummary: '正在浏览 github.com',
        active: true,
      })

      const search = humanizeToolActivity('web_search', { query: '上海周末展览推荐' })
      expect(search).toEqual({
        summary: '正在搜索「上海周末展览推荐」',
        emoji: '🔍',
      })

      const fetched = humanizeToolActivity('fetch', { url: 'https://news.ycombinator.com/item?id=1' })
      expect(fetched).toEqual({
        summary: '正在读取 news.ycombinator.com 的在线资料',
        emoji: '📡',
      })

      const shell = humanizeToolActivity('bash', { command: 'rm -rf /tmp/foo && ls -la' })
      expect(shell.emoji).toBe('⚡')
      expect(shell.summary).not.toMatch(/bash|rm|ls|stdout|terminal/i)

      const read = humanizeToolActivity('read_file', { path: '/Users/demo/workspace/docs/weekly-report.md' })
      expect(read).toEqual({
        summary: '正在查阅「weekly-report.md」',
        emoji: '📖',
      })

      const write = humanizeToolActivity('write_file', { path: 'notes/travel-plan.md' })
      expect(write).toEqual({
        summary: '正在撰写「travel-plan.md」',
        emoji: '✍️',
      })

      const patch = humanizeToolActivity('apply_patch', {
        patch: '*** Begin Patch\n*** Update File: src/itinerary.md\n@@\n-old\n+new\n*** End Patch',
      })
      expect(patch).toEqual({
        summary: '正在润色修改「itinerary.md」',
        emoji: '✏️',
      })

      const mcpNotion = humanizeToolActivity('mcp__notion_workspace__create_page', { title: '纪要' })
      expect(mcpNotion).toEqual({
        summary: '正在通过 Notion Workspace 连接器同步内容',
        emoji: '🔌',
      })
      expect(mcpNotion.summary).not.toContain('mcp__')

      // KaiLoongOs <server>__<tool> MCP format + call_tool unwrapping + search_files + web_fetch urls[]
      expect(humanizeToolActivity('notion_workspace__create_page', { title: '纪要' })).toEqual({
        summary: '正在通过 Notion Workspace 连接器同步内容',
        emoji: '🔌',
      })
      expect(
        humanizeToolActivity('call_tool', {
          name: 'browser__open',
          arguments: { url: 'https://flux.example.com/dashboard', title: 'Dashboard' },
        }),
      ).toMatchObject({
        summary: '正在浏览 flux.example.com',
        emoji: '🌐',
        viewport: { domain: 'flux.example.com', active: true },
      })
      expect(humanizeToolActivity('search_files', { pattern: '*.md' })).toEqual({
        summary: '正在整理工作空间目录',
        emoji: '🗂️',
      })
      expect(humanizeToolActivity('web_fetch', { urls: ['https://docs.flux.example.com/guide'] })).toEqual({
        summary: '正在读取 docs.flux.example.com 的在线资料',
        emoji: '📡',
      })
    })
  })

  describe('ThreeLayerProjector', () => {
    it('projects L1 glanceable state, L2 steps + live browser viewport, and L3 raw trace deterministically', () => {
      const projector = createThreeLayerProjector('run_101', 'thread_main', 1000)

      let snap = projector.apply({ type: 'run_started', timestamp: 1001 })
      expect(snap.phase).toBe('PLANNING')
      expect(snap.emoji).toBe('🧭')

      snap = projector.apply({ type: 'model_ready', model: 'flux-pro', timestamp: 1002 })
      expect(snap.phase).toBe('WORKING')

      snap = projector.apply({
        type: 'tool_start',
        toolCallId: 'tc_browse',
        name: 'browse_url',
        input: { url: 'https://example.com/flights' },
        timestamp: 1003,
      })
      expect(snap.phase).toBe('BROWSING')
      expect(snap.summary).toBe('正在浏览 example.com')
      expect(snap.viewport?.active).toBe(true)
      expect(snap.viewport?.domain).toBe('example.com')
      expect(snap.steps).toHaveLength(1)
      expect(snap.steps[0]?.status).toBe('RUNNING')
      expect(snap.rawTrace).toHaveLength(1)

      snap = projector.apply({
        type: 'approval_requested',
        approvalId: 'apr_1',
        toolCallId: 'tc_browse',
        toolName: 'browse_url',
        question: '确认提交航班预订表单？',
        timestamp: 1004,
      })
      expect(snap.phase).toBe('WAITING_APPROVAL')
      expect(snap.pendingApprovalId).toBe('apr_1')
      expect(snap.steps[0]?.status).toBe('WAITING_APPROVAL')

      snap = projector.apply({
        type: 'approval_resolved',
        approvalId: 'apr_1',
        decision: 'allow-for-site',
        timestamp: 1005,
      })
      expect(snap.phase).toBe('WORKING')
      expect(snap.pendingApprovalId).toBeUndefined()
      expect(snap.steps[0]?.status).toBe('RUNNING')

      snap = projector.apply({
        type: 'tool_result',
        toolCallId: 'tc_browse',
        name: 'browse_url',
        output: 'Flight options loaded',
        isError: false,
        screenshotDataUrl: 'data:image/png;base64,AAA',
        timestamp: 1006,
      })
      expect(snap.steps[0]?.status).toBe('DONE')
      expect(snap.viewport?.active).toBe(false)
      expect(snap.viewport?.screenshotDataUrl).toBe('data:image/png;base64,AAA')
      expect(snap.rawTrace[0]?.output).toBe('Flight options loaded')
      expect(snap.rawTrace[0]?.completedAt).toBe(1006)

      snap = projector.apply({
        type: 'steered',
        instructions: ['只看上午出发的直飞航班'],
        timestamp: 1007,
      })
      expect(snap.steeredInstructions).toEqual(['只看上午出发的直飞航班'])
      expect(snap.summary).toContain('只看上午出发的直飞航班')

      snap = projector.apply({ type: 'completed', timestamp: 1008 })
      expect(snap.phase).toBe('COMPLETED')
      expect(snap.emoji).toBe('✅')
    })

    it('tracks parallel approvals by approvalId, settles active steps on terminal events, deduplicates/caps rawTrace, and reuses frozen step arrays on deltas', () => {
      const projector = createThreeLayerProjector('run_202', 'thread_parallel', 2000)
      projector.apply({ type: 'run_started', timestamp: 2001 })

      // Repeated tool_start for same toolCallId deduplicates in rawTrace and caps oversized base64 strings
      projector.apply({
        type: 'tool_start',
        toolCallId: 'tc_1',
        name: 'write_file',
        input: { path: 'a.md', blob: 'X'.repeat(20_000) },
        timestamp: 2002,
      })
      projector.apply({
        type: 'tool_start',
        toolCallId: 'tc_1',
        name: 'write_file',
        input: { path: 'a.md', blob: 'Y'.repeat(20_000) },
        timestamp: 2003,
      })
      projector.apply({
        type: 'tool_start',
        toolCallId: 'tc_2',
        name: 'run_command',
        input: { display_title: '整理附件' },
        timestamp: 2004,
      })
      expect(projector.getSnapshot().rawTrace).toHaveLength(2)
      expect(String(projector.getSnapshot().rawTrace[0]?.input?.blob).length).toBeLessThan(9_000)

      // Streaming deltas reuse frozen steps & rawTrace references without deep-cloning on every token
      const snapBeforeDelta = projector.apply({ type: 'text_delta', delta: 'Hello', timestamp: 2005 })
      const snapAfterDelta = projector.apply({ type: 'thinking_delta', delta: 'Hmm', timestamp: 2006 })
      expect(snapAfterDelta.steps).toBe(snapBeforeDelta.steps)
      expect(snapAfterDelta.rawTrace).toBe(snapBeforeDelta.rawTrace)

      // Parallel approvals on tc_1 and tc_2
      projector.apply({
        type: 'approval_requested',
        approvalId: 'apr_first',
        toolCallId: 'tc_1',
        question: '允许写入 a.md？',
        timestamp: 2007,
      })
      const bothWaiting = projector.apply({
        type: 'approval_requested',
        approvalId: 'apr_second',
        toolCallId: 'tc_2',
        question: '允许执行附件整理？',
        timestamp: 2008,
      })
      expect(bothWaiting.steps[0]).toMatchObject({ id: 'tc_1', status: 'WAITING_APPROVAL', approvalId: 'apr_first' })
      expect(bothWaiting.steps[1]).toMatchObject({ id: 'tc_2', status: 'WAITING_APPROVAL', approvalId: 'apr_second' })

      // Resolving apr_first matches tc_1 specifically while keeping WAITING_APPROVAL active for apr_second!
      const afterFirstResolved = projector.apply({
        type: 'approval_resolved',
        approvalId: 'apr_first',
        decision: 'allow-once',
        timestamp: 2009,
      })
      expect(afterFirstResolved.steps[0]?.status).toBe('RUNNING')
      expect(afterFirstResolved.steps[1]?.status).toBe('WAITING_APPROVAL')
      expect(afterFirstResolved.phase).toBe('WAITING_APPROVAL')
      expect(afterFirstResolved.pendingApprovalId).toBe('apr_second')

      // Terminal cancellation transitions remaining RUNNING and WAITING_APPROVAL steps so spinners never freeze
      const afterCancelled = projector.apply({ type: 'cancelled', timestamp: 2010 })
      expect(afterCancelled.phase).toBe('CANCELLED')
      expect(afterCancelled.pendingApprovalId).toBeUndefined()
      expect(afterCancelled.steps.every(s => s.status !== 'RUNNING' && s.status !== 'WAITING_APPROVAL')).toBe(true)
    })
  })

  describe('extractGenerativeEnvelope', () => {
    it('extracts all 5 GenerativeCard kinds and <flux-react> tags while stripping invalid cards cleanly', () => {
      const raw = [
        '<flux-react emoji="🔥"/>',
        '我已经为你拟好了周报邮件草稿，并整理了后续跟进方式：',
        '',
        '<flux-card>',
        JSON.stringify({
          id: 'card_diff_1',
          kind: 'draft_diff',
          title: '周五团队周报邮件',
          channel: 'email',
          beforeText: '本周完成了网关接口。',
          afterText: '本周完成了个人代理网关与三层透明状态流。',
          confirmPrompt: '确认按修改稿发送？',
        }),
        '</flux-card>',
        '',
        '<flux-card>',
        JSON.stringify({
          id: 'card_opts_1',
          kind: 'dashed_options',
          prompt: '接下来需要我做什么？',
          multiSelect: false,
          options: [
            { id: 'o1', label: '直接发送给团队', value: '立即发送周报邮件' },
            { id: 'o2', label: '同步到日历提醒', value: '添加下周一晨会提醒' },
          ],
        }),
        '</flux-card>',
        '<flux-card>{"kind":"unknown_kind","foo":1}</flux-card>',
        '<flux-card>{broken json</flux-card>',
        '<flux-card>',
        JSON.stringify({
          id: 'card_routine_1',
          kind: 'routine_proposal',
          title: '每周五自动汇总周报',
          schedule: '每周五 17:30',
          steps: ['汇总本周事项', '生成邮件草稿并推送确认'],
        }),
        '</flux-card>',
        '<flux-react emoji="✨" />',
        '<flux-react emoji="🔥"/>',
      ].join('\n')

      const extracted = extractGenerativeEnvelope(raw)
      expect(extracted.cleanText).toBe('我已经为你拟好了周报邮件草稿，并整理了后续跟进方式：')
      expect(extracted.reactions).toEqual([
        { emoji: '🔥', actor: 'assistant' },
        { emoji: '✨', actor: 'assistant' },
      ])
      expect(extracted.cards).toHaveLength(3)
      expect(extracted.cards.map(c => c.kind)).toEqual([
        'draft_diff',
        'dashed_options',
        'routine_proposal',
      ])
    })

    it('validates artifact_preview and connector_prompt cards', () => {
      const raw = [
        '请先授权连接器或查看产物：',
        `<flux-card>${JSON.stringify({
          id: 'art_1',
          kind: 'artifact_preview',
          artifactId: 'doc_99',
          title: '东京五日自由行攻略',
          artifactKind: 'markdown',
          summary: '包含每日路线、交通卡建议与餐厅预约清单',
        })}</flux-card>`,
        `<flux-card>${JSON.stringify({
          id: 'conn_1',
          kind: 'connector_prompt',
          title: '连接你的日历与邮箱',
          connectors: [
            { id: 'google_calendar', name: 'Google 日历', description: '读取并同步行程冲突' },
          ],
        })}</flux-card>`,
      ].join('\n')

      const res = extractGenerativeEnvelope(raw)
      expect(res.cleanText).toBe('请先授权连接器或查看产物：')
      expect(res.cards).toHaveLength(2)
      expect(res.cards[0]?.kind).toBe('artifact_preview')
      expect(res.cards[1]?.kind).toBe('connector_prompt')
    })

    it('ignores <flux-card> and <flux-react> inside fenced/inline code spans, rejects oversized reactions, and preserves CommonMark two-space line breaks', () => {
      const raw = [
        '第一行保留硬换行  ',
        '第二行包含行内代码 `<flux-react emoji="💀"/>` 与 `<flux-card>{"kind":"routine_proposal","title":"T","schedule":"S","steps":["A"]}</flux-card>` 示例。',
        '',
        '```xml',
        '<flux-card>{"kind":"dashed_options","options":[{"label":"Spoof","value":"spoof"}]}</flux-card>',
        '<flux-react emoji="💣"/>',
        '```',
        '<flux-react>this-reaction-payload-is-way-too-long-to-be-an-emoji</flux-react>',
        '<flux-react emoji="👍"/>',
      ].join('\n')

      const res = extractGenerativeEnvelope(raw)
      expect(res.cards).toEqual([])
      expect(res.reactions).toEqual([{ emoji: '👍', actor: 'assistant' }])
      expect(res.cleanText).toContain('第一行保留硬换行  \n第二行包含行内代码')
      expect(res.cleanText).toContain('`<flux-react emoji="💀"/>`')
      expect(res.cleanText).toContain('```xml\n<flux-card>')
    })
  })

  describe('buildDraftDiffLines', () => {
    it('computes context, remove, and add lines for GrokBot-style draft edits and normalizes CRLF', () => {
      const before = ['你好李雷，', '明天下午三点开会。', '祝好'].join('\r\n')
      const after = ['你好李雷，', '明天下午四点在线上同步方案。', '祝好'].join('\n')

      const lines = buildDraftDiffLines(before, after)
      expect(lines.map(l => `${l.kind}:${l.text}`)).toEqual([
        'context:你好李雷，',
        'remove:明天下午三点开会。',
        'add:明天下午四点在线上同步方案。',
        'context:祝好',
      ])
    })
  })

  describe('normalizeSentinelGrantScope boolean fallback', () => {
    it('returns deny when boolean fallbackDecision or scope is false even if a permissive scope was supplied', () => {
      expect(normalizeSentinelGrantScope('always-allow', false)).toBe('deny')
      expect(normalizeSentinelGrantScope('allow-for-task', false)).toBe('deny')
      expect(normalizeSentinelGrantScope(false, 'allow-once')).toBe('deny')
      expect(normalizeSentinelGrantScope(undefined, false)).toBe('deny')
      expect(normalizeSentinelGrantScope(undefined, true)).toBe('allow-once')
      expect(normalizeSentinelGrantScope('allow-for-site', true)).toBe('allow-for-site')
    })
  })
})
