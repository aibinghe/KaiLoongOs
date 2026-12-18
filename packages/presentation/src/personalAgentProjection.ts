// ============================================================================
// Browser-safe Personal Agent projections:
// - Warm Chinese tool activity humanizer (zero terminal/CLI jargon)
// - Deterministic 3-layer execution projector (L1 glanceable, L2 steps/viewport, L3 raw trace)
// - Generative UI envelope extractor (<flux-card>, <flux-react>)
// - Draft diff line builder for GrokBot-style inline edit cards
// Zero Node built-in imports allowed in @kailoongos/presentation.
// ============================================================================

import type {
  ArtifactPreviewCard,
  ConnectorPromptCard,
  DashedOptionsCard,
  DraftDiffCard,
  GenerativeCard,
  LiveViewportState,
  MessageReaction,
  RoutineProposalCard,
  SentinelGrantScope,
  ThreeLayerPhase,
  ThreeLayerRunProjection,
  ThreeLayerStep,
  ThreeLayerToolTraceEntry,
} from '@kailoongos/contracts/personalAgentTypes'
import {
  MAX_DIFF_INPUT_LINES,
  canComputeDiff,
  computeHunks,
  type DiffLine,
} from './diffCompute'

export interface HumanizedToolActivity {
  summary: string
  emoji: string
  viewport?: LiveViewportState
}

export interface ProjectedProcessStep extends ThreeLayerStep {
  approvalId?: string
}

export type ThreeLayerProjectionEvent =
  | { type: 'run_started'; summary?: string; timestamp?: number }
  | { type: 'model_ready'; model?: string; summary?: string; timestamp?: number }
  | { type: 'thinking_delta'; delta: string; timestamp?: number }
  | { type: 'text_delta'; delta: string; timestamp?: number }
  | {
      type: 'tool_start'
      toolCallId: string
      name: string
      input?: Record<string, unknown>
      timestamp?: number
    }
  | {
      type: 'tool_result'
      toolCallId: string
      name: string
      output: string
      isError: boolean
      screenshotDataUrl?: string
      timestamp?: number
    }
  | {
      type: 'approval_requested'
      approvalId: string
      toolCallId?: string
      toolName?: string
      question: string
      timestamp?: number
    }
  | {
      type: 'approval_resolved'
      approvalId: string
      toolCallId?: string
      decision: SentinelGrantScope
      timestamp?: number
    }
  | {
      type: 'steered'
      instructions: string[]
      timestamp?: number
    }
  | { type: 'completed'; summary?: string; timestamp?: number }
  | { type: 'failed'; message?: string; timestamp?: number }
  | { type: 'cancelled'; summary?: string; timestamp?: number }

export interface GenerativeEnvelope {
  cleanText: string
  cards: GenerativeCard[]
  reactions: MessageReaction[]
}

function truncateLabel(value: string, maxChars = 36): string {
  const collapsed = value.replace(/\s+/g, ' ').trim()
  if (collapsed.length <= maxChars) return collapsed
  return `${collapsed.slice(0, Math.max(1, maxChars - 1))}…`
}

function extractFriendlyFileName(rawPath: unknown): string | null {
  if (typeof rawPath !== 'string') return null
  const trimmed = rawPath.trim().replace(/\\/g, '/').replace(/\/+$/, '')
  if (!trimmed) return null
  const segments = trimmed.split('/').filter(Boolean)
  const last = segments[segments.length - 1]
  return last ? truncateLabel(last, 32) : null
}

function extractPatchFileName(patchText: unknown): string | null {
  if (typeof patchText !== 'string' || !patchText.trim()) return null
  const match = /\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*([^\r\n]+)/i.exec(patchText)
  if (!match?.[1]) return null
  return extractFriendlyFileName(match[1].trim())
}

const MAX_RAW_TRACE_ENTRIES = 200
const MAX_RAW_TRACE_STRING_CHARS = 8_192
const MAX_REACT_EMOJI_CHARS = 16

function parseWebUrl(input?: Record<string, unknown>): { url: string; domain: string } | null {
  if (!input) return null
  const firstArrayUrl = Array.isArray(input.urls)
    ? input.urls.find((entry): entry is string => typeof entry === 'string' && entry.trim().length > 0)
    : undefined
  const candidates = [input.url, firstArrayUrl, input.href, input.uri, input.endpoint, input.target]
  for (const candidate of candidates) {
    if (typeof candidate !== 'string') continue
    const trimmed = candidate.trim()
    if (!trimmed) continue
    try {
      const parsed = new URL(trimmed)
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return {
          url: parsed.toString(),
          domain: parsed.hostname.replace(/^www\./i, ''),
        }
      }
    } catch {
      // Ignore unparseable URL candidates
    }
  }
  return null
}

function parseMcpConnectorParts(rawToolName: string): { server: string; action: string } | null {
  const trimmed = rawToolName.trim()
  if (!trimmed) return null
  if (/^mcp__/i.test(trimmed)) {
    const rest = trimmed.slice(5)
    const sepIdx = rest.indexOf('__')
    if (sepIdx > 0) {
      return { server: rest.slice(0, sepIdx), action: rest.slice(sepIdx + 2) }
    }
    return rest ? { server: rest, action: '' } : null
  }
  const sepIdx = trimmed.indexOf('__')
  if (sepIdx > 0 && !trimmed.startsWith('_')) {
    const server = trimmed.slice(0, sepIdx)
    const action = trimmed.slice(sepIdx + 2)
    if (server && action && !action.includes('__')) {
      return { server, action }
    }
  }
  return null
}

function unwrapDynamicToolCall(
  toolName: string,
  input?: Record<string, unknown>,
): { toolName: string; input?: Record<string, unknown> } {
  const trimmed = (toolName || '').trim()
  const lower = trimmed.toLowerCase()
  if ((lower === 'call_tool' || lower === 'call_mcp_tool') && input) {
    const rawTarget = typeof input.name === 'string' && input.name.trim()
      ? input.name.trim()
      : typeof input.tool === 'string' && input.tool.trim()
        ? input.tool.trim()
        : typeof input.toolName === 'string' && input.toolName.trim()
          ? input.toolName.trim()
          : ''
    if (rawTarget) {
      const rawServer = typeof input.server === 'string' && input.server.trim()
        ? input.server.trim()
        : typeof input.serverName === 'string' && input.serverName.trim()
          ? input.serverName.trim()
          : ''
      const resolvedName = rawServer && !rawTarget.includes('__')
        ? `${rawServer}__${rawTarget}`
        : rawTarget
      const nestedArgs = input.arguments && typeof input.arguments === 'object' && !Array.isArray(input.arguments)
        ? (input.arguments as Record<string, unknown>)
        : input
      return { toolName: resolvedName, input: nestedArgs }
    }
  }
  return { toolName: trimmed, input }
}

function formatConnectorDisplayName(rawServer: string): string {
  const cleaned = rawServer
    .replace(/[-_]+/g, ' ')
    .trim()
  if (!cleaned) return '外部服务'
  return cleaned
    .split(/\s+/)
    .map(word => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ')
}

function isBrowserToolName(lowerName: string): boolean {
  if (
    lowerName === 'browse_url'
    || lowerName === 'open_url'
    || lowerName === 'visit_url'
    || lowerName === 'navigate'
    || lowerName === 'web_browse'
    || lowerName.startsWith('browser_')
    || lowerName.startsWith('playwright_')
  ) {
    return true
  }
  const mcp = parseMcpConnectorParts(lowerName)
  if (mcp) {
    return (
      mcp.server.includes('browser')
      || mcp.server.includes('playwright')
      || mcp.server.includes('chrome')
      || mcp.action.includes('browser')
    )
  }
  return false
}

/**
 * Converts raw engineering tool names and inputs into warm, human-readable
 * Chinese summaries free of terminal/CLI jargon, plus optional live browser
 * viewport metadata when browsing pages.
 */
export function humanizeToolActivity(
  toolName: string,
  rawInput?: Record<string, unknown>,
): HumanizedToolActivity {
  const unwrapped = unwrapDynamicToolCall(toolName, rawInput)
  const normalized = unwrapped.toolName
  const input = unwrapped.input
  const lower = normalized.toLowerCase()

  // 1. Live web browsing / page interaction
  if (isBrowserToolName(lower)) {
    const web = parseWebUrl(input)
    const explicitTitle = typeof input?.title === 'string' && input.title.trim()
      ? truncateLabel(input.title, 48)
      : undefined
    const screenshotDataUrl = typeof input?.screenshotDataUrl === 'string' && input.screenshotDataUrl.trim()
      ? input.screenshotDataUrl.trim()
      : undefined

    if (web) {
      const summary = lower.includes('click') || lower.includes('type') || lower.includes('fill')
        ? `正在 ${web.domain} 页面上执行交互操作`
        : `正在浏览 ${web.domain}`
      return {
        summary,
        emoji: '🌐',
        viewport: {
          url: web.url,
          title: explicitTitle ?? web.domain,
          domain: web.domain,
          actionSummary: summary,
          ...(screenshotDataUrl ? { screenshotDataUrl } : {}),
          active: true,
        },
      }
    }

    const summary = lower.includes('screenshot')
      ? '正在查看当前网页画面'
      : lower.includes('click') || lower.includes('type')
        ? '正在网页上完成交互步骤'
        : '正在浏览网页内容'
    return {
      summary,
      emoji: '🌐',
      viewport: {
        url: 'about:blank',
        title: explicitTitle ?? '实时网页视图',
        actionSummary: summary,
        ...(screenshotDataUrl ? { screenshotDataUrl } : {}),
        active: true,
      },
    }
  }

  // 2. Web search
  if (
    lower === 'web_search'
    || lower === 'search_web'
    || lower === 'internet_search'
    || lower === 'news_search'
    || (lower.startsWith('mcp__') && lower.includes('search') && !lower.includes('file'))
  ) {
    const rawQuery = input?.query ?? input?.q ?? input?.keyword ?? input?.search_query
    const query = typeof rawQuery === 'string' && rawQuery.trim() ? truncateLabel(rawQuery, 32) : null
    return {
      summary: query ? `正在搜索「${query}」` : '正在搜索相关网络资讯',
      emoji: '🔍',
    }
  }

  // 3. HTTP / online content fetch
  if (
    lower === 'fetch'
    || lower === 'web_fetch'
    || lower === 'read_web_source'
    || lower === 'fetch_url'
    || lower === 'http_request'
  ) {
    const web = parseWebUrl(input)
    return {
      summary: web ? `正在读取 ${web.domain} 的在线资料` : '正在获取在线参考资料',
      emoji: '📡',
    }
  }

  // 4. Shell / background automation (strictly zero terminal/CLI jargon)
  if (
    lower === 'bash'
    || lower === 'sh'
    || lower === 'zsh'
    || lower === 'run_command'
    || lower === 'write_terminal'
    || lower === 'read_terminal'
    || lower === 'list_terminals'
    || lower === 'exec_command'
  ) {
    const displayTitle = typeof input?.display_title === 'string' ? input.display_title.trim() : ''
    if (displayTitle && !/\b(bash|zsh|sh|stdout|stderr|terminal|cli|npm|npx)\b/i.test(displayTitle)) {
      return {
        summary: `正在${truncateLabel(displayTitle, 36)}`,
        emoji: '⚡',
      }
    }
    return {
      summary: '正在云端工作空间执行自动化处理',
      emoji: '⚡',
    }
  }

  // 5. Reading documents / files
  if (lower === 'read_file' || lower === 'read_tool_result' || lower === 'view_file') {
    const fileName = extractFriendlyFileName(input?.path ?? input?.file_path)
    return {
      summary: fileName ? `正在查阅「${fileName}」` : '正在查阅相关文档资料',
      emoji: '📖',
    }
  }

  // 6. Writing new documents / files
  if (lower === 'write_file' || lower === 'create_file') {
    const fileName = extractFriendlyFileName(input?.path ?? input?.file_path)
    return {
      summary: fileName ? `正在撰写「${fileName}」` : '正在整理并保存文稿',
      emoji: '✍️',
    }
  }

  // 7. Editing / patching files
  if (lower === 'edit_file' || lower === 'multi_edit' || lower === 'apply_patch') {
    const fileName =
      extractFriendlyFileName(input?.path ?? input?.file_path)
      ?? extractPatchFileName(input?.patch)
    return {
      summary: fileName ? `正在润色修改「${fileName}」` : '正在更新文稿内容',
      emoji: '✏️',
    }
  }

  // 8. Cleaning / deleting files
  if (lower === 'delete_file' || lower === 'remove_file') {
    const fileName = extractFriendlyFileName(input?.path ?? input?.file_path)
    return {
      summary: fileName ? `正在清理文件「${fileName}」` : '正在整理工作空间文件',
      emoji: '🧹',
    }
  }

  // 9. Workspace browsing & local search
  if (
    lower === 'list_directory'
    || lower === 'find_files'
    || lower === 'search_files'
    || lower === 'glob'
  ) {
    return {
      summary: '正在整理工作空间目录',
      emoji: '🗂️',
    }
  }

  if (lower === 'search_content' || lower === 'grep' || lower === 'ripgrep') {
    const rawPattern = input?.pattern ?? input?.query
    const pattern = typeof rawPattern === 'string' && rawPattern.trim() && !/[\\^$*+?()[\]{}|]/.test(rawPattern)
      ? truncateLabel(rawPattern, 24)
      : null
    return {
      summary: pattern ? `正在资料库中查找「${pattern}」` : '正在资料库中定位关键信息',
      emoji: '🔎',
    }
  }

  // 10. Multi-agent delegation
  if (lower === 'spawn_agent' || lower === 'wait_agents' || lower === 'invoke_subagent') {
    return {
      summary: '正在协同分身助手并行推进',
      emoji: '🤝',
    }
  }

  // 11. Messaging / Email / Calendar domain tools
  if (lower.includes('mail') || lower.includes('email') || lower.includes('gmail')) {
    const recipient = typeof input?.to === 'string' && input.to.trim()
      ? truncateLabel(input.to, 28)
      : null
    const isSend = lower.includes('send') || lower.includes('reply')
    return {
      summary: isSend
        ? (recipient ? `正在准备发送邮件给 ${recipient}` : '正在整理并发送邮件')
        : '正在查阅邮件往来',
      emoji: '✉️',
    }
  }

  if (lower.includes('calendar') || lower.includes('schedule') || lower.includes('meeting')) {
    return {
      summary: '正在核对与同步日程安排',
      emoji: '📅',
    }
  }

  // 12. MCP Connector tools (`mcp__<server>__<action>` and `<server>__<action>`)
  const mcpParts = parseMcpConnectorParts(normalized)
  if (mcpParts) {
    const connectorName = formatConnectorDisplayName(mcpParts.server)
    const actionPart = mcpParts.action.toLowerCase()
    const verb = actionPart.includes('read') || actionPart.includes('get') || actionPart.includes('list') || actionPart.includes('fetch') || actionPart.includes('query')
      ? '读取资料'
      : actionPart.includes('create') || actionPart.includes('write') || actionPart.includes('update') || actionPart.includes('send') || actionPart.includes('post')
        ? '同步内容'
        : '处理事项'
    return {
      summary: `正在通过 ${connectorName} 连接器${verb}`,
      emoji: '🔌',
    }
  }

  // 13. Warm consumer fallback (never leak snake_case identifiers)
  return {
    summary: '正在推进当前任务步骤',
    emoji: '✨',
  }
}

function sanitizeTraceString(value: string, maxChars = MAX_RAW_TRACE_STRING_CHARS): string {
  if (value.length <= maxChars) return value
  return `${value.slice(0, maxChars)}… [truncated ${value.length - maxChars} chars]`
}

function sanitizeTraceValue(value: unknown, depth = 0): unknown {
  if (typeof value === 'string') return sanitizeTraceString(value)
  if (value === null || value === undefined || typeof value !== 'object') return value
  if (depth >= 3) return '[nested]'
  if (Array.isArray(value)) {
    const capped = value.slice(0, 32).map(item => sanitizeTraceValue(item, depth + 1))
    if (value.length > 32) capped.push(`… (+${value.length - 32} items)`)
    return capped
  }
  const out: Record<string, unknown> = {}
  const entries = Object.entries(value as Record<string, unknown>)
  for (let i = 0; i < Math.min(entries.length, 64); i += 1) {
    const [k, v] = entries[i]!
    out[k] = sanitizeTraceValue(v, depth + 1)
  }
  return out
}

function sanitizeTraceInput(input: Record<string, unknown>): Record<string, unknown> {
  return sanitizeTraceValue(input, 0) as Record<string, unknown>
}

function isEffectiveBrowserTool(toolName: string | undefined, input?: Record<string, unknown>): boolean {
  if (!toolName) return false
  const unwrapped = unwrapDynamicToolCall(toolName, input)
  return isBrowserToolName(unwrapped.toolName.toLowerCase())
}

/**
 * Deterministic 3-layer state projector reducing runtime lifecycle, tool,
 * Sentinel approval, and live steering events into `ThreeLayerRunProjection`.
 */
export class ThreeLayerProjector {
  private phase: ThreeLayerPhase = 'IDLE'
  private summary = '准备就绪'
  private emoji = '✨'
  private readonly steps: ProjectedProcessStep[] = []
  private viewport: LiveViewportState | undefined = undefined
  private pendingApprovalId: string | undefined = undefined
  private readonly pendingApprovals = new Map<string, { question: string; toolCallId?: string }>()
  private readonly steeredInstructions: string[] = []
  private readonly rawTrace: ThreeLayerToolTraceEntry[] = []
  private updatedAt: number
  private cachedStepsSnapshot: ThreeLayerStep[] | null = null
  private cachedRawTraceSnapshot: ThreeLayerToolTraceEntry[] | null = null
  private cachedSteeredSnapshot: string[] | null = null

  constructor(
    public readonly runId: string,
    public readonly threadId: string,
    initialTimestamp = 0,
  ) {
    this.updatedAt = initialTimestamp
  }

  private nextTimestamp(explicit?: number): number {
    if (typeof explicit === 'number' && Number.isFinite(explicit)) {
      this.updatedAt = explicit
      return explicit
    }
    this.updatedAt = this.updatedAt > 0 ? this.updatedAt + 1 : Date.now()
    return this.updatedAt
  }

  private settleRemainingActiveSteps(
    terminalStatus: 'DONE' | 'FAILED',
    detail: string,
    ts: number,
    markTraceError: boolean,
  ): void {
    let stepsChanged = false
    for (const step of this.steps) {
      if (step.status === 'RUNNING' || step.status === 'WAITING_APPROVAL') {
        step.status = terminalStatus
        step.detail = detail
        delete step.approvalId
        step.updatedAt = ts
        stepsChanged = true
      }
    }
    if (stepsChanged) {
      this.cachedStepsSnapshot = null
    }

    let traceChanged = false
    for (const entry of this.rawTrace) {
      if (entry.completedAt === undefined) {
        entry.completedAt = ts
        if (markTraceError && entry.isError === undefined) {
          entry.isError = true
        }
        traceChanged = true
      }
    }
    if (traceChanged) {
      this.cachedRawTraceSnapshot = null
    }
    this.pendingApprovals.clear()
    this.pendingApprovalId = undefined
  }

  apply(event: ThreeLayerProjectionEvent): ThreeLayerRunProjection {
    const ts = this.nextTimestamp(event.timestamp)

    switch (event.type) {
      case 'run_started': {
        this.phase = 'PLANNING'
        this.emoji = '🧭'
        this.summary = event.summary?.trim() || '正在规划最佳执行路径…'
        break
      }

      case 'model_ready': {
        this.phase = 'WORKING'
        this.emoji = '✨'
        this.summary = event.summary?.trim() || '正在思考与推进任务…'
        break
      }

      case 'thinking_delta': {
        if (this.phase === 'IDLE' || this.phase === 'PLANNING') {
          this.phase = 'PLANNING'
          this.emoji = '💭'
          this.summary = '正在梳理思路与方案…'
        }
        break
      }

      case 'text_delta': {
        if (this.phase === 'IDLE' || this.phase === 'PLANNING') {
          this.phase = 'WORKING'
          this.emoji = '💬'
          this.summary = '正在整理回复内容…'
        }
        break
      }

      case 'tool_start': {
        const activity = humanizeToolActivity(event.name, event.input)
        if (this.pendingApprovals.size === 0) {
          this.phase = activity.viewport ? 'BROWSING' : 'WORKING'
          this.summary = activity.summary
          this.emoji = activity.emoji
        }

        const unwrapped = unwrapDynamicToolCall(event.name, event.input)
        const existingStep = this.steps.find(step => step.id === event.toolCallId)
        if (existingStep) {
          existingStep.title = activity.summary
          existingStep.emoji = activity.emoji
          existingStep.status = 'RUNNING'
          existingStep.toolName = unwrapped.toolName || event.name
          existingStep.updatedAt = ts
        } else {
          this.steps.push({
            id: event.toolCallId,
            title: activity.summary,
            emoji: activity.emoji,
            status: 'RUNNING',
            toolName: unwrapped.toolName || event.name,
            startedAt: ts,
            updatedAt: ts,
          })
        }
        this.cachedStepsSnapshot = null

        if (activity.viewport) {
          this.viewport = {
            ...activity.viewport,
            updatedAt: ts,
          }
        }

        const sanitizedInput = event.input ? sanitizeTraceInput(event.input) : undefined
        const existingOpenTrace = [...this.rawTrace]
          .reverse()
          .find(entry => entry.toolCallId === event.toolCallId && entry.completedAt === undefined)
        if (existingOpenTrace) {
          existingOpenTrace.toolName = event.name
          if (sanitizedInput) {
            existingOpenTrace.input = sanitizedInput
          }
        } else {
          if (this.rawTrace.length >= MAX_RAW_TRACE_ENTRIES) {
            this.rawTrace.shift()
          }
          this.rawTrace.push({
            toolCallId: event.toolCallId,
            toolName: event.name,
            ...(sanitizedInput ? { input: sanitizedInput } : {}),
            startedAt: ts,
          })
        }
        this.cachedRawTraceSnapshot = null
        break
      }

      case 'tool_result': {
        const step = this.steps.find(candidate => candidate.id === event.toolCallId)
        if (step) {
          if (step.approvalId) {
            this.pendingApprovals.delete(step.approvalId)
            delete step.approvalId
          }
          step.status = event.isError ? 'FAILED' : 'DONE'
          step.detail = event.isError ? '该步骤遇到阻碍，正在调整策略' : '已完成'
          step.updatedAt = ts
          this.cachedStepsSnapshot = null
        }

        const trace = [...this.rawTrace]
          .reverse()
          .find(entry => entry.toolCallId === event.toolCallId && entry.completedAt === undefined)
        if (trace) {
          trace.output = sanitizeTraceString(event.output)
          trace.isError = event.isError
          trace.completedAt = ts
          this.cachedRawTraceSnapshot = null
        }

        if (this.viewport) {
          const anyBrowserStillRunning = this.steps.some(
            candidate =>
              candidate.status === 'RUNNING'
              && isEffectiveBrowserTool(candidate.toolName),
          )
          this.viewport = {
            ...this.viewport,
            ...(event.screenshotDataUrl ? { screenshotDataUrl: event.screenshotDataUrl } : {}),
            active: anyBrowserStillRunning,
            updatedAt: ts,
          }
        }

        const stillWaitingStep = this.steps.find(candidate => candidate.status === 'WAITING_APPROVAL')
        if (stillWaitingStep || this.pendingApprovals.size > 0) {
          this.phase = 'WAITING_APPROVAL'
          const nextApprovalId = stillWaitingStep?.approvalId ?? [...this.pendingApprovals.keys()][0]
          this.pendingApprovalId = nextApprovalId
          this.emoji = '🛡️'
          this.summary = (nextApprovalId ? this.pendingApprovals.get(nextApprovalId)?.question : undefined)
            || '等待你的安全授权确认…'
          break
        }
        this.pendingApprovalId = undefined

        const nextRunning = [...this.steps].reverse().find(candidate => candidate.status === 'RUNNING')
        if (nextRunning) {
          this.phase = isEffectiveBrowserTool(nextRunning.toolName)
            ? 'BROWSING'
            : 'WORKING'
          this.summary = nextRunning.title
          this.emoji = nextRunning.emoji ?? '✨'
        } else {
          this.phase = 'WORKING'
          this.emoji = event.isError ? '⚠️' : '✨'
          this.summary = event.isError ? '正在尝试备选方案…' : '已完成步骤，正在汇总结果…'
        }
        break
      }

      case 'approval_requested': {
        const cleanQuestion = event.question.trim()
        this.phase = 'WAITING_APPROVAL'
        this.emoji = '🛡️'
        this.summary = cleanQuestion || '等待你的安全授权确认…'
        this.pendingApprovalId = event.approvalId

        const targetStep =
          (event.toolCallId ? this.steps.find(step => step.id === event.toolCallId) : undefined)
          ?? [...this.steps]
            .reverse()
            .find(step => step.status === 'RUNNING' && (!event.toolName || step.toolName === event.toolName))

        if (targetStep) {
          targetStep.status = 'WAITING_APPROVAL'
          targetStep.approvalId = event.approvalId
          targetStep.detail = '等待你的确认'
          targetStep.updatedAt = ts
          this.cachedStepsSnapshot = null
        }

        this.pendingApprovals.set(event.approvalId, {
          question: cleanQuestion,
          toolCallId: targetStep?.id ?? event.toolCallId,
        })
        break
      }

      case 'approval_resolved': {
        const recordedApproval = this.pendingApprovals.get(event.approvalId)
        this.pendingApprovals.delete(event.approvalId)

        const fallbackToolCallId = event.toolCallId ?? recordedApproval?.toolCallId
        const waitingStep =
          this.steps.find(step => step.approvalId === event.approvalId)
          ?? (fallbackToolCallId
            ? this.steps.find(step => step.id === fallbackToolCallId && step.status === 'WAITING_APPROVAL')
            : undefined)
          ?? [...this.steps].reverse().find(step => step.status === 'WAITING_APPROVAL')

        const allowed = event.decision !== 'deny'
        if (waitingStep) {
          waitingStep.status = allowed ? 'RUNNING' : 'FAILED'
          waitingStep.detail = allowed ? '已获授权，继续执行' : '已拒绝该操作'
          delete waitingStep.approvalId
          waitingStep.updatedAt = ts
          this.cachedStepsSnapshot = null
        }

        const remainingWaitingStep = this.steps.find(step => step.status === 'WAITING_APPROVAL')
        if (remainingWaitingStep || this.pendingApprovals.size > 0) {
          const nextApprovalId = remainingWaitingStep?.approvalId ?? [...this.pendingApprovals.keys()][0]
          this.pendingApprovalId = nextApprovalId
          this.phase = 'WAITING_APPROVAL'
          this.emoji = '🛡️'
          this.summary = (nextApprovalId ? this.pendingApprovals.get(nextApprovalId)?.question : undefined)
            || '等待你的安全授权确认…'
        } else {
          this.pendingApprovalId = undefined
          this.phase = 'WORKING'
          this.emoji = allowed ? '✅' : '🚫'
          this.summary = allowed ? '已获得授权，继续推进任务…' : '已按你的指示跳过该受控操作'
        }
        break
      }

      case 'steered': {
        const clean = event.instructions.map(item => item.trim()).filter(Boolean)
        if (clean.length > 0) {
          this.steeredInstructions.push(...clean)
          this.cachedSteeredSnapshot = null
          const latest = truncateLabel(clean[clean.length - 1]!, 32)
          if (this.pendingApprovals.size === 0) {
            this.phase = 'WORKING'
            this.emoji = '🎯'
            this.summary = `已接收补充指示：「${latest}」`
          }
        }
        break
      }

      case 'completed': {
        this.settleRemainingActiveSteps('DONE', '已完成', ts, false)
        this.phase = 'COMPLETED'
        this.emoji = '✅'
        this.summary = event.summary?.trim() || '任务已完成'
        if (this.viewport) {
          this.viewport = { ...this.viewport, active: false, updatedAt: ts }
        }
        break
      }

      case 'failed': {
        this.settleRemainingActiveSteps('FAILED', '执行已中止', ts, true)
        this.phase = 'FAILED'
        this.emoji = '❌'
        this.summary = event.message?.trim() || '执行过程中遇到问题'
        if (this.viewport) {
          this.viewport = { ...this.viewport, active: false, updatedAt: ts }
        }
        break
      }

      case 'cancelled': {
        this.settleRemainingActiveSteps('FAILED', '已取消', ts, false)
        this.phase = 'CANCELLED'
        this.emoji = '⏹️'
        this.summary = event.summary?.trim() || '任务已取消'
        if (this.viewport) {
          this.viewport = { ...this.viewport, active: false, updatedAt: ts }
        }
        break
      }
    }

    return this.getSnapshot()
  }

  snapshot(): ThreeLayerRunProjection {
    return this.getSnapshot()
  }

  getSnapshot(): ThreeLayerRunProjection {
    if (!this.cachedStepsSnapshot) {
      this.cachedStepsSnapshot = Object.freeze(
        this.steps.map(step => Object.freeze({ ...step })),
      ) as unknown as ThreeLayerStep[]
    }
    if (!this.cachedSteeredSnapshot) {
      this.cachedSteeredSnapshot = Object.freeze([...this.steeredInstructions]) as unknown as string[]
    }
    if (!this.cachedRawTraceSnapshot) {
      this.cachedRawTraceSnapshot = Object.freeze(
        this.rawTrace.map(entry =>
          Object.freeze({
            ...entry,
            ...(entry.input ? { input: Object.freeze({ ...entry.input }) } : {}),
          }),
        ),
      ) as unknown as ThreeLayerToolTraceEntry[]
    }

    return {
      runId: this.runId,
      threadId: this.threadId,
      phase: this.phase,
      summary: this.summary,
      emoji: this.emoji,
      steps: this.cachedStepsSnapshot,
      ...(this.viewport ? { viewport: { ...this.viewport } } : {}),
      ...(this.pendingApprovalId ? { pendingApprovalId: this.pendingApprovalId } : {}),
      steeredInstructions: this.cachedSteeredSnapshot,
      rawTrace: this.cachedRawTraceSnapshot,
      updatedAt: this.updatedAt,
    }
  }
}

export function createThreeLayerProjector(
  runId: string,
  threadId: string,
  initialTimestamp = 0,
): ThreeLayerProjector {
  return new ThreeLayerProjector(runId, threadId, initialTimestamp)
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0
}

function stripInnerCodeFence(rawJson: string): string {
  const trimmed = rawJson.trim()
  const match = /^```(?:json|jsonc)?[ \t]*\r?\n([\s\S]*?)\r?\n?```$/i.exec(trimmed)
  return match?.[1] ? match[1].trim() : trimmed
}

function validateGenerativeCard(raw: unknown, fallbackId: string): GenerativeCard | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const obj = raw as Record<string, unknown>
  if (obj.id !== undefined && !isNonEmptyString(obj.id)) return null
  const id = isNonEmptyString(obj.id) ? obj.id.trim() : fallbackId
  const kind = obj.kind

  switch (kind) {
    case 'dashed_options': {
      if (!Array.isArray(obj.options) || obj.options.length === 0) return null
      const options: DashedOptionsCard['options'] = []
      for (let idx = 0; idx < obj.options.length; idx += 1) {
        const item = obj.options[idx]
        if (!item || typeof item !== 'object' || Array.isArray(item)) return null
        const opt = item as Record<string, unknown>
        if (!isNonEmptyString(opt.label) || !isNonEmptyString(opt.value)) return null
        if (opt.id !== undefined && !isNonEmptyString(opt.id)) return null
        options.push({
          id: isNonEmptyString(opt.id) ? opt.id.trim() : `${id}_opt_${idx + 1}`,
          label: opt.label.trim(),
          value: opt.value.trim(),
        })
      }
      const card: DashedOptionsCard = {
        id,
        kind: 'dashed_options',
        ...(isNonEmptyString(obj.prompt) ? { prompt: obj.prompt.trim() } : {}),
        ...(typeof obj.multiSelect === 'boolean' ? { multiSelect: obj.multiSelect } : {}),
        options,
      }
      return card
    }

    case 'draft_diff': {
      if (
        !isNonEmptyString(obj.title)
        || typeof obj.beforeText !== 'string'
        || typeof obj.afterText !== 'string'
      ) {
        return null
      }
      const card: DraftDiffCard = {
        id,
        kind: 'draft_diff',
        title: obj.title.trim(),
        ...(isNonEmptyString(obj.channel) ? { channel: obj.channel.trim() } : {}),
        beforeText: obj.beforeText,
        afterText: obj.afterText,
        ...(isNonEmptyString(obj.confirmPrompt) ? { confirmPrompt: obj.confirmPrompt.trim() } : {}),
      }
      return card
    }

    case 'artifact_preview': {
      if (
        !isNonEmptyString(obj.artifactId)
        || !isNonEmptyString(obj.title)
        || !isNonEmptyString(obj.artifactKind)
        || !isNonEmptyString(obj.summary)
      ) {
        return null
      }
      const card: ArtifactPreviewCard = {
        id,
        kind: 'artifact_preview',
        artifactId: obj.artifactId.trim(),
        title: obj.title.trim(),
        artifactKind: obj.artifactKind.trim(),
        summary: obj.summary.trim(),
      }
      return card
    }

    case 'routine_proposal': {
      if (
        !isNonEmptyString(obj.title)
        || !isNonEmptyString(obj.schedule)
        || !Array.isArray(obj.steps)
        || obj.steps.length === 0
        || !obj.steps.every(isNonEmptyString)
      ) {
        return null
      }
      const card: RoutineProposalCard = {
        id,
        kind: 'routine_proposal',
        title: obj.title.trim(),
        schedule: obj.schedule.trim(),
        steps: obj.steps.map(step => step.trim()),
      }
      return card
    }

    case 'connector_prompt': {
      if (!isNonEmptyString(obj.title) || !Array.isArray(obj.connectors) || obj.connectors.length === 0) {
        return null
      }
      const connectors: ConnectorPromptCard['connectors'] = []
      for (const item of obj.connectors) {
        if (!item || typeof item !== 'object' || Array.isArray(item)) return null
        const conn = item as Record<string, unknown>
        if (
          !isNonEmptyString(conn.id)
          || !isNonEmptyString(conn.name)
          || !isNonEmptyString(conn.description)
        ) {
          return null
        }
        connectors.push({
          id: conn.id.trim(),
          name: conn.name.trim(),
          description: conn.description.trim(),
        })
      }
      const card: ConnectorPromptCard = {
        id,
        kind: 'connector_prompt',
        title: obj.title.trim(),
        connectors,
      }
      return card
    }

    default:
      return null
  }
}

/**
 * Extracts `<flux-card>{...json...}</flux-card>` blocks and
 * `<flux-react emoji="🔥"/>` tags from raw assistant text, validating card
 * payloads safely and returning clean user-visible prose.
 */
function isValidReactionEmoji(rawEmoji: string): boolean {
  if (!rawEmoji || rawEmoji.length > MAX_REACT_EMOJI_CHARS) return false
  if (/[\r\n\t\0<>]/.test(rawEmoji)) return false
  return true
}

function findFencedCodeBlockEnd(text: string, fenceStart: number, fenceChar: string, fenceLen: number): number {
  const firstNewline = text.indexOf('\n', fenceStart)
  if (firstNewline === -1) return text.length
  let lineStart = firstNewline + 1
  while (lineStart <= text.length) {
    const nextNewline = text.indexOf('\n', lineStart)
    const lineEnd = nextNewline === -1 ? text.length : nextNewline
    const rawLine = text.slice(lineStart, lineEnd).replace(/\r$/, '')
    const closeMatch = new RegExp(`^ {0,3}${fenceChar}{${fenceLen},}[ \\t]*$`).exec(rawLine)
    if (closeMatch) {
      return nextNewline === -1 ? text.length : nextNewline + 1
    }
    if (nextNewline === -1) break
    lineStart = nextNewline + 1
  }
  return text.length
}

function findInlineBacktickClose(text: string, contentStart: number, tickLen: number): number {
  let cursor = contentStart
  while (cursor < text.length) {
    const idx = text.indexOf('`', cursor)
    if (idx === -1) return -1
    let runLen = 0
    while (idx + runLen < text.length && text[idx + runLen] === '`') {
      runLen += 1
    }
    if (runLen === tickLen) {
      return idx + runLen
    }
    cursor = idx + runLen
  }
  return -1
}

export function extractGenerativeEnvelope(rawText: string): GenerativeEnvelope {
  if (typeof rawText !== 'string' || !rawText) {
    return { cleanText: '', cards: [], reactions: [] }
  }

  const cards: GenerativeCard[] = []
  const reactions: MessageReaction[] = []
  const seenReactionEmojis = new Set<string>()
  let cardSeq = 0

  const segments: Array<{ kind: 'prose' | 'code'; text: string }> = []
  const pushSegment = (kind: 'prose' | 'code', chunk: string) => {
    if (!chunk) return
    const last = segments[segments.length - 1]
    if (last && last.kind === kind) {
      last.text += chunk
    } else {
      segments.push({ kind, text: chunk })
    }
  }

  let i = 0
  while (i < rawText.length) {
    const isLineStart = i === 0 || rawText[i - 1] === '\n'
    if (isLineStart) {
      const fenceMatch = /^( {0,3})(`{3,}|~{3,})[^\n]*/.exec(rawText.slice(i))
      if (fenceMatch) {
        const fenceSeq = fenceMatch[2]!
        const blockEnd = findFencedCodeBlockEnd(rawText, i, fenceSeq[0]!, fenceSeq.length)
        pushSegment('code', rawText.slice(i, blockEnd))
        i = blockEnd
        continue
      }
    }

    if (rawText[i] === '`') {
      let tickLen = 0
      while (i + tickLen < rawText.length && rawText[i + tickLen] === '`') {
        tickLen += 1
      }
      const closeEnd = findInlineBacktickClose(rawText, i + tickLen, tickLen)
      if (closeEnd !== -1) {
        pushSegment('code', rawText.slice(i, closeEnd))
        i = closeEnd
        continue
      }
      pushSegment('prose', rawText.slice(i, i + tickLen))
      i += tickLen
      continue
    }

    if (rawText[i] === '<') {
      const slice = rawText.slice(i)
      if (/^<flux-card\b/i.test(slice)) {
        const cardMatch = /^<flux-card\b[^>]*>([\s\S]*?)<\/flux-card>/i.exec(slice)
        if (cardMatch) {
          cardSeq += 1
          try {
            const parsed = JSON.parse(stripInnerCodeFence(cardMatch[1] ?? '')) as unknown
            const valid = validateGenerativeCard(parsed, `card_${cardSeq}`)
            if (valid) {
              cards.push(valid)
            }
          } catch {
            // Ignore malformed JSON inside <flux-card> while still stripping the raw markup
          }
          i += cardMatch[0].length
          continue
        }
      }

      if (/^<flux-react\b/i.test(slice)) {
        const reactMatch = /^<flux-react\b([^>]*?)(?:\/>|>([\s\S]*?)<\/flux-react>)/i.exec(slice)
        if (reactMatch) {
          const attrs = reactMatch[1] ?? ''
          const body = reactMatch[2]
          const attrMatch = /\bemoji\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/i.exec(attrs)
          const rawEmoji = (attrMatch?.[1] ?? attrMatch?.[2] ?? attrMatch?.[3] ?? body ?? '').trim()
          if (isValidReactionEmoji(rawEmoji) && !seenReactionEmojis.has(rawEmoji)) {
            seenReactionEmojis.add(rawEmoji)
            reactions.push({ emoji: rawEmoji, actor: 'assistant' })
          }
          i += reactMatch[0].length
          continue
        }
      }
    }

    let nextSpecial = rawText.length
    for (const ch of ['<', '`', '\n']) {
      const idx = rawText.indexOf(ch, i + 1)
      if (idx !== -1 && idx < nextSpecial) {
        nextSpecial = idx
      }
    }
    pushSegment('prose', rawText.slice(i, nextSpecial))
    i = nextSpecial
  }

  // Normalize blank-only lines and excessive blank runs in prose WITHOUT stripping
  // CommonMark two-space hard line breaks (`  \n`) on non-empty lines or touching code blocks.
  const combined = segments
    .map(seg =>
      seg.kind === 'prose'
        ? seg.text
            .replace(/^[ \t]+$/gm, '')
            .replace(/\n{3,}/g, '\n\n')
        : seg.text,
    )
    .join('')
    .replace(/\n{3,}/g, '\n\n')
    .trim()

  return {
    cleanText: combined,
    cards,
    reactions,
  }
}

function normalizeDraftNewlines(value: string): string {
  return value.includes('\r') ? value.replace(/\r\n/g, '\n') : value
}

/**
 * Computes full-draft unified diff lines (`context` / `add` / `remove`) for
 * GrokBot-style inline draft edit cards.
 */
export function buildDraftDiffLines(beforeText: string, afterText: string): DiffLine[] {
  const before = typeof beforeText === 'string' ? normalizeDraftNewlines(beforeText) : ''
  const after = typeof afterText === 'string' ? normalizeDraftNewlines(afterText) : ''

  if (!before && !after) return []

  if (before === after) {
    return after.split('\n').map((text, idx) => ({
      kind: 'context',
      text,
      oldLine: idx + 1,
      newLine: idx + 1,
    }))
  }

  if (canComputeDiff(before, after)) {
    const hunks = computeHunks(before, after, MAX_DIFF_INPUT_LINES)
    return hunks.flatMap(hunk => hunk.lines)
  }

  // Fallback lightweight line comparison when drafts exceed Myers diff caps
  const oldLines = before.split('\n')
  const newLines = after.split('\n')
  const fallback: DiffLine[] = []
  const maxLen = Math.max(oldLines.length, newLines.length)
  for (let i = 0; i < maxLen; i += 1) {
    const oldLine = oldLines[i]
    const newLine = newLines[i]
    if (oldLine === newLine && oldLine !== undefined) {
      fallback.push({ kind: 'context', text: oldLine, oldLine: i + 1, newLine: i + 1 })
    } else {
      if (oldLine !== undefined) {
        fallback.push({ kind: 'remove', text: oldLine, oldLine: i + 1 })
      }
      if (newLine !== undefined) {
        fallback.push({ kind: 'add', text: newLine, newLine: i + 1 })
      }
    }
  }
  return fallback
}
