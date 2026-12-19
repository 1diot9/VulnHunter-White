import { useCallback, useEffect, useRef, useState, type MutableRefObject } from 'react'
import {
  api,
  withAccessTokenParam,
  type EventsChunk,
  type EventsQuery,
  type LogActivity,
  type LogEvent,
  type LogRoundKind,
} from '../api'
import { eventMatchesPhase } from '../components/LiveLogPanel'

const DEFAULT_PAGE_SIZE = 100

type LogWindowMode = 'aggregate' | 'sessions'

type UseProjectLogWindowOptions = {
  projectId: number
  phase: string
  enabled: boolean
  aggregate?: boolean
  pageSize?: number
  roundId?: number
  roundKind?: LogRoundKind
  activity?: LogActivity
  threadId?: string
  /** 结构化筛选为空时，若确认是旧项目则退回原始会话日志。 */
  fallbackToUnfiltered?: boolean
  onStatus?: (status: string, phase: string) => void
}

type EventState = {
  key: string
  events: LogEvent[]
}

type WindowState = {
  key: string
  hasOlder: boolean
  revealLimit: number
  session: number
  sessionCount: number
}

function hasLogMetadata(ev: LogEvent): boolean {
  return ev.round_id != null || ev.round_kind != null || ev.activity != null || Boolean(ev.thread_id)
}

function isSessionStart(ev: LogEvent): boolean {
  if (ev.session_start) return true
  return ev.kind === 'system' && (ev.text || '').includes('新开对话')
}

function matchesStructuredFilters(
  ev: LogEvent,
  filters: Pick<UseProjectLogWindowOptions, 'roundId' | 'roundKind' | 'activity' | 'threadId'>,
): boolean {
  if (filters.roundId != null && ev.round_id !== filters.roundId) return false
  if (filters.roundKind != null && ev.round_kind !== filters.roundKind) return false
  if (filters.activity != null && ev.activity !== filters.activity) return false
  if (filters.threadId != null && ev.thread_id !== filters.threadId) return false
  return true
}

function mergeEvents(previous: LogEvent[], incoming: LogEvent[], prepend: boolean): LogEvent[] {
  const seen = new Set(previous.map((ev) => ev.seq).filter((seq): seq is number => seq != null))
  const unique = incoming.filter((ev) => {
    if (ev.seq == null) return true
    if (seen.has(ev.seq)) return false
    seen.add(ev.seq)
    return true
  })
  const merged = prepend ? [...unique, ...previous] : [...previous, ...unique]
  return merged.sort((a, b) => {
    if (a.seq == null || b.seq == null) return 0
    return a.seq - b.seq
  })
}

function appendFilterParams(
  params: URLSearchParams,
  filters: Pick<UseProjectLogWindowOptions, 'roundId' | 'roundKind' | 'activity' | 'threadId'>,
) {
  if (filters.roundId != null) params.set('round_id', String(filters.roundId))
  if (filters.roundKind != null) params.set('round_kind', filters.roundKind)
  if (filters.activity != null) params.set('activity', filters.activity)
  if (filters.threadId != null) params.set('thread_id', filters.threadId)
}

/**
 * One live-log window for both legacy session pagination and structured,
 * cross-session unconstrained logs. Every async response is tied to the query
 * generation that created it, so phase/filter/session changes cannot append
 * stale pages or replay old SSE events into the new window.
 */
export function useProjectLogWindow({
  projectId,
  phase,
  enabled,
  aggregate = false,
  pageSize = DEFAULT_PAGE_SIZE,
  roundId,
  roundKind,
  activity,
  threadId,
  fallbackToUnfiltered = false,
  onStatus,
}: UseProjectLogWindowOptions) {
  const filters = { roundId, roundKind, activity, threadId }
  const hasStructuredFilters = roundId != null || roundKind != null || activity != null || threadId != null
  const baseKey = [
    projectId,
    phase,
    aggregate ? 'aggregate' : 'sessions',
    roundId ?? '',
    roundKind ?? '',
    activity ?? '',
    threadId ?? '',
    pageSize,
  ].join('|')
  const [fallbackKey, setFallbackKey] = useState<string | null>(null)
  const filtersEnabled = fallbackKey !== baseKey
  const mode: LogWindowMode = aggregate && filtersEnabled ? 'aggregate' : 'sessions'
  const [sessionSelection, setSessionSelection] = useState<{ key: string; session: number | null }>({
    key: baseKey,
    session: null,
  })
  const logSession = sessionSelection.key === baseKey ? sessionSelection.session : null
  const queryKey = `${baseKey}|${mode}|${filtersEnabled ? 'filtered' : 'legacy'}|${logSession ?? 'latest'}`
  const [eventState, setEventState] = useState<EventState>({ key: '', events: [] })
  const [windowState, setWindowState] = useState<WindowState>({
    key: '',
    hasOlder: false,
    revealLimit: pageSize,
    session: 1,
    sessionCount: 1,
  })
  const [streamCursor, setStreamCursor] = useState<{ key: string; from: number } | null>(null)
  const [loadingOlderKey, setLoadingOlderKey] = useState<string | null>(null)

  const generationRef = useRef(0)
  const olderRequestRef = useRef(0)
  const loadingOlderRef = useRef(false)
  const oldestRef = useRef(0)
  const fileEndRef = useRef(0)
  const followLiveRef = useRef(true)
  const displaySessionRef = useRef(1)
  const displayActualSessionRef = useRef<number | undefined>(undefined)
  const sessionCountRef = useRef(1)
  const structuredSessionSeenRef = useRef(false)
  const structuredSessionPaging = mode === 'sessions' && filtersEnabled && hasStructuredFilters
  const atTopRef = useRef(false) as MutableRefObject<boolean>
  const onStatusRef = useRef(onStatus)
  const baseKeyRef = useRef(baseKey)

  useEffect(() => {
    onStatusRef.current = onStatus
  }, [onStatus])

  useEffect(() => {
    baseKeyRef.current = baseKey
  }, [baseKey])

  const events = eventState.key === queryKey ? eventState.events : []
  const hasOlder = windowState.key === queryKey && windowState.hasOlder
  const revealLimit = windowState.key === queryKey ? windowState.revealLimit : pageSize
  const displaySession = windowState.key === queryKey ? windowState.session : 1
  const sessionCount = windowState.key === queryKey ? windowState.sessionCount : 1
  const loadingOlder = loadingOlderKey === queryKey
  const streamFrom = streamCursor?.key === queryKey ? streamCursor.from : null

  const updateEvents = useCallback(
    (update: (previous: LogEvent[]) => LogEvent[]) => {
      setEventState((previous) => ({
        key: queryKey,
        events: update(previous.key === queryKey ? previous.events : []),
      }))
    },
    [queryKey],
  )

  const patchWindow = useCallback(
    (patch: Partial<Omit<WindowState, 'key'>>) => {
      setWindowState((previous) => ({
        key: queryKey,
        hasOlder: previous.key === queryKey ? previous.hasOlder : false,
        revealLimit: previous.key === queryKey ? previous.revealLimit : pageSize,
        session: previous.key === queryKey ? previous.session : 1,
        sessionCount: previous.key === queryKey ? previous.sessionCount : 1,
        ...patch,
      }))
    },
    [pageSize, queryKey],
  )

  const queryFor = useCallback(
    (before?: number, initial = false): EventsQuery => {
      const query: EventsQuery = {
        limit: pageSize,
        phase,
      }
      if (filtersEnabled) Object.assign(query, filters)
      if (before != null) query.before = before
      else query.tail = true
      if (mode === 'aggregate') {
        query.all_sessions = true
      } else {
        query.session = initial ? (logSession ?? undefined) : (logSession ?? displaySessionRef.current)
      }
      return query
    },
    [filters.activity, filters.roundId, filters.roundKind, filters.threadId, filtersEnabled, logSession, mode, pageSize, phase],
  )

  useEffect(() => {
    const generation = ++generationRef.current
    olderRequestRef.current += 1
    loadingOlderRef.current = false
    setLoadingOlderKey(null)
    oldestRef.current = 0
    fileEndRef.current = 0
    followLiveRef.current = true
    displaySessionRef.current = 1
    displayActualSessionRef.current = undefined
    sessionCountRef.current = 1
    structuredSessionSeenRef.current = false
    atTopRef.current = false
    if (!enabled || !Number.isFinite(projectId) || projectId <= 0) return

    void api
      .events(projectId, queryFor(undefined, true))
      .then((chunk) => {
        if (generation !== generationRef.current) return
        const structured = chunk.events.some(hasLogMetadata)
        if (aggregate && !hasStructuredFilters && chunk.events.length > 0 && !structured) {
          // Old projects and old events keep the original latest-session window.
          setFallbackKey(baseKey)
          return
        }
        const count = chunk.session_count || 1
        const session = chunk.session || 1
        sessionCountRef.current = count
        displaySessionRef.current = session
        displayActualSessionRef.current = chunk.events[0]?.session
        structuredSessionSeenRef.current = chunk.events.length > 0
        oldestRef.current = chunk.oldest
        fileEndRef.current = chunk.file_end
        setEventState({ key: queryKey, events: chunk.events })
        setWindowState({
          key: queryKey,
          hasOlder: chunk.has_older,
          revealLimit: pageSize,
          session,
          sessionCount: count,
        })
        setStreamCursor({ key: queryKey, from: chunk.file_end })
        if (!chunk.events.length && hasStructuredFilters && fallbackToUnfiltered) {
          void api.events(projectId, { limit: 20, phase, tail: true }).then((latest) => {
            if (generation !== generationRef.current) return
            const substantive = [...latest.events]
              .reverse()
              .find((ev) => ev.kind !== 'system' && ev.kind !== 'error')
            if (substantive && !hasLogMetadata(substantive)) setFallbackKey(baseKey)
          }).catch(() => undefined)
        }
      })
      .catch(() => undefined)

    return () => {
      if (generation === generationRef.current) generationRef.current += 1
    }
  }, [aggregate, baseKey, enabled, fallbackToUnfiltered, hasStructuredFilters, pageSize, projectId, queryFor, queryKey])

  useEffect(() => {
    if (!enabled || !Number.isFinite(projectId) || projectId <= 0 || streamFrom == null) return
    let mounted = true
    let source: EventSource | null = null
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null
    let backoffMs = 800

    const connect = () => {
      source?.close()
      const params = new URLSearchParams({ from_offset: String(Math.max(fileEndRef.current, streamFrom)) })
      if (phase) params.set('phase', phase)
      if (mode === 'aggregate') params.set('all_sessions', 'true')
      else if (logSession != null) params.set('session', String(logSession))
      if (filtersEnabled) appendFilterParams(params, filters)
      source = new EventSource(`/api/projects/${projectId}/stream?${withAccessTokenParam(params).toString()}`)
      source.onmessage = (message) => {
        if (!mounted) return
        backoffMs = 800
        let data: Record<string, unknown>
        try {
          data = JSON.parse(message.data) as Record<string, unknown>
        } catch {
          return
        }
        if (data.type === 'status') {
          const nextStatus = typeof data.status === 'string' ? data.status : undefined
          const nextPhase = typeof data.phase === 'string' ? data.phase : undefined
          if (nextStatus || nextPhase) onStatusRef.current?.(nextStatus ?? '', nextPhase ?? '')
          return
        }
        if (data.type !== 'event' && typeof data.kind !== 'string') return
        const { type: _type, ...rawEvent } = data
        if (typeof rawEvent.kind !== 'string') return
        const ev = rawEvent as LogEvent
        const seq = typeof ev.seq === 'number' ? ev.seq : undefined
        if (seq != null) fileEndRef.current = Math.max(fileEndRef.current, seq + 1)
        if (!eventMatchesPhase(ev, phase)) return
        if (filtersEnabled && !matchesStructuredFilters(ev, filters)) return

        if (mode === 'aggregate') {
          // Kickoff system/error lines may legitimately predate structured metadata.
          // Wait for a substantive Agent event before declaring the whole project legacy.
          if (
            !hasStructuredFilters &&
            !hasLogMetadata(ev) &&
            ev.kind !== 'system' &&
            ev.kind !== 'error'
          ) {
            setFallbackKey(baseKeyRef.current)
            return
          }
          updateEvents((previous) => mergeEvents(previous, [ev], false))
          return
        }

        const evSession = typeof ev.session === 'number' ? ev.session : undefined
        if (structuredSessionPaging) {
          if (evSession == null) return
          if (logSession != null) {
            if (evSession !== displayActualSessionRef.current) return
          } else if (!structuredSessionSeenRef.current || evSession !== displayActualSessionRef.current) {
            const next = structuredSessionSeenRef.current ? sessionCountRef.current + 1 : 1
            structuredSessionSeenRef.current = true
            sessionCountRef.current = next
            displaySessionRef.current = next
            displayActualSessionRef.current = evSession
            oldestRef.current = seq ?? 0
            patchWindow({ session: next, sessionCount: next, hasOlder: false, revealLimit: pageSize })
            updateEvents(() => [ev])
            return
          }
        } else {
          const started =
            (evSession != null && evSession > sessionCountRef.current) ||
            (isSessionStart(ev) && evSession == null)
          if (started) {
            const next = evSession ?? sessionCountRef.current + 1
            sessionCountRef.current = Math.max(sessionCountRef.current, next)
            patchWindow({ sessionCount: sessionCountRef.current })
            if (followLiveRef.current) {
              displaySessionRef.current = next
              oldestRef.current = seq ?? 0
              patchWindow({ session: next, hasOlder: false, revealLimit: pageSize })
              updateEvents(() => [ev])
              return
            }
          }
          if (evSession != null && evSession !== displaySessionRef.current) return
        }
        // A reconnect may replay events before the current tail window.
        if (seq != null && oldestRef.current > 0 && seq < oldestRef.current) return
        updateEvents((previous) => mergeEvents(previous, [ev], false))
      }
      source.onerror = () => {
        source?.close()
        if (!mounted || reconnectTimer) return
        const wait = backoffMs
        backoffMs = Math.min(Math.round(backoffMs * 1.8), 8000)
        reconnectTimer = setTimeout(() => {
          reconnectTimer = null
          if (mounted) connect()
        }, wait)
      }
    }

    const start = window.setTimeout(connect, 0)
    return () => {
      mounted = false
      window.clearTimeout(start)
      if (reconnectTimer) clearTimeout(reconnectTimer)
      source?.close()
    }
  }, [
    enabled,
    filtersEnabled,
    filters.activity,
    filters.roundId,
    filters.roundKind,
    filters.threadId,
    logSession,
    mode,
    pageSize,
    phase,
    projectId,
    streamFrom,
    structuredSessionPaging,
    updateEvents,
    patchWindow,
  ])

  const loadOlder = useCallback(() => {
    if (!enabled || loadingOlderRef.current || !hasOlder || streamFrom == null) return
    const generation = generationRef.current
    const request = ++olderRequestRef.current
    const before = oldestRef.current
    loadingOlderRef.current = true
    setLoadingOlderKey(queryKey)
    void api
      .events(projectId, queryFor(before))
      .then((chunk: EventsChunk) => {
        if (generation !== generationRef.current || request !== olderRequestRef.current) return
        updateEvents((previous) => mergeEvents(previous, chunk.events, true))
        oldestRef.current = chunk.oldest
        fileEndRef.current = Math.max(fileEndRef.current, chunk.file_end)
        patchWindow({
          hasOlder: chunk.has_older,
          revealLimit: windowState.key === queryKey ? windowState.revealLimit + chunk.events.length : pageSize,
        })
      })
      .catch(() => undefined)
      .finally(() => {
        if (request !== olderRequestRef.current) return
        loadingOlderRef.current = false
        setLoadingOlderKey(null)
      })
  }, [enabled, hasOlder, pageSize, patchWindow, projectId, queryFor, queryKey, streamFrom, updateEvents, windowState.key, windowState.revealLimit])

  const selectSession = useCallback(
    (session: number | null) => {
      const next = session ?? sessionCountRef.current
      followLiveRef.current = session == null || next >= sessionCountRef.current
      displaySessionRef.current = next
      setSessionSelection({ key: baseKey, session })
    },
    [baseKey],
  )

  return {
    events,
    hasOlder,
    loadingOlder,
    revealLimit,
    loadOlder,
    atTopRef,
    session: displaySession,
    sessionCount,
    selectSession,
    aggregateActive: mode === 'aggregate',
    fallbackActive: !filtersEnabled,
    structured: events.some(hasLogMetadata),
  }
}
