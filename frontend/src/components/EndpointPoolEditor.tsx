import { useMemo, useState, type ReactNode } from 'react'
import {
  api,
  formatApiError,
  type LlmEndpointUsage,
  type LlmPoolEndpoint,
  type LlmProbeBody,
} from '../api'
import { endpointCooldownReason, endpointSkipLabel } from './LlmThreadUsageBar'
import { useI18n } from '@/i18n'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'

export type WireApi = 'chat' | 'responses' | 'anthropic'
export type EndpointWire = '' | WireApi

export type EndpointDraft = {
  id: string
  base_url: string
  api_key: string
  api_key_set: boolean
  model: string
  wire_api: EndpointWire
  context_window: string
  max_inflight: number
  weight: number
  disabled: boolean
}

export type EndpointUpdate = Partial<Omit<EndpointDraft, 'id' | 'api_key_set'>>

export const DEFAULT_CONTEXT_WINDOW_K = '300'

export function parseContextWindow(value: string): number {
  const parts = /^(\d*)(?:\.(\d{0,3}))?$/.exec(value)
  if (!parts) return NaN
  const [, whole, fraction = ''] = parts
  return Number(whole + fraction.padEnd(3, '0'))
}

export function formatContextWindow(tokens: number): string {
  const remainder = tokens % 1000
  const whole = (tokens - remainder) / 1000
  const fraction = String(remainder).padStart(3, '0').replace(/0+$/, '')
  return fraction ? `${whole}.${fraction}` : String(whole)
}

export function parseWireApi(value: string | undefined | null): WireApi {
  if (value === 'anthropic' || value === 'responses') return value
  return 'chat'
}

function parseEndpointWire(value: string | undefined | null): EndpointWire {
  if (value === 'anthropic' || value === 'responses' || value === 'chat') return value
  return ''
}

export function wireApiLabel(wire: WireApi): string {
  if (wire === 'anthropic') return 'Anthropic Messages'
  if (wire === 'responses') return 'OpenAI Responses'
  return 'OpenAI Chat Completions'
}

export function clampWeight(value: number | undefined | null): number {
  const n = Number(value)
  if (!Number.isFinite(n)) return 1
  if (n <= 0) return 0.01
  return Math.min(1, Math.round(n * 100) / 100)
}

export function emptyEndpoint(id: string, model = ''): EndpointDraft {
  return {
    id,
    base_url: '',
    api_key: '',
    api_key_set: false,
    model,
    wire_api: '',
    context_window: '',
    max_inflight: 6,
    weight: 1,
    disabled: false,
  }
}

export function draftFromApi(
  ep: Partial<LlmPoolEndpoint>,
  index: number,
  idPrefix = 'ep',
): EndpointDraft {
  return {
    id: ep.id || `${idPrefix}-${index + 1}`,
    base_url: ep.base_url || '',
    api_key: '',
    api_key_set: !!ep.api_key_set,
    model: ep.model || '',
    wire_api: parseEndpointWire(ep.wire_api),
    context_window: ep.context_window == null ? '' : formatContextWindow(ep.context_window),
    max_inflight: Math.max(1, ep.max_inflight || 6),
    weight: clampWeight(ep.weight),
    disabled: !!ep.disabled,
  }
}

type EndpointPoolEditorProps = {
  endpoints: EndpointDraft[]
  defaultModel: string
  wireApi: WireApi
  contextWindow: string
  usageById: Map<string, LlmEndpointUsage>
  onUpdate: (id: string, patch: EndpointUpdate) => void
  onAdd: () => void
  onRemove: (id: string) => void
  pool: 'default' | 'subagent'
  allowEmpty?: boolean
  onSingleModelDiscovered?: (model: string) => void
  title: string
  hint: string
  emptyMessage?: string
  headerActions?: ReactNode
  children?: ReactNode
}

export function EndpointPoolEditor({
  endpoints,
  defaultModel,
  wireApi,
  contextWindow,
  usageById,
  onUpdate,
  onAdd,
  onRemove,
  pool,
  allowEmpty = false,
  onSingleModelDiscovered,
  title,
  hint,
  emptyMessage,
  headerActions,
  children,
}: EndpointPoolEditorProps) {
  const { t } = useI18n()
  const [models, setModels] = useState<string[]>([])
  const [modelFilter, setModelFilter] = useState('')
  const [listing, setListing] = useState(false)
  const [testing, setTesting] = useState(false)
  const [probeOk, setProbeOk] = useState<boolean | null>(null)
  const [probeMsg, setProbeMsg] = useState('')
  const [probeEndpointId, setProbeEndpointId] = useState<string | null>(null)

  const filteredModels = useMemo(() => {
    const q = modelFilter.trim().toLowerCase()
    if (!q) return models
    return models.filter((m) => m.toLowerCase().includes(q))
  }, [models, modelFilter])

  const totalThreadLimit = endpoints.reduce(
    (sum, ep) => (ep.disabled ? sum : sum + Math.max(1, ep.max_inflight || 1)),
    0,
  )
  const enabledCount = endpoints.filter((ep) => !ep.disabled).length

  function probeBody(endpointId?: string): LlmProbeBody {
    const ep =
      (endpointId ? endpoints.find((e) => e.id === endpointId) : null) || endpoints[0]
    const body: LlmProbeBody = {
      pool,
      wire_api: ep?.wire_api || wireApi,
    }
    if (ep?.id) body.endpoint_id = ep.id
    if (ep?.base_url.trim()) body.base_url = ep.base_url.trim()
    if (ep?.api_key.trim()) body.api_key = ep.api_key.trim()
    const model = (ep?.model || defaultModel).trim()
    if (model) body.model = model
    return body
  }

  async function fetchModels(endpointId?: string) {
    setListing(true)
    setProbeOk(null)
    setProbeMsg('')
    setProbeEndpointId(endpointId || endpoints[0]?.id || null)
    try {
      const out = await api.listLlmModels(probeBody(endpointId))
      if (!out.ok) {
        setModels([])
        setProbeOk(false)
        setProbeMsg(out.error || t('settings.fetch.fail'))
        return
      }
      setModels(out.models)
      setModelFilter('')
      const targetId = endpointId || endpoints[0]?.id
      if (targetId && !endpoints.find((e) => e.id === targetId)?.model.trim() && out.models.length === 1) {
        onUpdate(targetId, { model: out.models[0] })
      }
      if (pool === 'default' && !defaultModel.trim() && out.models.length === 1) {
        onSingleModelDiscovered?.(out.models[0])
      }
      const latency = out.latency_ms != null ? ` · ${out.latency_ms}ms` : ''
      setProbeOk(true)
      setProbeMsg(t('settings.fetch.ok', { count: out.count, latency }))
    } catch (e) {
      setModels([])
      setProbeOk(false)
      setProbeMsg(formatApiError(e, t('settings.fetch.timeout')))
    } finally {
      setListing(false)
    }
  }

  async function testConn(endpointId?: string) {
    setTesting(true)
    setProbeOk(null)
    setProbeMsg('')
    setProbeEndpointId(endpointId || endpoints[0]?.id || null)
    try {
      const out = await api.testLlm(probeBody(endpointId))
      if (!out.ok) {
        setProbeOk(false)
        setProbeMsg(out.error || t('settings.conn.fail'))
        return
      }
      const extraParts: string[] = []
      if (out.latency_ms != null) extraParts.push(`${out.latency_ms}ms`)
      if (out.reply) extraParts.push(t('settings.conn.reply', { reply: out.reply }))
      const extra = extraParts.length ? ` · ${extraParts.join(' · ')}` : ''
      setProbeOk(true)
      setProbeMsg(t('settings.conn.ok', { model: out.model, extra }))
    } catch (e) {
      setProbeOk(false)
      setProbeMsg(formatApiError(e, t('settings.conn.timeout')))
    } finally {
      setTesting(false)
    }
  }

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <Label>{title}</Label>
        {headerActions}
      </div>
      <div className="text-xs text-slate-500">{hint}</div>
      {children}
      {endpoints.length === 0 && emptyMessage ? (
        <div className="rounded-lg border border-dashed border-foreground/15 bg-muted/10 p-3 text-xs text-slate-400">
          {emptyMessage}
        </div>
      ) : null}
      <div className="space-y-3">
        {endpoints.map((ep, index) => (
          <div
            key={ep.id}
            className={`space-y-2 rounded-lg border border-foreground/10 bg-muted/20 p-3${ep.disabled ? ' opacity-60' : ''}`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-muted-foreground">
                {t('settings.pool.endpoint', { n: index + 1 })}
                <span className="ml-1.5 tabular-nums opacity-70">{ep.id}</span>
                {ep.disabled ? <span className="ml-1.5 text-red-300">{t('llm.disabled')}</span> : null}
              </span>
              <div className="flex items-center gap-2">
                <Label className="flex items-center gap-1.5 text-xs font-normal text-muted-foreground">
                  <Checkbox
                    checked={ep.disabled}
                    disabled={!ep.disabled && enabledCount <= 1}
                    title={
                      !ep.disabled && enabledCount <= 1
                        ? t('settings.pool.disableKeepOne')
                        : t('settings.pool.disableHint')
                    }
                    onCheckedChange={(checked) =>
                      onUpdate(ep.id, { disabled: checked === true })
                    }
                  />
                  {t('settings.pool.disable')}
                </Label>
                {endpoints.length > 1 || allowEmpty ? (
                  <Button type="button" variant="ghost" size="sm" onClick={() => onRemove(ep.id)}>
                    {t('common.delete')}
                  </Button>
                ) : null}
              </div>
            </div>
            <EndpointHealthLine health={usageById.get(ep.id)} />
            <div className="space-y-1">
              <Label className="text-xs font-normal text-muted-foreground">{t('settings.pool.wire')}</Label>
              <Select
                value={ep.wire_api || '__inherit__'}
                onValueChange={(value) => {
                  if (value === '__inherit__' || value == null) {
                    onUpdate(ep.id, { wire_api: '' })
                    return
                  }
                  if (value === 'chat' || value === 'responses' || value === 'anthropic') {
                    onUpdate(ep.id, { wire_api: value })
                  }
                }}
              >
                <SelectTrigger className="w-full">
                  <SelectValue>
                    {ep.wire_api
                      ? wireApiLabel(ep.wire_api)
                      : t('settings.wire.inherit', { label: wireApiLabel(wireApi) })}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__inherit__">{t('settings.wire.inherit', { label: wireApiLabel(wireApi) })}</SelectItem>
                  <SelectItem value="chat">OpenAI Chat Completions</SelectItem>
                  <SelectItem value="responses">OpenAI Responses</SelectItem>
                  <SelectItem value="anthropic">Anthropic Messages</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <Input
              value={ep.base_url}
              onChange={(e) => onUpdate(ep.id, { base_url: e.target.value })}
              placeholder={
                (ep.wire_api || wireApi) === 'anthropic'
                  ? 'https://api.anthropic.com/v1'
                  : 'https://api.openai.com/v1'
              }
            />
            <div className="grid gap-2 sm:grid-cols-[1fr_minmax(8rem,1fr)_6.5rem_5.5rem]">
              <Input
                type="password"
                className="self-end"
                value={ep.api_key}
                onChange={(e) => onUpdate(ep.id, { api_key: e.target.value })}
                placeholder={ep.api_key_set ? t('settings.pool.keySet') : 'sk-...'}
              />
              <Input
                className="self-end"
                value={ep.model}
                onChange={(e) => onUpdate(ep.id, { model: e.target.value })}
                placeholder={defaultModel.trim() || t('settings.pool.modelName')}
                title={t('settings.pool.modelTitle')}
              />
              <div className="space-y-1">
                <Label className="text-xs font-normal text-muted-foreground">
                  {t('settings.pool.inflightPlaceholder')}
                </Label>
                <Input
                  type="number"
                  min={1}
                  value={ep.max_inflight}
                  onChange={(e) =>
                    onUpdate(ep.id, {
                      max_inflight: Math.max(1, Number(e.target.value) || 1),
                    })
                  }
                  title={t('settings.pool.inflightTitle')}
                  placeholder={t('settings.pool.inflightPlaceholder')}
                />
              </div>
              <div className="space-y-1">
                <Label className="text-xs font-normal text-muted-foreground">
                  {t('settings.pool.weightPlaceholder')}
                </Label>
                <Input
                  type="number"
                  min={0.01}
                  max={1}
                  step={0.1}
                  value={ep.weight}
                  onChange={(e) =>
                    onUpdate(ep.id, { weight: clampWeight(Number(e.target.value)) })
                  }
                  title={t('settings.pool.weightTitle')}
                  placeholder={t('settings.pool.weightPlaceholder')}
                />
              </div>
            </div>
            <div className="max-w-xs space-y-1">
              <Label htmlFor={`endpoint-context-window-${pool}-${ep.id}`} className="text-xs font-normal text-muted-foreground">
                {t('settings.contextWindow.override')}
              </Label>
              <div className="flex items-center gap-2">
                <Input
                  id={`endpoint-context-window-${pool}-${ep.id}`}
                  type="number"
                  min={0.001}
                  step={0.001}
                  value={ep.context_window}
                  placeholder={contextWindow || DEFAULT_CONTEXT_WINDOW_K}
                  aria-describedby={`endpoint-context-window-unit-${pool}-${ep.id} endpoint-context-window-hint-${pool}-${ep.id}`}
                  onChange={(e) => onUpdate(ep.id, { context_window: e.target.value })}
                />
                <span id={`endpoint-context-window-unit-${pool}-${ep.id}`} className="text-sm text-muted-foreground">K</span>
              </div>
              <div id={`endpoint-context-window-hint-${pool}-${ep.id}`} className="text-xs text-muted-foreground">
                {t('settings.contextWindow.inherit')}
              </div>
            </div>
            {models.length > 0 && probeEndpointId === ep.id ? (
              <>
                {models.length > 20 ? (
                  <Input
                    value={modelFilter}
                    onChange={(e) => setModelFilter(e.target.value)}
                    placeholder={t('settings.pool.filterModels', { n: models.length })}
                  />
                ) : null}
                <Select
                  value={models.includes(ep.model) ? ep.model : '__none__'}
                  onValueChange={(value) => {
                    if (value == null || value === '__none__') return
                    onUpdate(ep.id, { model: value })
                  }}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue>
                      {models.includes(ep.model)
                        ? ep.model
                        : t('settings.pool.selectFromList', {
                            filtered: filteredModels.length,
                            total: models.length,
                          })}
                    </SelectValue>
                  </SelectTrigger>
                  <SelectContent alignItemWithTrigger={false} align="start" className="max-h-72 w-(--anchor-width)">
                    <SelectItem value="__none__">
                      {t('settings.pool.selectFromList', {
                        filtered: filteredModels.length,
                        total: models.length,
                      })}
                    </SelectItem>
                    {filteredModels.map((m) => (
                      <SelectItem key={m} value={m}>
                        {m}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </>
            ) : null}
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={listing || testing}
                onClick={() => void fetchModels(ep.id)}
              >
                {listing && probeEndpointId === ep.id ? t('settings.pool.listing') : t('settings.pool.fetchModels')}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={listing || testing}
                onClick={() => void testConn(ep.id)}
              >
                {testing && probeEndpointId === ep.id ? t('settings.pool.testing') : t('settings.pool.testConn')}
              </Button>
              <span className="text-xs text-slate-500">
                {ep.model.trim() || defaultModel.trim() || t('settings.pool.noModel')} ·{' '}
                {t('settings.pool.concurrency', { n: ep.max_inflight })}
                {' · '}
                {t('settings.pool.weightValue', { n: ep.weight })}
                {ep.disabled ? t('settings.pool.notAllocated') : ''}
              </span>
            </div>
            {probeMsg && probeEndpointId === ep.id ? (
              <div role="status" className="flex items-start gap-2 text-sm">
                {probeOk != null ? (
                  <Badge variant={probeOk ? 'success' : 'destructive'}>
                    {probeOk ? t('common.success') : t('common.fail')}
                  </Badge>
                ) : null}
                <span className={probeOk === false ? 'text-red-300' : 'text-slate-300'}>
                  {probeMsg}
                </span>
              </div>
            ) : null}
          </div>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" variant="outline" onClick={onAdd}>
          {t('settings.pool.addUrl')}
        </Button>
        <span className="text-xs text-slate-400">{t('settings.pool.totalLimit', { n: totalThreadLimit })}</span>
      </div>
    </div>
  )
}

function EndpointHealthLine({ health }: { health: LlmEndpointUsage | undefined }) {
  if (!health) return null
  const skip = endpointSkipLabel(health)
  const reason = skip ? endpointCooldownReason(health) : ''
  if (!skip) return null
  return (
    <div className="text-xs break-all">
      <span className={health.disabled ? 'text-red-300' : 'text-amber-200'}>{skip}</span>
      {reason ? <span className="mt-0.5 block whitespace-pre-wrap text-slate-400">{reason}</span> : null}
    </div>
  )
}
