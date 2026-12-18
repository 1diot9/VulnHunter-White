import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { BotIcon, Loader2Icon } from 'lucide-react'
import { api, formatApiError, type CatalogAgent, type CatalogAgentDetail } from '../api'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Textarea } from '@/components/ui/textarea'
import { useI18n } from '@/i18n'

const GROUP_ORDER = ['侦察', '挖掘', '审核', '验证', '攻击链', '代码库', '其他']

export default function AgentsPage() {
  const { t } = useI18n()
  const [params, setParams] = useSearchParams()
  const selected = params.get('agent')
  const [agents, setAgents] = useState<CatalogAgent[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [detail, setDetail] = useState<CatalogAgentDetail | null>(null)
  const [draft, setDraft] = useState('')
  const [detailError, setDetailError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState<'save' | 'reset' | ''>('')

  const load = useCallback(() => {
    setLoading(true)
    return api
      .listAgents()
      .then((rows) => {
        setAgents(rows)
        setError('')
      })
      .catch((err) => setError(formatApiError(err, t('agents.loadFail'))))
      .finally(() => setLoading(false))
  }, [t])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    if (!selected) {
      setDetail(null)
      setDraft('')
      setNotice('')
      setDetailError('')
      return
    }
    let cancelled = false
    setDetailError('')
    setNotice('')
    api
      .getAgent(selected)
      .then((row) => {
        if (cancelled) return
        setDetail(row)
        setDraft(row.prompt)
      })
      .catch((err) => {
        if (!cancelled) setDetailError(formatApiError(err, t('agents.loadFail')))
      })
    return () => {
      cancelled = true
    }
  }, [selected, t])

  const names = useMemo(() => {
    const map = new Map(agents.map((agent) => [agent.key, agent.name]))
    return map
  }, [agents])

  const groups = useMemo(() => {
    const buckets = new Map<string, CatalogAgent[]>()
    for (const agent of agents) {
      const list = buckets.get(agent.group) ?? []
      list.push(agent)
      buckets.set(agent.group, list)
    }
    const known = GROUP_ORDER.filter((group) => buckets.has(group))
    const extra = [...buckets.keys()].filter((group) => !GROUP_ORDER.includes(group))
    return [...known, ...extra].map((group) => ({ group, items: buckets.get(group) ?? [] }))
  }, [agents])

  function openAgent(key: string) {
    setParams({ agent: key })
  }

  function closeAgent() {
    setParams({})
  }

  async function save() {
    if (!detail || !draft.trim()) return
    setBusy('save')
    setDetailError('')
    setNotice('')
    try {
      const row = await api.saveAgentPrompt(detail.key, draft)
      setDetail(row)
      setDraft(row.prompt)
      setNotice(t('agents.saved'))
      await load()
    } catch (err) {
      setDetailError(formatApiError(err, t('agents.saveFail')))
    } finally {
      setBusy('')
    }
  }

  async function reset() {
    if (!detail) return
    setBusy('reset')
    setDetailError('')
    setNotice('')
    try {
      const row = await api.resetAgentPrompt(detail.key)
      setDetail(row)
      setDraft(row.prompt)
      setNotice(t('agents.resetDone'))
      await load()
    } catch (err) {
      setDetailError(formatApiError(err, t('agents.saveFail')))
    } finally {
      setBusy('')
    }
  }

  const sharedNames = (detail?.shared_with ?? [])
    .map((key) => names.get(key) || key)
    .join('、')

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Agent</h1>
        <p className="mt-1 text-sm text-muted-foreground">{t('agents.subtitle')}</p>
      </div>
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      {loading ? (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2Icon className="size-4 animate-spin" />
          {t('agents.loading')}
        </div>
      ) : agents.length === 0 ? (
        <p className="py-8 text-center text-sm text-muted-foreground">{t('agents.empty')}</p>
      ) : (
        groups.map(({ group, items }) => (
          <section key={group} className="flex flex-col gap-3">
            <h2 className="text-sm font-medium text-muted-foreground">{group}</h2>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {items.map((agent) => (
                <button
                  key={agent.key}
                  type="button"
                  onClick={() => openAgent(agent.key)}
                  className="rounded-xl text-left ring-1 ring-foreground/10 transition-colors hover:bg-muted/40"
                >
                  <Card className="h-full border-0 bg-transparent shadow-none ring-0">
                    <CardHeader>
                      <CardTitle className="flex flex-wrap items-center gap-2">
                        <BotIcon className="size-4 text-muted-foreground" />
                        {agent.name}
                        {agent.customized ? (
                          <Badge variant="warning">{t('agents.customized')}</Badge>
                        ) : null}
                      </CardTitle>
                      <CardDescription className="font-mono text-xs">{agent.key}</CardDescription>
                    </CardHeader>
                    <CardContent className="flex flex-col gap-3">
                      <p className="line-clamp-2 min-h-10 text-xs text-muted-foreground">
                        {agent.summary}
                      </p>
                      <div className="flex flex-wrap gap-1.5 text-[11px] text-muted-foreground">
                        <span className="rounded border px-1.5 py-0.5">{agent.llm_role}</span>
                        <span className="rounded border px-1.5 py-0.5">
                          {t('agents.toolCount', { n: agent.tools.length })}
                        </span>
                      </div>
                    </CardContent>
                  </Card>
                </button>
              ))}
            </div>
          </section>
        ))
      )}

      <Dialog open={!!selected} onOpenChange={(open) => !open && closeAgent()}>
        <DialogContent className="flex max-h-[85vh] max-w-4xl flex-col gap-4 overflow-hidden">
          {detail ? (
            <>
              <DialogHeader>
                <DialogTitle className="flex flex-wrap items-center gap-2 pr-8">
                  {detail.name}
                  <span className="font-mono text-xs font-normal text-muted-foreground">{detail.key}</span>
                  {detail.customized ? <Badge variant="warning">{t('agents.customized')}</Badge> : null}
                </DialogTitle>
                <DialogDescription>{detail.summary}</DialogDescription>
              </DialogHeader>
              <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto pr-1">
                <div className="flex flex-wrap gap-2 text-xs text-muted-foreground">
                  <span>
                    {t('agents.llm')}：{detail.llm_role}
                  </span>
                  <span>
                    {t('agents.promptFile')}：<span className="font-mono">{detail.prompt_file}</span>
                  </span>
                </div>
                {sharedNames ? (
                  <p className="text-xs text-amber-200">{t('agents.shared', { names: sharedNames })}</p>
                ) : null}
                <div className="grid gap-1.5">
                  <label className="text-xs text-muted-foreground" htmlFor="agent-prompt">
                    {t('agents.prompt')}
                  </label>
                  <Textarea
                    id="agent-prompt"
                    value={draft}
                    onChange={(event) => setDraft(event.target.value)}
                    className="min-h-64 font-mono text-xs"
                  />
                </div>
                <div className="grid gap-1.5">
                  <p className="text-xs text-muted-foreground">{t('agents.appendices')}</p>
                  {detail.appendices.length === 0 ? (
                    <p className="text-xs text-muted-foreground">{t('agents.noAppendices')}</p>
                  ) : (
                    <div className="flex flex-wrap gap-1.5">
                      {detail.appendices.map((name) => (
                        <Badge key={name} variant="outline">
                          {name}
                        </Badge>
                      ))}
                    </div>
                  )}
                </div>
                <div className="grid gap-1.5">
                  <p className="text-xs text-muted-foreground">{t('agents.tools')}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {detail.tools.map((name) => (
                      <Link key={name} to={`/tools?tool=${encodeURIComponent(name)}`}>
                        <Badge variant="secondary">{name}</Badge>
                      </Link>
                    ))}
                  </div>
                </div>
                {notice ? <p className="text-xs text-emerald-300">{notice}</p> : null}
                {detailError ? <p className="text-xs text-destructive">{detailError}</p> : null}
              </div>
              <div className="flex justify-end gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => void reset()}
                  disabled={!!busy || !detail.customized}
                >
                  {busy === 'reset' ? t('agents.resetting') : t('agents.reset')}
                </Button>
                <Button
                  type="button"
                  onClick={() => void save()}
                  disabled={!!busy || !draft.trim() || draft === detail.prompt}
                >
                  {busy === 'save' ? t('agents.saving') : t('agents.save')}
                </Button>
              </div>
            </>
          ) : (
            <div className="flex items-center gap-2 py-8 text-sm text-muted-foreground">
              {detailError ? (
                <span className="text-destructive">{detailError}</span>
              ) : (
                <>
                  <Loader2Icon className="size-4 animate-spin" />
                  {t('agents.loading')}
                </>
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>
    </div>
  )
}
