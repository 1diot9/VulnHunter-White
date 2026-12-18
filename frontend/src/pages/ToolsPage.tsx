import { useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Loader2Icon, SearchIcon } from 'lucide-react'
import { api, formatApiError, type CatalogTool } from '../api'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { useI18n } from '@/i18n'

const GROUP_ORDER = ['通用', '侦察', '挖掘', '审核', '验证', '攻击链', '代码库', '其他']

type ParamRow = {
  name: string
  type: string
  required: boolean
  description: string
}

function paramRows(tool: CatalogTool): ParamRow[] {
  const props = tool.parameters?.properties ?? {}
  const required = new Set(tool.parameters?.required ?? [])
  return Object.entries(props).map(([name, spec]) => ({
    name,
    type: spec?.type || '',
    required: required.has(name),
    description: spec?.description || '',
  }))
}

export default function ToolsPage() {
  const { t } = useI18n()
  const [params, setParams] = useSearchParams()
  const selected = params.get('tool')
  const [tools, setTools] = useState<CatalogTool[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [query, setQuery] = useState('')

  useEffect(() => {
    api
      .listTools()
      .then((rows) => {
        setTools(rows)
        setError('')
      })
      .catch((err) => setError(formatApiError(err, t('tools.loadFail'))))
      .finally(() => setLoading(false))
  }, [t])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return tools
    return tools.filter(
      (tool) =>
        tool.name.toLowerCase().includes(q) ||
        tool.description.toLowerCase().includes(q) ||
        tool.roles.some((role) => role.toLowerCase().includes(q)),
    )
  }, [query, tools])

  const groups = useMemo(() => {
    const buckets = new Map<string, CatalogTool[]>()
    for (const tool of filtered) {
      const list = buckets.get(tool.group) ?? []
      list.push(tool)
      buckets.set(tool.group, list)
    }
    const known = GROUP_ORDER.filter((group) => buckets.has(group))
    const extra = [...buckets.keys()].filter((group) => !GROUP_ORDER.includes(group))
    return [...known, ...extra].map((group) => ({ group, items: buckets.get(group) ?? [] }))
  }, [filtered])

  const current = tools.find((tool) => tool.name === selected) ?? null
  const rows = current ? paramRows(current) : []

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{t('nav.tools')}</h1>
          <p className="mt-1 text-sm text-muted-foreground">{t('tools.subtitle')}</p>
        </div>
        <div className="relative w-64">
          <SearchIcon className="absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="h-8 pl-8 text-sm"
            placeholder={t('tools.search')}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            aria-label={t('tools.search')}
          />
        </div>
      </div>
      {error ? <p className="text-sm text-destructive">{error}</p> : null}
      {loading ? (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2Icon className="size-4 animate-spin" />
          {t('tools.loading')}
        </div>
      ) : tools.length === 0 ? (
        <p className="py-8 text-center text-sm text-muted-foreground">{t('tools.empty')}</p>
      ) : filtered.length === 0 ? (
        <p className="py-8 text-center text-sm text-muted-foreground">{t('tools.noMatch')}</p>
      ) : (
        groups.map(({ group, items }) => (
          <section key={group} className="flex flex-col gap-3">
            <h2 className="text-sm font-medium text-muted-foreground">
              {group}
              <span className="ml-2 font-normal">{items.length}</span>
            </h2>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {items.map((tool) => (
                <button
                  key={tool.name}
                  type="button"
                  onClick={() => setParams({ tool: tool.name })}
                  className="rounded-xl text-left ring-1 ring-foreground/10 transition-colors hover:bg-muted/40"
                >
                  <Card className="h-full border-0 bg-transparent shadow-none ring-0">
                    <CardHeader>
                      <CardTitle className="flex flex-wrap items-center gap-2 font-mono text-sm">
                        {tool.name}
                        {tool.parallel_safe ? (
                          <Badge variant="outline">{t('tools.parallel')}</Badge>
                        ) : null}
                      </CardTitle>
                      <CardDescription className="line-clamp-2 min-h-10">{tool.description}</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <div className="flex flex-wrap gap-1">
                        {tool.roles.length === 0 ? (
                          <span className="text-[11px] text-muted-foreground">{t('tools.noRoles')}</span>
                        ) : (
                          tool.roles.slice(0, 4).map((role) => (
                            <Badge key={role} variant="outline" className="font-mono">
                              {role}
                            </Badge>
                          ))
                        )}
                        {tool.roles.length > 4 ? (
                          <Badge variant="secondary">+{tool.roles.length - 4}</Badge>
                        ) : null}
                      </div>
                    </CardContent>
                  </Card>
                </button>
              ))}
            </div>
          </section>
        ))
      )}

      <Dialog open={!!selected} onOpenChange={(open) => !open && setParams({})}>
        <DialogContent className="flex max-h-[85vh] max-w-4xl flex-col gap-4 overflow-hidden">
          {current ? (
            <>
              <DialogHeader>
                <DialogTitle className="pr-8 font-mono">{current.name}</DialogTitle>
                <DialogDescription>{current.group}</DialogDescription>
              </DialogHeader>
              <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto pr-1">
                <div className="grid gap-1.5">
                  <p className="text-xs text-muted-foreground">{t('tools.description')}</p>
                  <p className="text-sm whitespace-pre-wrap">{current.description}</p>
                </div>
                <div className="grid gap-1.5">
                  <p className="text-xs text-muted-foreground">{t('tools.roles')}</p>
                  <div className="flex flex-wrap gap-1.5">
                    {current.roles.length === 0 ? (
                      <span className="text-xs text-muted-foreground">{t('tools.noRoles')}</span>
                    ) : (
                      current.roles.map((role) => (
                        <Link key={role} to={`/agents?agent=${encodeURIComponent(role)}`}>
                          <Badge variant="outline" className="font-mono">
                            {role}
                          </Badge>
                        </Link>
                      ))
                    )}
                  </div>
                </div>
                <div className="grid gap-2">
                  <p className="text-xs text-muted-foreground">{t('tools.params')}</p>
                  {rows.length === 0 ? (
                    <p className="text-xs text-muted-foreground">{t('tools.noParams')}</p>
                  ) : (
                    rows.map((row) => (
                      <div key={row.name} className="grid gap-1 rounded-md border p-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-sm">{row.name}</span>
                          {row.type ? <Badge variant="secondary">{row.type}</Badge> : null}
                          {row.required ? <Badge variant="outline">{t('tools.required')}</Badge> : null}
                        </div>
                        {row.description ? (
                          <p className="text-xs text-muted-foreground">{row.description}</p>
                        ) : null}
                      </div>
                    ))
                  )}
                </div>
              </div>
            </>
          ) : (
            <p className="py-8 text-sm text-muted-foreground">{t('tools.empty')}</p>
          )}
        </DialogContent>
      </Dialog>
    </div>
  )
}
