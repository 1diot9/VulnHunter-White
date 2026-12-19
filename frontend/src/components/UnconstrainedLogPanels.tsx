import { useEffect, useState, type MutableRefObject } from 'react'
import type { LogEvent } from '../api'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'
import LiveLogPanel from './LiveLogPanel'

type LogWindowView = {
  events: LogEvent[]
  hasOlder: boolean
  loadingOlder: boolean
  revealLimit: number
  loadOlder: () => void
  atTopRef: MutableRefObject<boolean>
  session: number
  sessionCount: number
  selectSession: (session: number | null) => void
}

type UnconstrainedLogPanelsProps = {
  plan: LogWindowView
  mining: LogWindowView
  phaseFilter: string
  phaseRunning: boolean | null
  miningRunning: boolean
  legacyFallback: boolean
}

export function UnconstrainedLogPanels({
  plan,
  mining,
  phaseFilter,
  phaseRunning,
  miningRunning,
  legacyFallback,
}: UnconstrainedLogPanelsProps) {
  const { t } = useI18n()
  const [view, setView] = useState<'plan' | 'audit'>(legacyFallback ? 'audit' : 'plan')

  useEffect(() => {
    if (legacyFallback) setView('audit')
  }, [legacyFallback])

  return (
    <div className="space-y-3">
      <div className="vh-log-filter-bar" role="tablist" aria-label={t('flow.log.filter.label')}>
        <Button
          type="button"
          size="sm"
          variant={view === 'plan' ? 'secondary' : 'ghost'}
          role="tab"
          aria-selected={view === 'plan'}
          onClick={() => setView('plan')}
        >
          {t('flow.log.filter.plan')}
        </Button>
        <Button
          type="button"
          size="sm"
          variant={view === 'audit' ? 'secondary' : 'ghost'}
          role="tab"
          aria-selected={view === 'audit'}
          onClick={() => setView('audit')}
        >
          {t('flow.log.filter.audit')}
        </Button>
      </div>
      {view === 'plan' ? (
        <section className="vh-round-section p-2" aria-label={t('flow.log.planPanelTitle')}>
          <LiveLogPanel
            title={t('flow.log.planPanelTitle')}
            events={plan.events}
            minHeight={360}
            autoScroll
            phaseFilter={phaseFilter}
            hasOlder={plan.hasOlder}
            loadingOlder={plan.loadingOlder}
            revealLimit={plan.revealLimit}
            onLoadOlder={plan.loadOlder}
            atTopRef={plan.atTopRef}
            showSessionPager={false}
            showSessionMarkers
            emptyText={legacyFallback ? t('flow.log.legacyInMining') : undefined}
          />
        </section>
      ) : (
        <section className="vh-round-section p-2" aria-label={t('flow.log.auditPanelTitle')}>
          <LiveLogPanel
            title={t('flow.log.auditPanelTitle')}
            events={mining.events}
            minHeight={360}
            autoScroll
            phaseFilter={phaseFilter}
            hasOlder={mining.hasOlder}
            loadingOlder={mining.loadingOlder}
            revealLimit={mining.revealLimit}
            onLoadOlder={mining.loadOlder}
            atTopRef={mining.atTopRef}
            session={mining.session}
            sessionCount={mining.sessionCount}
            onSessionChange={mining.selectSession}
            phaseRunning={miningRunning ? phaseRunning : false}
          />
        </section>
      )}
    </div>
  )
}
