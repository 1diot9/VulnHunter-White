import { useEffect, useState } from 'react'
import { Link, Outlet, useLocation } from 'react-router-dom'
import {
  BotIcon,
  BoxIcon,
  ClipboardCheckIcon,
  CompassIcon,
  FolderKanbanIcon,
  PanelLeftIcon,
  SettingsIcon,
  ShieldAlertIcon,
  WrenchIcon,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'
import LanguageSwitcher from '@/i18n/LanguageSwitcher'
import { api } from '../api'
import { startVisibilityPoll } from '../lib/visibilityPoll'
import { useAuth } from './AuthGate'
import { AppUpdateBanner } from './AppUpdatePanel'
import BrandLogo from './BrandLogo'
import RepoGithubLink from './RepoGithubLink'
import AppFooter from './AppFooter'

export default function AppLayout() {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const [consentCount, setConsentCount] = useState(0)
  const [updateAvailable, setUpdateAvailable] = useState(false)
  const [updateMode, setUpdateMode] = useState('user')
  const [updateVersion, setUpdateVersion] = useState('')
  const [updateSha, setUpdateSha] = useState('')
  const showUpdateNag = updateAvailable && updateMode === 'user'
  const { required, lock } = useAuth()
  const { t } = useI18n()
  const { pathname } = useLocation()
  const frame = pathname === '/settings'
    ? 'mx-auto w-full max-w-[1720px] px-4 lg:px-6'
    : 'mx-auto w-full max-w-7xl px-4'
  const links = [
    { to: '/', label: t('nav.projects'), icon: FolderKanbanIcon },
    { to: '/discover', label: t('nav.discover'), icon: CompassIcon },
    { to: '/vulns', label: t('nav.vulns'), icon: ShieldAlertIcon },
    { to: '/verifier-consent', label: t('nav.consent'), icon: ClipboardCheckIcon },
    { to: '/containers', label: t('nav.containers'), icon: BoxIcon },
    { to: '/agents', label: t('nav.agents'), icon: BotIcon },
    { to: '/tools', label: t('nav.tools'), icon: WrenchIcon },
    { to: '/settings', label: t('nav.settings'), icon: SettingsIcon },
  ]
  const currentSection = links.find(({ to }) => pathname === to || pathname.startsWith(`${to}/`)) ?? links[0]
  const sidebarLabel = sidebarCollapsed ? 'sr-only' : 'sr-only md:not-sr-only'
  const toggleLabel = t(sidebarCollapsed ? 'nav.expandSidebar' : 'nav.collapseSidebar')
  const toggleSidebar = () => setSidebarCollapsed((collapsed) => !collapsed)

  useEffect(
    () =>
      startVisibilityPoll(() => {
        return api
          .verifierConsentCount()
          .then((r) => setConsentCount(Number(r.count) || 0))
          .catch(() => {})
      }, 10000),
    [],
  )

  useEffect(
    () =>
      startVisibilityPoll(() => {
        return api
          .getAppUpdate()
          .then((s) => {
            setUpdateAvailable(!!s.update_available)
            setUpdateMode((s.update_mode || 'user').trim().toLowerCase() || 'user')
            setUpdateVersion(s.remote_version || '')
            setUpdateSha(s.remote_sha_short || '')
          })
          .catch(() => {})
      }, 20000),
    [],
  )

  return (
    <div className={cn(
      'grid min-h-dvh grid-cols-[3.5rem_minmax(0,1fr)] bg-background text-foreground',
      sidebarCollapsed ? 'md:grid-cols-[4rem_minmax(0,1fr)]' : 'md:grid-cols-[14rem_minmax(0,1fr)]',
    )}>
      <aside className="sticky top-0 flex h-dvh min-w-0 flex-col border-r border-border bg-sidebar/65">
        <div className="mx-2 flex h-16 shrink-0 items-center border-b border-border md:mx-3">
          <Link
            to="/"
            className={cn(
              'flex h-10 w-full items-center justify-center rounded-md text-sm font-semibold tracking-tight',
              !sidebarCollapsed && 'md:justify-start md:px-1.5',
            )}
          >
            <BrandLogo labelClassName={sidebarLabel} />
          </Link>
        </div>
        <nav id="app-navigation" aria-label={t('nav.primary')} className="min-h-0 space-y-1 overflow-y-auto px-2 py-3 md:px-3">
          {links.map(({ to, label, icon: Icon }) => {
            const active = currentSection.to === to
            const badge = to === '/verifier-consent' && consentCount > 0
              ? (consentCount > 99 ? '99+' : consentCount)
              : to === '/settings' && showUpdateNag ? t('nav.updateBadge') : null
            return (
              <Link
                key={to}
                to={to}
                title={label}
                aria-current={active ? 'page' : undefined}
                className={cn(
                  'relative flex min-h-10 items-center justify-center gap-2.5 rounded-md text-sm text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground',
                  !sidebarCollapsed && 'md:justify-start md:px-3',
                  active && 'bg-blue-400/15 font-medium text-blue-100 before:absolute before:left-0 before:h-5 before:w-0.5 before:rounded-full before:bg-blue-300 hover:bg-blue-400/20',
                )}
              >
                <Icon className="size-4 shrink-0" aria-hidden="true" />
                <span className={sidebarLabel}>{label}</span>
                {badge !== null && (
                  <span className={cn(
                    'absolute top-0.5 right-0.5 rounded-full bg-amber-950 px-1 text-[10px] leading-4 font-medium text-amber-200',
                    !sidebarCollapsed && 'md:static md:ml-auto md:px-1.5',
                  )}>
                    {badge}
                  </span>
                )}
              </Link>
            )
          })}
        </nav>
        <div className="mt-auto hidden shrink-0 px-3 pb-3 md:block">
          <div className="border-t border-border pt-2">
            <Button
              type="button"
              variant="ghost"
              className={cn('w-full text-muted-foreground', !sidebarCollapsed && 'justify-start px-3')}
              onClick={toggleSidebar}
              aria-expanded={!sidebarCollapsed}
              aria-controls="app-navigation"
              title={toggleLabel}
            >
              <PanelLeftIcon aria-hidden="true" />
              <span className={sidebarLabel}>{toggleLabel}</span>
            </Button>
          </div>
        </div>
      </aside>
      <div className="flex min-w-0 flex-col">
        <header className="sticky top-0 z-40 flex min-h-16 shrink-0 items-center gap-2 border-b border-border bg-background/95 px-3 backdrop-blur md:gap-3 md:px-6">
          <Button
            type="button"
            variant="outline"
            size="icon-sm"
            className="hidden shrink-0 md:inline-flex"
            onClick={toggleSidebar}
            aria-label={toggleLabel}
            aria-expanded={!sidebarCollapsed}
            aria-controls="app-navigation"
            title={toggleLabel}
          >
            <PanelLeftIcon aria-hidden="true" />
          </Button>
          <span className="min-w-0 truncate text-sm font-medium" title={currentSection.label}>{currentSection.label}</span>
          <div className="ml-auto flex shrink-0 items-center gap-1 md:gap-2">
            <LanguageSwitcher />
            <RepoGithubLink className="border border-border" />
            {required ? (
              <Button type="button" variant="ghost" size="sm" onClick={lock}>
                {t('nav.logout')}
              </Button>
            ) : null}
          </div>
        </header>
        <AppUpdateBanner available={showUpdateNag} version={updateVersion} sha={updateSha} />
        <main className={cn(frame, 'min-w-0 flex-1 py-6')}>
          <Outlet />
        </main>
        <AppFooter />
      </div>
    </div>
  )
}
