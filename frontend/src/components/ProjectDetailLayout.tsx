import type { ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

export function ProjectDetailLayout({ navigation, children }: { navigation: ReactNode; children: ReactNode }) {
  return (
    <div className="grid min-w-0 items-start gap-4 lg:grid-cols-[11.5rem_minmax(0,1fr)]">
      {navigation}
      <div className="min-w-0 space-y-4">{children}</div>
    </div>
  )
}

export function ProjectDetailNav({ label, children }: { label: string; children: ReactNode }) {
  return (
    <nav
      aria-label={label}
      className="max-h-48 min-w-0 space-y-1 overflow-y-auto rounded-xl border border-border bg-card p-2 lg:sticky lg:top-20 lg:max-h-[calc(100dvh-6rem)]"
    >
      <div className="px-2 py-1 text-xs font-medium text-muted-foreground">{label}</div>
      {children}
    </nav>
  )
}

export function ProjectDetailNavItem({
  active,
  nested,
  onClick,
  children,
}: { active: boolean; nested?: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <Button
      type="button"
      variant="ghost"
      size="sm"
      aria-current={active ? 'location' : undefined}
      onClick={onClick}
      className={cn(
        'h-auto min-h-7 w-full justify-start whitespace-normal py-1.5 text-left',
        nested && 'pl-5 text-xs',
        active && 'border-sky-400/30 bg-sky-500/15 text-sky-200',
      )}
    >
      {children}
    </Button>
  )
}
