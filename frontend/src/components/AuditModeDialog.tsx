import type { ReactNode } from 'react'
import { AuditModeSelect } from './AuditModeSelect'
import { VulnCategorySelect } from './VulnCategorySelect'
import type { CustomAuditMode } from '../api'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { useI18n } from '@/i18n'
import { t } from '@/i18n/t'
import { cn, formatAuditMode, formatVulnCategories, type AuditMode, type VulnCategory } from '@/lib/utils'

type ModeProps = {
  value: string | null | undefined
  customModeId?: number | null
  customModes?: CustomAuditMode[]
  customModeName?: string | null
  onValueChange: (value: AuditMode) => void
  onCustomModeIdChange?: (id: number | null) => void
  bountyFocus?: string[]
  onBountyFocusChange?: (value: string[]) => void
}

type CategoryProps = {
  vulnCategories: readonly string[] | null | undefined
  onVulnCategoriesChange: (next: VulnCategory[]) => void
}

/** 「模式选择」弹窗：审计模式 + 勾选要挖的漏洞类别。 */
export function AuditModeDialog({
  open,
  onOpenChange,
  vulnCategories,
  onVulnCategoriesChange,
  disabled = false,
  guide,
  ...mode
}: ModeProps &
  CategoryProps & {
    open: boolean
    onOpenChange: (open: boolean) => void
    disabled?: boolean
    guide?: ReactNode
  }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className={cn('max-h-[90dvh] max-w-xl', guide ? 'flex flex-col overflow-hidden' : 'overflow-y-auto')}
        showCloseButton={!disabled && !guide}
      >
        <DialogHeader>
          <DialogTitle>{t('comp.mode.title')}</DialogTitle>
          <DialogDescription>{t('comp.mode.body')}</DialogDescription>
        </DialogHeader>
        <div
          className={cn(guide && 'min-h-0 overflow-y-auto rounded-lg p-2 ring-2 ring-amber-400')}
        >
          <div className="space-y-5" inert={Boolean(guide)}>
            <div className="space-y-2">
              <p className="text-sm font-medium">{t('comp.mode.audit')}</p>
              <AuditModeSelect {...mode} />
            </div>
            <VulnCategorySelect
              value={vulnCategories}
              onChange={onVulnCategoriesChange}
              disabled={disabled}
            />
          </div>
        </div>
        {guide ? (
          <div className="flex min-h-0 max-h-[40dvh] shrink-0 flex-col rounded-lg border border-amber-400/70">{guide}</div>
        ) : (
          <DialogFooter>
            <DialogClose render={<Button type="button" disabled={disabled} />}>{t('common.done')}</DialogClose>
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  )
}

export function AuditModeDialogButton({
  onClick,
  auditMode,
  customModeName,
  vulnCategories,
  disabled = false,
}: {
  onClick: () => void
  auditMode: string | null | undefined
  customModeName?: string | null
  vulnCategories: readonly string[] | null | undefined
  disabled?: boolean
}) {
  return (
    <div className="space-y-2">
      <Button
        type="button"
        variant="outline"
        disabled={disabled}
        className="w-full justify-start"
        onClick={onClick}
      >
        {t('comp.mode.title')}
        <span className="ml-auto text-xs font-normal text-muted-foreground">
          {formatAuditMode(auditMode, customModeName)} · {formatVulnCategories(vulnCategories)}
        </span>
      </Button>
      <p className="text-xs leading-relaxed text-muted-foreground">{t('comp.mode.summary')}</p>
    </div>
  )
}
