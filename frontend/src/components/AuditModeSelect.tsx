import { useI18n } from '@/i18n'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { BountyScopeButton } from './BountyScopeDialog'
import { BountyFocusDialog } from './BountyFocusDialog'
import {
  getAuditModeOptions,
  cn,
  formatAuditMode,
  formatAuditModeHint,
  type AuditMode,
} from '@/lib/utils'
import type { CustomAuditMode } from '../api'

export function AuditModeSelect({
  value,
  customModeId,
  customModes = [],
  customModeName,
  onValueChange,
  onCustomModeIdChange,
  bountyFocus,
  onBountyFocusChange,
  showHint = true,
  disabled = false,
  className,
}: {
  value: string | null | undefined
  customModeId?: number | null
  customModes?: CustomAuditMode[]
  customModeName?: string | null
  onValueChange: (value: AuditMode) => void
  onCustomModeIdChange?: (id: number | null) => void
  bountyFocus?: string[]
  onBountyFocusChange?: (value: string[]) => void
  showHint?: boolean
  disabled?: boolean
  className?: string
}) {
  const { t } = useI18n()
  const mode: AuditMode =
    value === 'full' ? 'full' : value === 'custom' ? 'custom' : 'bounty'
  const selectedCustomId = customModeId != null ? String(customModeId) : ''

  return (
    <div className={cn('min-w-0', className)}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Select
          value={mode}
          disabled={disabled}
          onValueChange={(next) => {
            if (next === 'bounty' || next === 'full' || next === 'custom') {
              onValueChange(next)
              if (next === 'custom' && onCustomModeIdChange && customModes.length && customModeId == null) {
                onCustomModeIdChange(customModes[0].id)
              }
              if (next !== 'custom' && onCustomModeIdChange) {
                onCustomModeIdChange(null)
              }
            }
          }}
        >
          <SelectTrigger aria-label={t('comp.mode.audit')} className="w-auto min-w-28">
            <SelectValue>{formatAuditMode(mode, customModeName)}</SelectValue>
          </SelectTrigger>
          <SelectContent className="w-auto min-w-72 max-w-80" alignItemWithTrigger={false} align="start">
            {getAuditModeOptions().map((opt) => (
              <SelectItem key={opt.value} value={opt.value} className="items-start py-2">
                <span className="flex max-w-72 flex-col gap-0.5 whitespace-normal">
                  <span>{opt.label}</span>
                  <span className="text-xs font-normal whitespace-normal text-muted-foreground">{opt.short}</span>
                </span>
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {mode === 'custom' ? (
          <Select
            value={selectedCustomId}
            onValueChange={(next) => {
              const id = Number(next)
              if (!Number.isFinite(id)) return
              onCustomModeIdChange?.(id)
            }}
            disabled={disabled || !customModes.length}
          >
            <SelectTrigger aria-label={t('comp.audit.pickCustom')} className="w-auto min-w-36">
              <SelectValue placeholder={customModes.length ? t('comp.audit.pickCustom') : t('comp.audit.noCustom')}>
                {customModeName || undefined}
              </SelectValue>
            </SelectTrigger>
            <SelectContent className="w-auto min-w-56 max-w-80" alignItemWithTrigger={false} align="start">
              {customModes.map((m) => (
                <SelectItem key={m.id} value={String(m.id)}>
                  {m.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : (
          <BountyScopeButton />
        )}
        {mode === 'bounty' && bountyFocus && onBountyFocusChange && <BountyFocusDialog value={bountyFocus} onChange={onBountyFocusChange} />}
      </div>
      {showHint ? (
        <p className="mt-1.5 max-w-xl text-xs leading-relaxed text-muted-foreground">
          {formatAuditModeHint(mode, customModeName)}
          {mode === 'custom' && !disabled && customModeId == null && !customModes.length ? t('comp.audit.addCustom') : ''}
        </p>
      ) : null}
    </div>
  )
}
