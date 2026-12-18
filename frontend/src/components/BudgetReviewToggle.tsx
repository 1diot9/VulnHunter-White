import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { useI18n } from '@/i18n'

export function BudgetReviewToggle({
  enabled,
  onEnabledChange,
  disabled = false,
}: {
  enabled: boolean
  onEnabledChange: (enabled: boolean) => void
  disabled?: boolean
}) {
  const { t } = useI18n()
  return (
    <Label className="items-start font-normal">
      <Checkbox
        className="mt-0.5"
        checked={enabled}
        disabled={disabled}
        onCheckedChange={(checked) => onEnabledChange(checked === true)}
      />
      <span className="min-w-0">
        <span className="font-medium">{t('comp.spend.continueReview')}</span>
        <span className="mt-0.5 block text-xs font-normal leading-relaxed text-muted-foreground">
          {t('comp.spend.continueReviewHint')}
        </span>
      </span>
    </Label>
  )
}
