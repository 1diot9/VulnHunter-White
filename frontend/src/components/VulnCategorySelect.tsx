import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'
import { getVulnCategoryOptions, normalizeRequiredVulnCategories, type VulnCategory } from '@/lib/utils'

/** 前台漏洞固定勾选；后台漏洞可按需追加。 */
export function VulnCategorySelect({
  value,
  onChange,
  disabled = false,
  hintAfterOptions = false,
}: {
  value: readonly string[] | null | undefined
  onChange: (next: VulnCategory[]) => void
  disabled?: boolean
  hintAfterOptions?: boolean
}) {
  const { t } = useI18n()
  const selected = normalizeRequiredVulnCategories(value)
  const hint = (
    <p className="text-xs leading-relaxed text-muted-foreground">
      {t('vulnCat.lead', { note: t('vulnCat.note') })}
    </p>
  )

  return (
    <fieldset className="min-w-0 space-y-2">
      <legend className="mb-2 text-sm font-medium">{t('vulnCat.title')}</legend>
      {!hintAfterOptions && hint}
      {getVulnCategoryOptions().map((opt) => {
        const checked = selected.includes(opt.value)
        return (
          <Label
            key={opt.value}
            className={cn('items-start font-normal', disabled && 'opacity-60')}
          >
            <Checkbox
              className="mt-0.5"
              checked={checked}
              disabled={disabled || opt.value === 'frontend' || (checked && selected.length === 1)}
              onCheckedChange={(next) => {
                if (disabled || opt.value === 'frontend') return
                if (next) onChange(normalizeRequiredVulnCategories([...selected, opt.value]))
                else if (selected.length > 1) onChange(selected.filter((item) => item !== opt.value))
              }}
            />
            <span className="min-w-0">
              <span className="font-medium">{opt.label}</span>
              <span className="mt-0.5 block text-xs font-normal leading-relaxed text-muted-foreground">
                {opt.hint}
              </span>
            </span>
          </Label>
        )
      })}
      {hintAfterOptions && hint}
    </fieldset>
  )
}
