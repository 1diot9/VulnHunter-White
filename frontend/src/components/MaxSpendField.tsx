import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { useI18n } from '@/i18n'
import { t } from '@/i18n/t'
import { cn } from '@/lib/utils'

export function maxSpendHint(): string {
  return t('comp.spend.hint')
}

function spendPresets() {
  return [
    { label: t('comp.spend.unlimited'), value: '' },
    { label: t('comp.spend.p10'), value: '10' },
    { label: t('comp.spend.p50'), value: '50' },
    { label: t('comp.spend.p100'), value: '100' },
  ]
}

export function parseMaxSpendInput(raw: string): number {
  const text = raw.trim().replace(/,/g, '')
  if (!text) return 0
  const n = Number(text)
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(t('comp.spend.invalid'))
  }
  return n
}

export function formatMaxSpendInput(value: number | null | undefined): string {
  const n = Number(value || 0)
  if (n <= 0) return ''
  const rounded = Math.round(n * 100) / 100
  return Number.isInteger(rounded) ? String(rounded) : String(rounded)
}

export function MaxSpendField({
  value,
  onChange,
  disabled = false,
  className,
}: {
  value: string
  onChange: (value: string) => void
  disabled?: boolean
  className?: string
}) {
  const { t } = useI18n()
  return (
    <div className={cn('space-y-2', className)}>
      <Label htmlFor="max-llm-spend" className="font-medium">
        {t('comp.spend.label')}
      </Label>
      <p className="text-xs leading-relaxed text-muted-foreground">{maxSpendHint()}</p>
      <div className="relative">
        <span className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-sm text-muted-foreground">
          $
        </span>
        <Input
          id="max-llm-spend"
          type="number"
          min={0}
          step={0.01}
          inputMode="decimal"
          value={value}
          disabled={disabled}
          placeholder={t('comp.spend.placeholder')}
          className="pl-6"
          onChange={(e) => onChange(e.target.value)}
        />
      </div>
      <div className="flex flex-wrap gap-1.5">
        {spendPresets().map((p) => (
          <button
            key={p.value || 'unlimited'}
            type="button"
            disabled={disabled}
            className="rounded-md border border-input px-2 py-0.5 text-[11px] text-muted-foreground hover:bg-muted disabled:pointer-events-none disabled:opacity-50"
            onClick={() => onChange(p.value)}
          >
            {p.label}
          </button>
        ))}
      </div>
    </div>
  )
}