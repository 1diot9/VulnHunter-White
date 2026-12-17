import { useI18n } from '@/i18n'
import { cn, formatCacheRate, formatTokens, formatUsd } from '@/lib/utils'

export function SpendUsage({
  spendUsd,
  capUsd = 0,
  tokensInput = 0,
  tokensOutput = 0,
  tokensCached = 0,
  className,
}: {
  spendUsd?: number | null
  capUsd?: number | null
  tokensInput?: number | null
  tokensOutput?: number | null
  tokensCached?: number | null
  className?: string
}) {
  const { t } = useI18n()
  const spent = formatUsd(spendUsd)
  const cap = Number(capUsd || 0)
  const money = cap > 0 ? t('spend.mainCap', { spent, cap: formatUsd(cap) }) : spent
  const tokens = t('tokens.usage', {
    input: formatTokens(tokensInput),
    output: formatTokens(tokensOutput),
    cache: formatCacheRate(tokensCached, tokensInput),
  })
  return (
    <span className={cn('inline-flex min-w-0 flex-col leading-tight', className)}>
      <span className="text-xs text-foreground">{money}</span>
      <span className="text-[10px] text-muted-foreground">{tokens}</span>
    </span>
  )
}
