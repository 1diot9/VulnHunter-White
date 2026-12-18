import { useEffect, useRef } from 'react'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'

export type MiningPathValue = {
  heuristicEnabled: boolean
  heuristicLite: boolean
  fastEnabled: boolean
  bypassEnabled: boolean
  unconstrainedEnabled: boolean
}

export type MiningPathId = 'heuristic' | 'fast' | 'bypass' | 'unconstrained'

export type ReconOptionId = 'source_ext' | 'old_vulns' | 'mark'

export type ReconOptionValue = {
  sourceExtEnabled: boolean
  oldVulnEnabled: boolean
  markEnabled: boolean
}

type MiningGates = {
  markEnabled?: boolean
  oldVulnEnabled?: boolean
}

/** Toggle one mining path. Returns null when it would turn off the last path, or the recon gate is off. */
export function applyMiningPathToggle(
  current: MiningPathValue,
  id: MiningPathId,
  gates: MiningGates = {},
): MiningPathValue | null {
  const markOn = gates.markEnabled !== false
  const oldOn = gates.oldVulnEnabled !== false
  const on = {
    heuristic: current.heuristicEnabled,
    fast: current.fastEnabled,
    bypass: current.bypassEnabled,
    unconstrained: current.unconstrainedEnabled,
  }
  const nextOn = !on[id]
  if (nextOn && id === 'heuristic' && !markOn) return null
  if (nextOn && id === 'bypass' && !oldOn) return null
  if (!nextOn) {
    const others = (Object.keys(on) as MiningPathId[]).some((key) => key !== id && on[key])
    if (!others) return null
  }
  if (id === 'heuristic') {
    return {
      ...current,
      heuristicEnabled: nextOn,
      heuristicLite: nextOn ? current.heuristicLite : false,
    }
  }
  if (id === 'fast') return { ...current, fastEnabled: nextOn }
  if (id === 'bypass') return { ...current, bypassEnabled: nextOn }
  return { ...current, unconstrainedEnabled: nextOn }
}

/**
 * Toggle a recon sub-phase. Turning off file weighting also turns off heuristic mining;
 * turning off historical-vuln recon also turns off bypass. Returns null when that
 * would leave no mining path.
 */
export function applyReconToggle(
  recon: ReconOptionValue,
  mining: MiningPathValue,
  id: ReconOptionId,
): { recon: ReconOptionValue; mining: MiningPathValue } | null {
  if (id === 'source_ext') {
    return { recon: { ...recon, sourceExtEnabled: !recon.sourceExtEnabled }, mining }
  }
  if (id === 'old_vulns') {
    const next = !recon.oldVulnEnabled
    if (!next && mining.bypassEnabled) {
      const others = mining.heuristicEnabled || mining.fastEnabled || mining.unconstrainedEnabled
      if (!others) return null
      return {
        recon: { ...recon, oldVulnEnabled: false },
        mining: { ...mining, bypassEnabled: false },
      }
    }
    return { recon: { ...recon, oldVulnEnabled: next }, mining }
  }
  const next = !recon.markEnabled
  if (!next && mining.heuristicEnabled) {
    const others = mining.fastEnabled || mining.bypassEnabled || mining.unconstrainedEnabled
    if (!others) return null
    return {
      recon: { ...recon, markEnabled: false },
      mining: { ...mining, heuristicEnabled: false, heuristicLite: false },
    }
  }
  return { recon: { ...recon, markEnabled: next }, mining }
}

type Props = {
  heuristicEnabled: boolean
  heuristicLite?: boolean
  fastEnabled: boolean
  bypassEnabled?: boolean
  unconstrainedEnabled?: boolean
  /** File weighting must be on before heuristic mining can be checked. */
  markEnabled?: boolean
  /** Historical-vuln recon must be on before bypass can be checked. */
  oldVulnEnabled?: boolean
  onChange: (next: MiningPathValue) => void
  onMissingRecon: (id: ReconOptionId) => void
  disabled?: boolean
}

export function MiningPathSelect({
  heuristicEnabled,
  heuristicLite = false,
  fastEnabled,
  bypassEnabled = false,
  unconstrainedEnabled = false,
  markEnabled = true,
  oldVulnEnabled = true,
  onChange,
  onMissingRecon,
  disabled = false,
}: Props) {
  const { t } = useI18n()
  const emit = (next: Partial<MiningPathValue>) =>
    onChange({
      heuristicEnabled,
      heuristicLite,
      fastEnabled,
      bypassEnabled,
      unconstrainedEnabled,
      ...next,
    })

  const current: MiningPathValue = {
    heuristicEnabled,
    heuristicLite,
    fastEnabled,
    bypassEnabled,
    unconstrainedEnabled,
  }

  const togglePath = (id: MiningPathId, next: boolean, cancel?: () => void) => {
    const onNow =
      id === 'heuristic'
        ? heuristicEnabled
        : id === 'fast'
          ? fastEnabled
          : id === 'bypass'
            ? bypassEnabled
            : unconstrainedEnabled
    if (next === onNow) return
    if (next) {
      const missingRecon = id === 'heuristic' && !markEnabled ? 'mark'
        : id === 'bypass' && !oldVulnEnabled ? 'old_vulns'
        : null
      if (missingRecon) {
        cancel?.()
        onMissingRecon(missingRecon)
        return
      }
    }
    const applied = applyMiningPathToggle(current, id, { markEnabled, oldVulnEnabled })
    if (applied) onChange(applied)
  }
  const setLite = (next: boolean) => {
    if (!heuristicEnabled) return
    emit({ heuristicLite: next })
  }
  const setFast = (next: boolean) => togglePath('fast', next)
  const setUnconstrained = (next: boolean) => togglePath('unconstrained', next)
  const hintClass = (unavailable: boolean) => cn(
    'mt-0.5 block text-xs font-normal leading-relaxed',
    unavailable ? 'text-yellow-300' : 'text-muted-foreground',
  )

  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">{t('comp.mine.title')}</p>
      <Label className="items-start font-normal">
        <Checkbox
          className="mt-0.5"
          checked={heuristicEnabled}
          disabled={disabled}
          aria-disabled={disabled || !markEnabled}
          onCheckedChange={(checked, event) => togglePath('heuristic', checked, event.cancel)}
        />
        <span className="min-w-0">
          <span className="font-medium">{t('comp.mine.heuristic')}</span>
          <span className={hintClass(disabled || !markEnabled)}>
            {markEnabled ? t('comp.mine.heuristicHint') : t('comp.mine.heuristicNeedMark')}
          </span>
        </span>
      </Label>
      <Label
        className={cn(
          'items-start pl-6 font-normal',
          (!heuristicEnabled || disabled) && 'opacity-60',
        )}
      >
        <Checkbox
          className="mt-0.5"
          checked={heuristicEnabled && heuristicLite}
          disabled={disabled || !heuristicEnabled}
          onCheckedChange={(checked) => setLite(checked === true)}
        />
        <span className="min-w-0">
          <span className="font-medium">{t('flow.preview.liteBox')}</span>
          <span className={hintClass(disabled || !heuristicEnabled)}>
            {t('comp.mine.liteHint')}
          </span>
        </span>
      </Label>
      <Label className="items-start font-normal">
        <Checkbox
          className="mt-0.5"
          checked={fastEnabled}
          disabled={disabled}
          onCheckedChange={(checked) => setFast(checked === true)}
        />
        <span className="min-w-0">
          <span className="font-medium">{t('mining.fast')}</span>
          <span className={hintClass(disabled)}>
            {t('comp.mine.fastHint')}
          </span>
        </span>
      </Label>
      <Label className="items-start font-normal">
        <Checkbox
          className="mt-0.5"
          checked={bypassEnabled}
          disabled={disabled}
          aria-disabled={disabled || !oldVulnEnabled}
          onCheckedChange={(checked, event) => togglePath('bypass', checked, event.cancel)}
        />
        <span className="min-w-0">
          <span className="font-medium">{t('mining.bypass')}</span>
          <span className={hintClass(disabled || !oldVulnEnabled)}>
            {oldVulnEnabled ? t('comp.mine.bypassHint') : t('comp.mine.bypassNeedOld')}
          </span>
        </span>
      </Label>
      <Label className="items-start font-normal">
        <Checkbox
          className="mt-0.5"
          checked={unconstrainedEnabled}
          disabled={disabled}
          onCheckedChange={(checked) => setUnconstrained(checked === true)}
        />
        <span className="min-w-0">
          <span className="font-medium">{t('mining.unconstrained')}</span>
          <span className={hintClass(disabled)}>
            {t('comp.mine.unconstHint')}
          </span>
        </span>
      </Label>
    </div>
  )
}

type ReconProps = {
  sourceExtEnabled: boolean
  oldVulnEnabled: boolean
  markEnabled: boolean
  onChange: (id: ReconOptionId) => void
  attention?: { id: ReconOptionId; count: number } | null
  disabled?: boolean
}

export function ReconOptionSelect({
  sourceExtEnabled,
  oldVulnEnabled,
  markEnabled,
  onChange,
  attention,
  disabled = false,
}: ReconProps) {
  const { t } = useI18n()
  const attentionRef = useRef<HTMLSpanElement>(null)
  useEffect(() => {
    if (attention) attentionRef.current?.scrollIntoView({ block: 'nearest' })
  }, [attention])

  const row = (id: ReconOptionId, checked: boolean, title: string, hint: string) => (
    <Label key={id} className="relative items-start font-normal">
      {attention?.id === id && (
        <span
          key={attention.count}
          ref={attentionRef}
          aria-hidden="true"
          className="vh-attn pointer-events-none absolute inset-0 rounded-md [--vh-attn-color:var(--color-sky-400)]"
        />
      )}
      <Checkbox
        className="mt-0.5"
        checked={checked}
        disabled={disabled}
        onCheckedChange={() => onChange(id)}
      />
      <span className="min-w-0">
        <span className="font-medium">{title}</span>
        <span className="mt-0.5 block text-xs font-normal leading-relaxed text-muted-foreground">{hint}</span>
      </span>
    </Label>
  )
  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">{t('comp.recon.title')}</p>
      <p className="text-xs leading-relaxed text-muted-foreground">{t('comp.recon.lead')}</p>
      {row('source_ext', sourceExtEnabled, t('comp.recon.ext'), t('comp.recon.extHint'))}
      {row('old_vulns', oldVulnEnabled, t('comp.recon.old'), t('comp.recon.oldHint'))}
      {row('mark', markEnabled, t('comp.recon.mark'), t('comp.recon.markHint'))}
    </div>
  )
}
