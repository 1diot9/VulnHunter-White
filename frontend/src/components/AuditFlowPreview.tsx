import { useEffect, type CSSProperties, type ReactNode } from 'react'
import type { ReconOptionId } from './MiningPathSelect'
import { Badge } from '@/components/ui/badge'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { cn } from '@/lib/utils'
import { useI18n } from '@/i18n'
import type { MessageVars } from '@/i18n/t'

type Translate = (key: string, vars?: MessageVars) => string

function reconSteps(
  t: Translate,
  opts: { sourceExtEnabled: boolean; oldVulnEnabled: boolean; markEnabled: boolean },
) {
  return [
    {
      id: 'map',
      label: t('flow.preview.mapTitle'),
      sub: t('flow.preview.mapAuth'),
      hint: t('flow.branch.map'),
      locked: true,
      on: true,
    },
    {
      id: 'attack_surface',
      label: t('flow.preview.attackSurface'),
      hint: t('flow.branch.attackSurface'),
      locked: true,
      on: true,
    },
    {
      id: 'source_ext',
      label: t('flow.preview.ext'),
      hint: t('flow.branch.sourceExt'),
      toggleId: 'source_ext' as const,
      on: opts.sourceExtEnabled,
    },
    {
      id: 'old_vulns',
      label: t('flow.preview.oldVulns'),
      hint: t('flow.branch.oldVulns'),
      toggleId: 'old_vulns' as const,
      on: opts.oldVulnEnabled,
    },
    {
      id: 'mark',
      label: t('flow.preview.mark'),
      hint: t('flow.branch.mark'),
      toggleId: 'mark' as const,
      on: opts.markEnabled,
    },
  ]
}

export type FlowToggleId =
  | 'code_intel'
  | 'heuristic'
  | 'fast'
  | 'bypass'
  | 'unconstrained'
  | 'verifier'
  | 'attack_chain'

const TOGGLE_IDS = new Set<string>([
  'code_intel',
  'heuristic',
  'fast',
  'bypass',
  'unconstrained',
  'verifier',
  'attack_chain',
])

function isToggleId(id: string): id is FlowToggleId {
  return TOGGLE_IDS.has(id)
}

type PreviewProps = {
  auditMode: 'bounty' | 'full' | 'custom'
  dynamicVerifyEnabled: boolean
  dynamicVerifyMode?: 'off' | 'lab' | 'harness'
  manualLab: boolean
  /** False on Docker Desktop — lab means manual target only. */
  dockerLabBuildEnabled?: boolean
  verifierEnabled: boolean
  attackChainEnabled?: boolean
  codeIntelEnabled?: boolean
  heuristicEnabled?: boolean
  heuristicLite?: boolean
  fastEnabled?: boolean
  bypassEnabled?: boolean
  unconstrainedEnabled?: boolean
  sourceExtEnabled?: boolean
  oldVulnEnabled?: boolean
  markEnabled?: boolean
  /** Show every optional stage and toggle it by clicking the node. */
  interactive?: boolean
  onToggle?: (id: FlowToggleId) => void
  onReconToggle?: (id: ReconOptionId) => void
  onHeuristicLiteToggle?: () => void
  notice?: string
  /** Box to blink when a toggle is blocked by a missing recon step or the last path. */
  attention?: { id: string; n: number } | null
  className?: string
}

function attentionStyle(active: boolean, n: number): CSSProperties | undefined {
  if (!active) return undefined
  // Alternate a tiny delay so a second click on the same box restarts the blink.
  return { animationDelay: n % 2 === 0 ? '0.01s' : '0s' }
}

type FlowNode = {
  id: string
  title: string
  tag?: string
  recommended?: boolean
  skipped?: boolean
  toggleable?: boolean
  body: string
  hint: string
  chipLayout?: 'badges' | 'recon'
  chips: {
    id: string
    label: string
    hint: string
    sub?: string
    locked?: boolean
    toggleId?: ReconOptionId
    on?: boolean
  }[]
}

function buildNodes(t: Translate, {
  auditMode,
  dynamicVerifyEnabled,
  dynamicVerifyMode,
  manualLab,
  dockerLabBuildEnabled = true,
  verifierEnabled,
  attackChainEnabled = false,
  codeIntelEnabled = false,
  heuristicEnabled = false,
  heuristicLite = false,
  fastEnabled = false,
  bypassEnabled = false,
  unconstrainedEnabled = true,
  sourceExtEnabled = false,
  oldVulnEnabled = false,
  markEnabled = false,
  interactive = false,
}: PreviewProps): FlowNode[] {
  const bounty = auditMode !== 'full'
  const verifyMode = dynamicVerifyMode || (dynamicVerifyEnabled ? 'lab' : 'off')
  const useManual = verifyMode === 'lab' && (manualLab || !dockerLabBuildEnabled)
  const labOn = verifyMode === 'lab'
  const harnessOn = verifyMode === 'harness'
  const labTag = !dockerLabBuildEnabled && labOn ? t('verify.manual') : labOn ? t('verify.lab') : harnessOn ? t('verify.harness') : t('flow.preview.tag.static')
  const heuristicOn = heuristicEnabled !== false
  const liteOn = heuristicOn && heuristicLite === true
  const fastOn = fastEnabled === true
  const bypassOn = bypassEnabled === true
  const unconstrainedOn = unconstrainedEnabled === true
  const scopeChip = bounty
    ? { id: 'scope', label: t('flow.preview.scope.high'), hint: t('flow.preview.scope.highHint') }
    : { id: 'scope', label: t('flow.preview.scope.low'), hint: t('flow.preview.scope.lowHint') }
  const unconstrainedScopeChip = {
    id: 'scope',
    label: t('flow.preview.scope.high'),
    hint: t('flow.preview.unconstScopeHint'),
  }

  const scopeTag = bounty ? t('flow.preview.tag.bounty') : t('flow.preview.tag.full')
  const offTag = t('flow.preview.ciOff')
  const mineDefs: FlowNode[] = [
    {
      id: 'heuristic',
      title: heuristicOn && liteOn ? t('mining.heuristicLite') : t('flow.reports.mine'),
      tag: heuristicOn ? scopeTag : offTag,
      skipped: !heuristicOn,
      toggleable: interactive,
      body: heuristicOn
        ? liteOn
          ? bounty
            ? t('flow.preview.heuristicLiteBounty')
            : t('flow.preview.heuristicLiteFull')
          : bounty
            ? t('flow.preview.heuristicBounty')
            : t('flow.preview.heuristicFull')
        : t('flow.preview.nodeOff'),
      hint: liteOn && heuristicOn
        ? t('flow.preview.heuristicLiteHint')
        : t('flow.preview.heuristicHint'),
      chips: heuristicOn ? [scopeChip] : [],
    },
    {
      id: 'fast',
      title: t('mining.fast'),
      tag: fastOn ? scopeTag : offTag,
      skipped: !fastOn,
      toggleable: interactive,
      body: fastOn
        ? bounty
          ? t('flow.preview.fastBounty')
          : t('flow.preview.fastFull')
        : t('flow.preview.nodeOff'),
      hint: t('flow.preview.fastHint'),
      chips: fastOn ? [scopeChip] : [],
    },
    {
      id: 'bypass',
      title: t('mining.bypass'),
      recommended: interactive,
      tag: bypassOn ? scopeTag : offTag,
      skipped: !bypassOn,
      toggleable: interactive,
      body: bypassOn
        ? bounty
          ? t('flow.preview.bypassBounty')
          : t('flow.preview.bypassFull')
        : t('flow.preview.nodeOff'),
      hint: t('flow.preview.bypassHint'),
      chips: bypassOn ? [scopeChip] : [],
    },
    {
      id: 'unconstrained',
      title: t('mining.unconstrained'),
      recommended: interactive,
      tag: unconstrainedOn ? t('flow.preview.tag.bounty') : offTag,
      skipped: !unconstrainedOn,
      toggleable: interactive,
      body: unconstrainedOn ? t('flow.preview.unconstBody') : t('flow.preview.nodeOff'),
      hint: t('flow.preview.unconstHint'),
      chips: unconstrainedOn ? [unconstrainedScopeChip] : [],
    },
  ]
  const mines = interactive ? mineDefs : mineDefs.filter((node) => !node.skipped)

  return [
    {
      id: 'recon',
      title: t('flow.phase.recon'),
      body: t('flow.preview.reconBody'),
      hint: t('flow.preview.reconHint'),
      chipLayout: 'recon',
      chips: [
        ...reconSteps(t, {
          sourceExtEnabled,
          oldVulnEnabled,
          markEnabled,
        }),
      ],
    },
    {
      id: 'code_intel',
      title: t('flow.phase.codeIntel'),
      tag: codeIntelEnabled ? 'CodeGraph' : t('flow.preview.ciOff'),
      skipped: !codeIntelEnabled,
      toggleable: interactive,
      body: codeIntelEnabled
        ? t('flow.preview.ciOnBody')
        : t('flow.preview.ciOffBody'),
      hint: codeIntelEnabled
        ? t('flow.preview.ciOnHint')
        : t('flow.preview.ciOffHint'),
      chips: codeIntelEnabled
        ? [{ id: 'src', label: t('flow.preview.srcOnly'), hint: t('flow.preview.srcHint') }]
        : [],
    },
    ...mines,
    {
      id: 'reviewer',
      title: t('flow.phase.reviewer'),
      tag: labTag,
      body: labOn
        ? useManual
          ? dockerLabBuildEnabled
            ? t('flow.preview.reviewManualDocker')
            : t('flow.preview.reviewManualOnly')
          : t('flow.preview.reviewDocker')
        : harnessOn
          ? t('flow.preview.reviewHarness')
          : t('flow.preview.reviewStatic'),
      hint: labOn
        ? dockerLabBuildEnabled
          ? t('flow.preview.reviewLabHint')
          : t('flow.preview.reviewManualHint')
        : harnessOn
          ? t('flow.preview.reviewHarnessHint')
          : t('flow.preview.reviewStaticHint'),
      chips: labOn
        ? [
            {
              id: 'lab',
              label: useManual ? t('verify.manual') : t('flow.preview.labSetup'),
              hint: useManual
                ? dockerLabBuildEnabled
                  ? t('flow.preview.labManualPrefer')
                  : t('flow.preview.labManualOnly')
                : t('flow.branch.lab'),
            },
            {
              id: 'poc',
              label: 'HTTP / MCP',
              hint: t('flow.preview.pocHint'),
            },
          ]
        : harnessOn
          ? [
              {
                id: 'harness',
                label: t('flow.preview.sandbox'),
                hint: t('flow.preview.sandboxHint'),
              },
            ]
          : [],
    },
    {
      id: 'verifier',
      title: t('flow.phase.verifier'),
      tag: verifierEnabled ? 'FOFA' : t('flow.preview.ciOff'),
      skipped: !verifierEnabled,
      toggleable: interactive,
      body: verifierEnabled
        ? t('flow.preview.verifyOn')
        : t('flow.preview.verifyOff'),
      hint: verifierEnabled
        ? t('flow.preview.verifyOnHint')
        : t('flow.preview.verifyOffHint'),
      chips: verifierEnabled
        ? [
            { id: 'frontend', label: t('flow.preview.chip.frontend'), hint: t('flow.preview.chip.frontendHint') },
            { id: 'three', label: t('flow.preview.chip.three'), hint: t('flow.preview.chip.threeHint') },
            { id: 'skip', label: t('flow.preview.chip.skip'), hint: t('flow.preview.chip.skipHint') },
          ]
        : [],
    },
    {
      id: 'attack_chain',
      title: t('flow.phase.attackChain'),
      tag: attackChainEnabled ? t('flow.preview.chainTag') : t('flow.preview.ciOff'),
      skipped: !attackChainEnabled,
      toggleable: interactive,
      body: attackChainEnabled
        ? t('flow.preview.chainOn')
        : t('flow.preview.chainOff'),
      hint: attackChainEnabled
        ? t('flow.preview.chainOnHint')
        : t('flow.preview.chainOffHint'),
      chips: attackChainEnabled
        ? [
            { id: 'confirmed', label: t('flow.preview.chip.confirmed'), hint: t('flow.preview.chip.confirmedHint') },
            { id: 'min2', label: t('flow.preview.chip.min2'), hint: t('flow.preview.chip.min2Hint') },
          ]
        : [],
    },
    {
      id: 'done',
      title: t('flow.phase.done'),
      body:
        verifierEnabled || attackChainEnabled
          ? t('flow.preview.donePost')
          : t('flow.preview.doneOnly'),
      hint: t('flow.preview.doneHint'),
      chips: [],
    },
  ]
}

function ReconTiles({
  chips,
  interactive,
  onReconToggle,
  attention,
}: {
  chips: FlowNode['chips']
  interactive: boolean
  onReconToggle?: (id: ReconOptionId) => void
  attention?: { id: string; n: number } | null
}) {
  const { t } = useI18n()
  return (
    <div className="mt-2 grid grid-cols-2 gap-1.5">
      {chips.map((chip) => {
        const locked = Boolean(chip.locked) || !chip.toggleId
        const on = chip.on !== false
        const clickable = interactive && Boolean(chip.toggleId)
        const flashing = attention?.id === chip.id
        const tile = (
          <>
            <span className="block font-medium">{chip.label}</span>
            {chip.sub ? <span className="block font-medium">{chip.sub}</span> : null}
            <span className="mt-0.5 block text-[9px] font-normal opacity-80">
              {locked
                ? t('flow.preview.reconLocked')
                : on
                  ? t('flow.preview.reconOn')
                  : t('flow.preview.reconClick')}
            </span>
          </>
        )
        const className = cn(
          'rounded-md border px-1.5 py-1 text-left text-[10px] leading-tight',
          locked && 'border-sky-300/80 bg-sky-400/15 text-sky-50',
          !locked &&
            on &&
            'border-amber-300 bg-amber-400/25 text-amber-50 shadow-[0_0_0_1px_rgba(251,191,36,0.45)]',
          !locked && !on && 'border-dashed border-amber-300/90 bg-amber-400/5 text-amber-100',
          clickable && 'cursor-pointer hover:bg-amber-400/30',
          flashing && 'vh-attn',
        )
        if (clickable && chip.toggleId) {
          const toggleId = chip.toggleId
          return (
            <button
              key={chip.id}
              type="button"
              data-flow-flash={chip.id}
              style={attentionStyle(Boolean(flashing), attention?.n ?? 0)}
              className={cn(className, 'pointer-events-auto relative z-10')}
              aria-pressed={on}
              title={chip.hint}
              onClick={(e) => {
                e.stopPropagation()
                onReconToggle?.(toggleId)
              }}
            >
              {tile}
            </button>
          )
        }
        return (
          <div
            key={chip.id}
            data-flow-flash={chip.id}
            style={attentionStyle(Boolean(flashing), attention?.n ?? 0)}
            className={className}
            title={chip.hint}
          >
            {tile}
          </div>
        )
      })}
    </div>
  )
}

function FlowTip({ hint, children }: { hint: string; children: ReactNode }) {
  return (
    <Tooltip>
      <TooltipTrigger render={<span className="inline-flex max-w-full cursor-default" />}>
        {children}
      </TooltipTrigger>
      <TooltipContent side="top" className="text-left leading-relaxed whitespace-normal">
        {hint}
      </TooltipContent>
    </Tooltip>
  )
}

type BoxActions = {
  onToggle?: (id: FlowToggleId) => void
  onReconToggle?: (id: ReconOptionId) => void
  onHeuristicLiteToggle?: () => void
  heuristicLite?: boolean
  interactive?: boolean
  attention?: { id: string; n: number } | null
}

function FlowBox({
  node,
  onToggle,
  onReconToggle,
  onHeuristicLiteToggle,
  heuristicLite = false,
  interactive = false,
  attention = null,
}: { node: FlowNode } & BoxActions) {
  const { t } = useI18n()
  const toggleable = Boolean(node.toggleable && isToggleId(node.id))
  const flashing = attention?.id === node.id
  return (
    <div
      data-flow-flash={node.id}
      style={attentionStyle(flashing, attention?.n ?? 0)}
      className={cn(
        'relative flex h-full w-full flex-col rounded-lg border px-3 py-2.5 transition-colors',
        node.skipped
          ? 'border-dashed border-blue-500/55 bg-transparent'
          : 'border-blue-500/55 bg-blue-500/10',
        toggleable && node.skipped && 'hover:border-blue-400/70 hover:bg-muted/30',
        toggleable && !node.skipped && 'hover:border-blue-400/85 hover:bg-blue-500/15',
        toggleable && 'focus-within:ring-2 focus-within:ring-ring',
        flashing && 'vh-attn',
      )}
    >
      {toggleable ? (
        <button
          type="button"
          className="absolute inset-0 z-0 cursor-pointer rounded-[inherit] focus-visible:outline-none"
          title={node.hint}
          aria-pressed={!node.skipped}
          aria-label={[
            node.title,
            node.recommended ? t('flow.preview.recommended') : null,
            node.skipped ? t('flow.preview.toggleOff') : t('flow.preview.toggleOn'),
          ].filter(Boolean).join(' · ')}
          onClick={() => {
            if (isToggleId(node.id)) onToggle?.(node.id)
          }}
        />
      ) : null}
      <div className={cn('relative z-10', toggleable && 'pointer-events-none')}>
        <FlowTip hint={node.hint}>
          <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
            <span className="text-sm font-medium">{node.title}</span>
            {node.recommended ? (
              <Badge variant="warning" className="h-4 px-1.5 text-[10px] text-amber-800 dark:text-amber-200">
                {t('flow.preview.recommended')}
              </Badge>
            ) : null}
            {node.tag ? (
              <Badge variant={node.skipped ? 'outline' : 'info'} className="h-4 px-1.5 text-[10px]">
                {node.tag}
              </Badge>
            ) : null}
          </div>
        </FlowTip>
        <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">{node.body}</p>
        {node.chipLayout === 'recon' && node.chips.length > 0 ? (
          <ReconTiles
            chips={node.chips}
            interactive={interactive}
            onReconToggle={onReconToggle}
            attention={attention}
          />
        ) : node.chips.length > 0 ? (
          <div className="mt-2 flex flex-wrap gap-1.5">
            {node.chips.map((chip) => {
              const optional = Boolean(chip.toggleId)
              const off = optional && chip.on === false
              const badge = (
                <Badge variant={off ? 'outline' : 'info'} className={off ? 'border-dashed' : undefined}>
                  {chip.label}
                </Badge>
              )
              if (interactive && chip.toggleId) {
                return (
                  <button
                    key={chip.id}
                    type="button"
                    className="pointer-events-auto relative z-10 inline-flex cursor-pointer"
                    aria-pressed={chip.on !== false}
                    title={chip.hint}
                    onClick={(e) => {
                      e.stopPropagation()
                      if (chip.toggleId) onReconToggle?.(chip.toggleId)
                    }}
                  >
                    {badge}
                  </button>
                )
              }
              return (
                <FlowTip key={chip.id} hint={chip.hint}>
                  {badge}
                </FlowTip>
              )
            })}
          </div>
        ) : null}
        {toggleable && node.id === 'heuristic' && !node.skipped ? (
          <button
            type="button"
            className={cn(
              'pointer-events-auto relative z-10 mt-2 w-full rounded-md border px-1.5 py-1 text-left text-[10px] leading-tight',
              heuristicLite
                ? 'border-amber-300 bg-amber-400/25 text-amber-50 shadow-[0_0_0_1px_rgba(251,191,36,0.45)]'
                : 'border-dashed border-amber-300/90 bg-amber-400/5 text-amber-100 hover:bg-amber-400/30',
            )}
            aria-pressed={heuristicLite}
            title={t('comp.mine.liteHint')}
            onClick={(e) => {
              e.stopPropagation()
              onHeuristicLiteToggle?.()
            }}
          >
            <span className="block font-medium">{t('flow.preview.liteBox')}</span>
            <span className="mt-0.5 block text-[9px] font-normal opacity-80">
              {heuristicLite ? t('flow.preview.reconOn') : t('flow.preview.reconClick')}
            </span>
          </button>
        ) : null}
      </div>
    </div>
  )
}

function FlowConnector({ down, back }: { down?: string; back?: string }) {
  if (down || back) {
    return (
      <div className="grid h-9 grid-cols-[1fr_auto_1fr] items-center" aria-hidden>
        <span className="pr-2 text-right text-[10px] text-slate-500">{down ? `${down} ↓` : ''}</span>
        <div className="h-full w-px bg-slate-600" />
        <span className="pl-2 text-[10px] text-slate-500">{back ? `← ${back}` : ''}</span>
      </div>
    )
  }
  return (
    <div className="relative flex h-7 items-center justify-center" aria-hidden>
      <div className="absolute inset-y-0 left-1/2 w-px -translate-x-1/2 bg-slate-600" />
      <span className="relative z-[1] translate-y-1.5 text-[9px] leading-none text-slate-500">▼</span>
    </div>
  )
}

function FlowFork({ nodes, ...actions }: { nodes: FlowNode[] } & BoxActions) {
  if (nodes.length === 0) return null
  if (nodes.length === 1) {
    return (
      <div data-guide-anchor="mines">
        <FlowConnector />
        <FlowBox node={nodes[0]} {...actions} />
      </div>
    )
  }
  if (nodes.length >= 4) {
    return (
      <div data-guide-anchor="mines">
        <FlowConnector />
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {nodes.map((node) => (
            <FlowBox key={node.id} node={node} {...actions} />
          ))}
        </div>
        <FlowConnector />
      </div>
    )
  }
  return (
    <div data-guide-anchor="mines">
      <div className="mx-auto h-3 w-px bg-slate-600" aria-hidden />
      <div
        className={cn(
          'relative grid gap-2',
          nodes.length >= 4 ? 'grid-cols-2' : nodes.length >= 3 ? 'grid-cols-3' : 'grid-cols-2',
        )}
      >
        <div
          className={cn(
            'pointer-events-none absolute top-0 h-px bg-slate-600',
            nodes.length >= 4 ? 'left-1/4 right-1/4' : nodes.length >= 3 ? 'left-[16.67%] right-[16.67%]' : 'left-1/4 right-1/4',
          )}
          aria-hidden
        />
        {nodes.map((node) => (
          <div key={node.id} className="flex min-w-0 flex-col items-center">
            <div className="h-3 w-px shrink-0 bg-slate-600" aria-hidden />
            <div className="w-full">
              <FlowBox node={node} {...actions} />
            </div>
            <div className="min-h-3 w-px flex-1 bg-slate-600" aria-hidden />
          </div>
        ))}
        <div
          className={cn(
            'pointer-events-none absolute bottom-0 h-px bg-slate-600',
            nodes.length >= 4 ? 'left-1/4 right-1/4' : nodes.length >= 3 ? 'left-[16.67%] right-[16.67%]' : 'left-1/4 right-1/4',
          )}
          aria-hidden
        />
      </div>
    </div>
  )
}

function isMineNode(id: string) {
  return id === 'heuristic' || id === 'fast' || id === 'bypass' || id === 'unconstrained'
}

export function AuditFlowPreview(props: PreviewProps) {
  const { t } = useI18n()
  const nodes = buildNodes(t, props)
  const recon = nodes.find((n) => n.id === 'recon')
  const codeIntel = nodes.find((n) => n.id === 'code_intel')
  const mines = nodes.filter((n) => isMineNode(n.id))
  const rest = nodes.filter((n) => n.id !== 'recon' && n.id !== 'code_intel' && !isMineNode(n.id))
  const startStages = [recon, codeIntel].filter((n): n is FlowNode => Boolean(n))
  const actions: BoxActions = {
    onToggle: props.onToggle,
    onReconToggle: props.onReconToggle,
    onHeuristicLiteToggle: props.onHeuristicLiteToggle,
    heuristicLite: props.heuristicLite,
    interactive: props.interactive,
    attention: props.attention,
  }

  useEffect(() => {
    if (!props.attention) return
    const el = document.querySelector(`[data-flow-flash="${props.attention.id}"]`)
    el?.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
  }, [props.attention])

  return (
    <TooltipProvider delay={200}>
      <section
        className={cn('rounded-xl bg-muted/25 p-3 ring-1 ring-foreground/10', props.className)}
        aria-label={props.interactive ? t('flow.preview.clickAria') : t('flow.preview.aria')}
      >
        {props.notice ? <p className="text-[11px] leading-relaxed text-amber-200">{props.notice}</p> : null}
        <div>
          <div className="grid grid-cols-2 items-stretch gap-2" data-guide-anchor="recon">
            {startStages.map((node) => (
              <FlowBox key={node.id} node={node} {...actions} />
            ))}
          </div>
          <FlowFork nodes={mines} {...actions} />
          {rest.map((node) => (
            <div key={node.id}>
              {node.id === 'reviewer' ? (
                <FlowConnector down={t('flow.preview.submit')} back={t('flow.preview.debt')} />
              ) : node.id === 'verifier' && node.skipped ? (
                <FlowConnector down={t('flow.preview.skip')} />
              ) : (
                <FlowConnector />
              )}
              <FlowBox node={node} {...actions} />
            </div>
          ))}
        </div>
      </section>
    </TooltipProvider>
  )
}
