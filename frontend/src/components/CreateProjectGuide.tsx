import { useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'

export const CREATE_GUIDE_SEEN_KEY = 'vulnhunter.create-guide.seen'

const STEPS = [
  {
    id: 'target',
    title: 'comp.kind.label',
    description: 'guide.targetBody',
    options: [
      ['kind.web', 'guide.web'],
      ['kind.library', 'guide.library'],
      ['kind.mixed', 'guide.mixed'],
    ],
  },
  {
    id: 'mode',
    title: 'comp.mode.title',
    description: 'guide.modeBody',
    options: [
      ['audit.bounty', 'guide.bounty'],
      ['audit.full', 'guide.full'],
      ['audit.custom', 'guide.custom'],
      ['guide.categoriesTitle', 'guide.categories'],
    ],
  },
  {
    id: 'verify',
    title: 'verify.title',
    description: 'guide.verifyBody',
    options: [
      ['verify.off', 'guide.static'],
      ['verify.harness', 'guide.harness'],
    ],
  },
  {
    id: 'advanced',
    title: 'comp.adv.title',
    description: 'guide.advancedBody',
    options: [
      ['comp.adv.item.model', 'guide.model'],
      ['comp.adv.item.spend', 'guide.spend'],
      ['comp.adv.item.recon', 'guide.reconHint'],
      ['comp.adv.item.worker', 'guide.workerHint'],
    ],
  },
  {
    id: 'recon',
    title: 'flow.phase.recon',
    description: 'guide.reconBody',
    options: [
      ['flow.preview.ext', 'guide.extensions'],
      ['flow.preview.oldVulns', 'guide.history'],
      ['flow.preview.mark', 'guide.weighting'],
      ['flow.phase.codeIntel', 'guide.codeIntel'],
    ],
  },
  {
    id: 'mines',
    title: 'guide.mineTitle',
    description: 'guide.mineBody',
    options: [],
  },
  {
    id: 'submit',
    title: 'guide.submitTitle',
    description: 'guide.submitBody',
    options: [
      ['comp.create.github', 'guide.github'],
      ['comp.create.zip', 'guide.zip'],
    ],
  },
] as const

export type CreateGuideStep = typeof STEPS[number]['id']

export function createGuideSeen(): boolean {
  try {
    return localStorage.getItem(CREATE_GUIDE_SEEN_KEY) === '1'
  } catch {
    return true
  }
}

export function markCreateGuideSeen() {
  try {
    localStorage.setItem(CREATE_GUIDE_SEEN_KEY, '1')
  } catch {
    /* private mode */
  }
}

function GuideSpotlight({ step, children }: { step: CreateGuideStep; children: ReactNode }) {
  const [layout, setLayout] = useState<{ rect: DOMRect; viewportHeight: number }>()

  useLayoutEffect(() => {
    const anchor = document.querySelector<HTMLElement>(`[data-guide-anchor="${step}"]`)
    anchor?.scrollIntoView({ block: 'center', inline: 'nearest' })
    const selector = `[data-guide-target="${step}"]`
    let target: HTMLElement | null = null
    let frame = 0
    const resize = new ResizeObserver(update)
    const mutations = new MutationObserver(update)

    function update() {
      cancelAnimationFrame(frame)
      frame = requestAnimationFrame(() => {
        const next = document.querySelector<HTMLElement>(selector) ?? anchor
        if (next !== target) {
          if (target) resize.unobserve(target)
          target = next
          if (target) resize.observe(target)
        }
        if (target) setLayout({ rect: target.getBoundingClientRect(), viewportHeight: window.innerHeight })
      })
    }

    update()
    if (step === 'verify') mutations.observe(document.body, { childList: true, subtree: true })
    window.addEventListener('resize', update)
    window.addEventListener('scroll', update, true)
    window.addEventListener('animationend', update, true)
    return () => {
      cancelAnimationFrame(frame)
      resize.disconnect()
      mutations.disconnect()
      window.removeEventListener('resize', update)
      window.removeEventListener('scroll', update, true)
      window.removeEventListener('animationend', update, true)
    }
  }, [step])

  const rect = layout?.rect
  const viewportHeight = layout?.viewportHeight ?? window.innerHeight
  const spaceAbove = rect ? Math.max(0, rect.top - 24) : 0
  const spaceBelow = rect ? Math.max(0, viewportHeight - rect.bottom - 24) : viewportHeight - 24
  const above = spaceAbove > spaceBelow
  const available = Math.max(spaceAbove, spaceBelow)
  const beside = available < 180 && rect && window.innerWidth - rect.right >= 408

  return createPortal(
    <div className="pointer-events-none fixed inset-0 z-[70]">
      {rect ? (
        <div
          aria-hidden
          data-guide-highlight={step}
          className="absolute rounded-md ring-2 ring-amber-400 ring-offset-2 ring-offset-background"
          style={{ top: rect.top, left: rect.left, width: rect.width, height: rect.height }}
        />
      ) : null}
      <div
        className="pointer-events-auto absolute flex w-[min(24rem,calc(100%-1.5rem))] flex-col overflow-hidden rounded-lg border border-amber-400/80 bg-popover text-popover-foreground shadow-lg"
        style={{
          top: beside ? 12 : above ? undefined : available < 180 ? undefined : (rect?.bottom ?? 0) + 12,
          bottom: beside ? undefined : available < 180 ? 12 : above ? viewportHeight - (rect?.top ?? 0) + 12 : undefined,
          maxHeight: beside ? viewportHeight - 24 : Math.max(available, Math.min(180, viewportHeight - 24)),
          left: beside ? rect.right + 12 : `clamp(0.75rem, ${rect?.left ?? 12}px, max(0.75rem, calc(100% - 24.75rem)))`,
        }}
      >
        {children}
      </div>
    </div>,
    document.body,
  )
}

export function CreateProjectGuide({
  step,
  onStepChange,
  onClose,
  dockerLabBuildEnabled,
}: {
  step: CreateGuideStep
  onStepChange: (step: CreateGuideStep) => void
  onClose: () => void
  dockerLabBuildEnabled: boolean
}) {
  const { t } = useI18n()
  const nextButton = useRef<HTMLButtonElement>(null)
  const index = STEPS.findIndex((item) => item.id === step)
  const current = STEPS[index]
  const last = index === STEPS.length - 1
  const embedded = step === 'mode' || step === 'advanced'
  const options: ReadonlyArray<readonly [string, string]> = step === 'verify'
    ? [...current.options, dockerLabBuildEnabled ? ['verify.lab', 'guide.lab'] : ['verify.manual', 'guide.manualLab']]
    : current.options

  useLayoutEffect(() => {
    nextButton.current?.focus({ preventScroll: true })
  }, [step])

  const content = (
    <section aria-label={t('guide.title')} className="flex min-h-0 flex-col text-sm"
      onKeyDown={(event) => {
        if (event.key === 'Escape' && !embedded) onClose()
      }}
    >
        <header className="shrink-0 border-b px-3 py-2" aria-live="polite">
          <p className="text-xs text-muted-foreground">{t('guide.step', { n: index + 1, total: STEPS.length })}</p>
          <h2 className="font-semibold">{t(current.title)}</h2>
        </header>
        <div key={step} className="min-h-0 overflow-y-auto px-3 py-2">
          <p className="text-xs leading-relaxed text-muted-foreground">{t(current.description)}</p>
          {options.length > 0 ? (
            <dl className="mt-2 space-y-1.5">
              {options.map(([label, description]) => (
                <div key={label} className="text-xs leading-relaxed">
                  <dt className="inline font-medium">{t(label)} </dt>
                  <dd className="inline text-muted-foreground">{t(description)}</dd>
                </div>
              ))}
            </dl>
          ) : null}
        </div>
        <div className="flex shrink-0 flex-wrap justify-between gap-2 border-t px-3 py-2">
          <Button type="button" size="sm" variant="ghost" onClick={onClose}>
            {t('guide.skip')}
          </Button>
          <div className="flex gap-2">
            <Button type="button" size="sm" variant="outline" disabled={index === 0} onClick={() => onStepChange(STEPS[index - 1].id)}>
              {t('guide.back')}
            </Button>
            <Button ref={nextButton} type="button" size="sm" onClick={last ? onClose : () => onStepChange(STEPS[index + 1].id)}>
              {t(last ? 'guide.done' : 'guide.next')}
            </Button>
          </div>
        </div>
    </section>
  )
  return embedded ? content : <GuideSpotlight key={step} step={step}>{content}</GuideSpotlight>
}
