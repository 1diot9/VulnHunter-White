import { useEffect, useState } from 'react'
import { createPortal } from 'react-dom'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/i18n'

export const CREATE_GUIDE_SEEN_KEY = 'vulnhunter.create-guide.seen'

const STEPS = [
  { sel: '[data-tour="create-recon"]', title: 'guide.reconTitle', body: 'guide.reconBody' },
  { sel: '[data-tour="create-mines"]', title: 'guide.mineTitle', body: 'guide.mineBody' },
  { sel: '[data-tour="create-submit"]', title: 'guide.submitTitle', body: 'guide.submitBody' },
] as const

type Box = { top: number; left: number; width: number; height: number }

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

export function CreateProjectGuide({
  open,
  onClose,
}: {
  open: boolean
  onClose: () => void
}) {
  const { t } = useI18n()
  const [step, setStep] = useState(0)
  const [box, setBox] = useState<Box | null>(null)

  useEffect(() => {
    if (open) setStep(0)
  }, [open])

  useEffect(() => {
    if (!open) return
    const place = () => {
      const el = document.querySelector(STEPS[step].sel)
      if (!(el instanceof HTMLElement)) {
        setBox(null)
        return
      }
      el.scrollIntoView({ block: 'nearest', inline: 'nearest' })
      const rect = el.getBoundingClientRect()
      setBox({ top: rect.top, left: rect.left, width: rect.width, height: rect.height })
    }
    place()
    window.addEventListener('resize', place)
    window.addEventListener('scroll', place, true)
    return () => {
      window.removeEventListener('resize', place)
      window.removeEventListener('scroll', place, true)
    }
  }, [open, step])

  if (!open) return null

  const last = step === STEPS.length - 1
  const cardTop = box ? (box.top > 280 ? box.top - 12 : box.top + box.height + 12) : 96
  const cardLeft = box ? Math.min(Math.max(12, box.left), window.innerWidth - 320) : 16
  const above = Boolean(box && box.top > 280)

  function finish() {
    markCreateGuideSeen()
    onClose()
  }

  return createPortal(
    <div className="pointer-events-none fixed inset-0 z-40">
      {box ? (
        <div
          className="absolute rounded-md ring-2 ring-amber-300 ring-offset-2 ring-offset-background"
          style={{ top: box.top - 4, left: box.left - 4, width: box.width + 8, height: box.height + 8 }}
        />
      ) : null}
      <div
        className="pointer-events-auto absolute w-[min(20rem,calc(100vw-1.5rem))] rounded-lg border border-amber-300/80 bg-background p-3 text-sm shadow-lg"
        style={{ top: above ? undefined : cardTop, bottom: above ? window.innerHeight - cardTop : undefined, left: cardLeft }}
        role="dialog"
        aria-label={t('guide.title')}
      >
        <p className="text-[11px] text-amber-200">
          {t('guide.step', { n: step + 1, total: STEPS.length })}
          <span className="ml-1">{above ? '↑' : '↓'}</span>
        </p>
        <p className="mt-1 font-medium">{t(STEPS[step].title)}</p>
        <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{t(STEPS[step].body)}</p>
        <div className="mt-3 flex flex-wrap gap-2">
          {step > 0 ? (
            <Button type="button" variant="outline" className="h-7 px-2 text-xs" onClick={() => setStep((n) => n - 1)}>
              {t('guide.back')}
            </Button>
          ) : null}
          {last ? (
            <Button type="button" className="h-7 px-2 text-xs" onClick={finish}>
              {t('guide.done')}
            </Button>
          ) : (
            <Button type="button" className="h-7 px-2 text-xs" onClick={() => setStep((n) => n + 1)}>
              {t('guide.next')}
            </Button>
          )}
          <Button type="button" variant="ghost" className="h-7 px-2 text-xs" onClick={finish}>
            {t('guide.skip')}
          </Button>
        </div>
      </div>
    </div>,
    document.body,
  )
}
