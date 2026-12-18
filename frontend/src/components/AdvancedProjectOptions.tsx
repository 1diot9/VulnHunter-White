import type { ReactNode } from 'react'
import { SlidersHorizontal } from 'lucide-react'
import { BudgetReviewToggle } from './BudgetReviewToggle'
import { MaxSpendField } from './MaxSpendField'
import { ProjectModelSelect } from './ProjectModelSelect'
import { ReconHintFields } from './ReconHintFields'
import { WorkerHintFields } from './WorkerHintFields'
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
import { cn } from '@/lib/utils'

export function advancedOptionLabels({
  llmModel,
  maxSpend,
  continueReview,
  workerHint,
  reconHint,
}: {
  llmModel: string
  maxSpend: string
  continueReview: boolean
  workerHint: string
  reconHint: string
}): string[] {
  const items: string[] = []
  if (llmModel.trim()) items.push(t('comp.adv.item.model'))
  if (maxSpend.trim() && maxSpend.trim() !== '0') items.push(t('comp.adv.item.spend'))
  if (continueReview) items.push(t('comp.adv.item.reviewAfterCap'))
  if (reconHint.trim()) items.push(t('comp.adv.item.recon'))
  if (workerHint.trim()) items.push(t('comp.adv.item.worker'))
  return items
}

export function AdvancedProjectOptions({
  open,
  onOpenChange,
  llmModel,
  onLlmModelChange,
  maxSpend,
  onMaxSpendChange,
  continueReview,
  onContinueReviewChange,
  workerHint,
  onWorkerHintChange,
  reconHint,
  onReconHintChange,
  disabled = false,
  guide,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  llmModel: string
  onLlmModelChange: (value: string) => void
  maxSpend: string
  onMaxSpendChange: (value: string) => void
  continueReview: boolean
  onContinueReviewChange: (value: boolean) => void
  workerHint: string
  onWorkerHintChange: (value: string) => void
  reconHint: string
  onReconHintChange: (value: string) => void
  disabled?: boolean
  guide?: ReactNode
}) {
  const { t } = useI18n()
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className={cn('z-[60] max-h-[90dvh] max-w-xl', guide ? 'flex flex-col overflow-hidden' : 'overflow-y-auto')}
        overlayClassName="z-[60]"
        showCloseButton={!disabled && !guide}
      >
        <DialogHeader>
          <DialogTitle>{t('comp.adv.title')}</DialogTitle>
          <DialogDescription>{t('comp.adv.body')}</DialogDescription>
        </DialogHeader>
        <div
          className={guide ? 'min-h-0 overflow-y-auto rounded-lg p-2 ring-2 ring-amber-400' : undefined}
        >
          <div className="space-y-4" inert={Boolean(guide)}>
            <ProjectModelSelect value={llmModel} onValueChange={onLlmModelChange} />
            <MaxSpendField value={maxSpend} onChange={onMaxSpendChange} disabled={disabled} />
            <BudgetReviewToggle
              enabled={continueReview}
              onEnabledChange={onContinueReviewChange}
              disabled={disabled}
            />
            <ReconHintFields value={reconHint} onChange={onReconHintChange} disabled={disabled} />
            <WorkerHintFields value={workerHint} onChange={onWorkerHintChange} disabled={disabled} />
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

export function AdvancedProjectOptionsButton({
  onClick,
  llmModel,
  maxSpend,
  continueReview,
  workerHint,
  reconHint,
  disabled = false,
}: {
  onClick: () => void
  llmModel: string
  maxSpend: string
  continueReview: boolean
  workerHint: string
  reconHint: string
  disabled?: boolean
}) {
  const { t, locale } = useI18n()
  const configured = advancedOptionLabels({
    llmModel,
    maxSpend,
    continueReview,
    workerHint,
    reconHint,
  })
  const listJoin = locale === 'zh' ? '、' : ', '

  return (
    <div className="space-y-2">
      <Button
        type="button"
        variant="outline"
        disabled={disabled}
        className="w-full justify-start"
        onClick={onClick}
      >
        <SlidersHorizontal />
        {t('comp.adv.title')}
        {configured.length ? (
          <span className="ml-auto text-xs font-normal text-muted-foreground">
            {t('comp.adv.configured', { n: configured.length })}
          </span>
        ) : null}
      </Button>
      <p className="text-xs leading-relaxed text-muted-foreground">
        {t('comp.adv.summary')}
        {configured.length ? t('comp.adv.setList', { items: configured.join(listJoin) }) : ''}
      </p>
    </div>
  )
}
