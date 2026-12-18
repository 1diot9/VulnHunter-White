import { useEffect, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { api, formatApiError, type CustomAuditMode, type Project } from '../api'
import { AuditModeSelect } from './AuditModeSelect'
import { BudgetReviewToggle } from './BudgetReviewToggle'
import { DynamicVerifyToggle, normalizeDynamicVerifyMode, type DynamicVerifyMode } from './DynamicVerifyToggle'
import { manualLabHint, manualLabPlaceholder } from './ManualLabFields'
import { dockerManualLabHint } from './dockerLabCopy'
import { MiningPathSelect, ReconOptionSelect, applyReconToggle, type ReconOptionId } from './MiningPathSelect'
import { ProjectModelSelect } from './ProjectModelSelect'
import { MaxSpendField, formatMaxSpendInput, parseMaxSpendInput } from './MaxSpendField'
import { TargetKindSelect } from './TargetKindSelect'
import { VulnCategorySelect } from './VulnCategorySelect'
import { VerifierToggle } from './VerifierToggle'
import { AttackChainToggle } from './AttackChainToggle'
import { CodeIntelToggle } from './CodeIntelToggle'
import { ReconHintFields } from './ReconHintFields'
import { WorkerHintFields } from './WorkerHintFields'
import { BOUNTY_FOCUS_IDS } from './BountyFocusDialog'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { normalizeRequiredVulnCategories, normalizeTargetKind, type AuditMode, type TargetKind, type VulnCategory } from '@/lib/utils'
import { useRuntime } from '@/lib/runtime'
import { useI18n } from '@/i18n'

function ProjectSettingsSection({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-4 rounded-lg border border-border bg-background/40 p-3 sm:p-4">
      <h3 className="border-b pb-2.5 text-sm font-semibold">{title}</h3>
      {children}
    </section>
  )
}

export function ProjectSettingsButton({
  project,
  onSaved,
  disabled = false,
}: {
  project: Project
  onSaved: (project: Project) => void
  disabled?: boolean
}) {
  const { dockerLabBuildEnabled } = useRuntime()
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  const [auditMode, setAuditMode] = useState<AuditMode>(project.audit_mode)
  const [customModeId, setCustomModeId] = useState(project.custom_audit_mode_id)
  const [customModes, setCustomModes] = useState<CustomAuditMode[]>([])
  const [prompt, setPrompt] = useState(project.manual_lab_prompt || '')
  const [targetKind, setTargetKind] = useState<TargetKind>(normalizeTargetKind(project.target_kind))
  const [vulnCategories, setVulnCategories] = useState<VulnCategory[]>(
    normalizeRequiredVulnCategories(project.vuln_categories),
  )
  const [dynamicVerifyMode, setDynamicVerifyMode] = useState<DynamicVerifyMode>(
    normalizeDynamicVerifyMode(project.dynamic_verify_mode, project.dynamic_verify_enabled),
  )
  const [verifier, setVerifier] = useState(Boolean(project.verifier_enabled))
  const [attackChain, setAttackChain] = useState(Boolean(project.attack_chain_enabled))
  const [codeIntel, setCodeIntel] = useState(Boolean(project.code_intel_enabled))
  const [sourceExtEnabled, setSourceExtEnabled] = useState(project.recon_source_ext_enabled !== false)
  const [oldVulnEnabled, setOldVulnEnabled] = useState(project.recon_old_vuln_enabled !== false)
  const [markEnabled, setMarkEnabled] = useState(project.recon_mark_enabled !== false)
  const [heuristicEnabled, setHeuristicEnabled] = useState(project.heuristic_enabled !== false)
  const [heuristicLite, setHeuristicLite] = useState(project.heuristic_lite === true)
  const [fastEnabled, setFastEnabled] = useState(project.fast_enabled === true)
  const [bypassEnabled, setBypassEnabled] = useState(project.bypass_enabled === true)
  const [unconstrainedEnabled, setUnconstrainedEnabled] = useState(project.unconstrained_enabled === true)
  const [llmModel, setLlmModel] = useState(project.llm_model || '')
  const [workerHint, setWorkerHint] = useState(project.worker_hint || '')
  const [bountyFocus, setBountyFocus] = useState<string[]>(project.bounty_focus || [...BOUNTY_FOCUS_IDS])
  const [bountyFocusDirty, setBountyFocusDirty] = useState(false)
  const [reconHint, setReconHint] = useState(project.recon_hint || '')
  const [maxSpend, setMaxSpend] = useState(formatMaxSpendInput(project.max_llm_spend_usd))
  const [continueReview, setContinueReview] = useState(
    project.continue_review_on_budget_exhausted === true,
  )
  const [saving, setSaving] = useState(false)
  const [savedNotice, setSavedNotice] = useState(0)
  const [error, setError] = useState('')
  const [reconAttention, setReconAttention] = useState<{ id: ReconOptionId; count: number } | null>(null)
  const editable = !saving
  const selectedCustomId = customModeId ?? (project.audit_mode === 'custom' ? null : customModes[0]?.id ?? null)
  const customModeName = selectedCustomId != null && selectedCustomId === project.custom_audit_mode_id
    ? project.custom_audit_mode_name
    : customModes.find((preset) => preset.id === selectedCustomId)?.name

  useEffect(() => {
    if (!savedNotice) return
    const timer = window.setTimeout(() => setSavedNotice(0), 4200)
    return () => window.clearTimeout(timer)
  }, [savedNotice])

  useEffect(() => {
    if (!open) return
    let active = true
    api.listCustomAuditModes()
      .then((modes) => {
        if (active) setCustomModes(modes)
      })
      .catch(() => {
        if (active) setCustomModes([])
      })
    return () => {
      active = false
    }
  }, [open])

  function openSettings() {
    setAuditMode(project.audit_mode)
    setCustomModeId(project.custom_audit_mode_id)
    setPrompt(project.manual_lab_prompt || '')
    setTargetKind(normalizeTargetKind(project.target_kind))
    setVulnCategories(normalizeRequiredVulnCategories(project.vuln_categories))
    setDynamicVerifyMode(normalizeDynamicVerifyMode(project.dynamic_verify_mode, project.dynamic_verify_enabled))
    setVerifier(Boolean(project.verifier_enabled))
    setAttackChain(Boolean(project.attack_chain_enabled))
    setCodeIntel(Boolean(project.code_intel_enabled))
    setSourceExtEnabled(project.recon_source_ext_enabled !== false)
    setOldVulnEnabled(project.recon_old_vuln_enabled !== false)
    setMarkEnabled(project.recon_mark_enabled !== false)
    setHeuristicEnabled(project.heuristic_enabled !== false)
    setHeuristicLite(project.heuristic_lite === true)
    setFastEnabled(project.fast_enabled === true)
    setBypassEnabled(project.bypass_enabled === true)
    setUnconstrainedEnabled(project.unconstrained_enabled === true)
    setLlmModel(project.llm_model || '')
    setWorkerHint(project.worker_hint || '')
    setBountyFocus(project.bounty_focus || [...BOUNTY_FOCUS_IDS])
    setBountyFocusDirty(false)
    setReconHint(project.recon_hint || '')
    setMaxSpend(formatMaxSpendInput(project.max_llm_spend_usd))
    setContinueReview(project.continue_review_on_budget_exhausted === true)
    setError('')
    setReconAttention(null)
    setOpen(true)
  }

  const close = () => {
    if (saving) return
    setOpen(false)
  }

  async function save() {
    setSaving(true)
    setError('')
    try {
      if (dynamicVerifyMode === 'lab' && !dockerLabBuildEnabled && !prompt.trim()) {
        throw new Error(t('comp.settings.needManual'))
      }
      const modeChanged = auditMode !== project.audit_mode || (
        auditMode === 'custom' && selectedCustomId !== project.custom_audit_mode_id
      )
      if (modeChanged && auditMode === 'custom' && selectedCustomId == null) {
        throw new Error(t('comp.audit.pickCustom'))
      }
      const text = dynamicVerifyMode === 'lab' ? prompt.trim() : ''
      const next = await api.updateProject(project.id, {
        manual_lab: Boolean(text),
        manual_lab_prompt: text,
        verifier_enabled: verifier,
        attack_chain_enabled: attackChain,
        ...(modeChanged ? {
          audit_mode: auditMode,
          ...(auditMode === 'custom' ? { custom_audit_mode_id: selectedCustomId } : {}),
        } : {}),
        dynamic_verify_enabled: dynamicVerifyMode !== 'off',
        dynamic_verify_mode: dynamicVerifyMode,
        llm_model: llmModel.trim(),
        worker_hint: workerHint.trim(),
        ...(auditMode === 'bounty' && (project.bounty_focus != null || bountyFocusDirty || modeChanged)
          ? { bounty_focus: bountyFocus }
          : {}),
        recon_hint: reconHint.trim(),
        max_llm_spend_usd: parseMaxSpendInput(maxSpend),
        continue_review_on_budget_exhausted: continueReview,
        target_kind: targetKind,
        vuln_categories: vulnCategories,
        code_intel_enabled: codeIntel,
        recon_source_ext_enabled: sourceExtEnabled,
        recon_old_vuln_enabled: oldVulnEnabled,
        recon_mark_enabled: markEnabled,
        heuristic_enabled: heuristicEnabled,
        heuristic_lite: heuristicLite,
        fast_enabled: fastEnabled,
        bypass_enabled: bypassEnabled,
        unconstrained_enabled: unconstrainedEnabled,
      })
      onSaved(next)
      setSavedNotice((n) => n + 1)
      setOpen(false)
    } catch (e) {
      setError(formatApiError(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <Button
        variant="outline"
        disabled={disabled}
        title={disabled ? t('comp.settings.loading') : undefined}
        onClick={openSettings}
      >
        {t('comp.settings.btn')}
      </Button>
      <Dialog
        open={open}
        onOpenChange={(next) => {
          if (!next) close()
        }}
      >
        <DialogContent
          className="flex max-h-[90dvh] max-w-[52rem] flex-col overflow-hidden"
          showCloseButton={!saving}
        >
          <DialogHeader className="shrink-0 pr-8">
            <DialogTitle>{t('comp.settings.title')}</DialogTitle>
            <DialogDescription>{t('comp.settings.scopeLocked')}</DialogDescription>
          </DialogHeader>
          <div className="-mx-4 min-h-0 space-y-3 overflow-y-auto px-4">
            <ProjectSettingsSection title={t('comp.settings.scope')}>
              <TargetKindSelect value={targetKind} onValueChange={setTargetKind} disabled={!editable} />
              <div className="space-y-2">
                <p className="text-sm font-medium">{t('comp.settings.auditMode')}</p>
                <AuditModeSelect
                  value={auditMode}
                  onValueChange={setAuditMode}
                  customModeId={selectedCustomId}
                  customModes={customModes}
                  customModeName={customModeName}
                  onCustomModeIdChange={(id) => {
                    if (id != null) setCustomModeId(id)
                  }}
                  bountyFocus={bountyFocus}
                  onBountyFocusChange={saving ? undefined : (value) => {
                    setBountyFocus(value)
                    setBountyFocusDirty(true)
                  }}
                  disabled={!editable}
                />
              </div>
              <VulnCategorySelect
                value={vulnCategories}
                onChange={setVulnCategories}
                disabled={!editable}
                hintAfterOptions
              />
            </ProjectSettingsSection>
            <ProjectSettingsSection title={t('comp.settings.reconMining')}>
              <ReconOptionSelect
                sourceExtEnabled={sourceExtEnabled}
                oldVulnEnabled={oldVulnEnabled}
                markEnabled={markEnabled}
                attention={reconAttention}
                disabled={!editable}
                onChange={(id: ReconOptionId) => {
                  const applied = applyReconToggle(
                    { sourceExtEnabled, oldVulnEnabled, markEnabled },
                    {
                      heuristicEnabled,
                      heuristicLite,
                      fastEnabled,
                      bypassEnabled,
                      unconstrainedEnabled,
                    },
                    id,
                  )
                  if (!applied) {
                    setError(id === 'mark' ? t('flow.preview.markBlocks') : t('flow.preview.oldBlocks'))
                    return
                  }
                  setError('')
                  setReconAttention(null)
                  setSourceExtEnabled(applied.recon.sourceExtEnabled)
                  setOldVulnEnabled(applied.recon.oldVulnEnabled)
                  setMarkEnabled(applied.recon.markEnabled)
                  setHeuristicEnabled(applied.mining.heuristicEnabled)
                  setHeuristicLite(applied.mining.heuristicLite)
                  setFastEnabled(applied.mining.fastEnabled)
                  setBypassEnabled(applied.mining.bypassEnabled)
                  setUnconstrainedEnabled(applied.mining.unconstrainedEnabled)
                }}
              />
              <MiningPathSelect
                heuristicEnabled={heuristicEnabled}
                heuristicLite={heuristicLite}
                fastEnabled={fastEnabled}
                bypassEnabled={bypassEnabled}
                unconstrainedEnabled={unconstrainedEnabled}
                markEnabled={markEnabled}
                oldVulnEnabled={oldVulnEnabled}
                disabled={!editable}
                onMissingRecon={(id) => {
                  setReconAttention((previous) => ({ id, count: (previous?.count ?? 0) + 1 }))
                }}
                onChange={({
                  heuristicEnabled: nextH,
                  heuristicLite: nextL,
                  fastEnabled: nextF,
                  bypassEnabled: nextB,
                  unconstrainedEnabled: nextU,
                }) => {
                  setReconAttention(null)
                  setHeuristicEnabled(nextH)
                  setHeuristicLite(nextL)
                  setFastEnabled(nextF)
                  setBypassEnabled(nextB)
                  setUnconstrainedEnabled(nextU)
                }}
              />
              <p role="status" className="sr-only">
                {reconAttention?.id === 'mark' && t('flow.preview.needMark')}
                {reconAttention?.id === 'old_vulns' && t('flow.preview.needOld')}
              </p>
              <CodeIntelToggle enabled={codeIntel} onEnabledChange={setCodeIntel} disabled={!editable} />
              <ReconHintFields value={reconHint} onChange={setReconHint} disabled={saving} />
              <WorkerHintFields value={workerHint} onChange={setWorkerHint} disabled={saving} />
            </ProjectSettingsSection>
            <ProjectSettingsSection title={t('comp.settings.verification')}>
              <DynamicVerifyToggle
                mode={dynamicVerifyMode}
                dockerLabBuildEnabled={dockerLabBuildEnabled}
                onModeChange={setDynamicVerifyMode}
              />
              {dynamicVerifyMode === 'lab' && (
                <div className="space-y-2">
                  <Label htmlFor="manual-lab-prompt" className="font-medium">
                    {t('comp.settings.manualDesc')}
                  </Label>
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    {dockerLabBuildEnabled ? manualLabHint() : dockerManualLabHint()}
                  </p>
                  <Textarea
                    id="manual-lab-prompt"
                    value={prompt}
                    onChange={(e) => setPrompt(e.target.value)}
                    placeholder={manualLabPlaceholder()}
                    rows={5}
                  />
                </div>
              )}
              <VerifierToggle enabled={verifier} onEnabledChange={setVerifier} />
              <AttackChainToggle enabled={attackChain} onEnabledChange={setAttackChain} />
            </ProjectSettingsSection>
            <ProjectSettingsSection title={t('comp.settings.modelSpend')}>
              <ProjectModelSelect value={llmModel} onValueChange={setLlmModel} />
              <MaxSpendField value={maxSpend} onChange={setMaxSpend} disabled={saving} />
              <BudgetReviewToggle
                enabled={continueReview}
                onEnabledChange={setContinueReview}
                disabled={saving}
              />
            </ProjectSettingsSection>
          </div>
          {error ? <p role="alert" className="shrink-0 text-sm text-red-300">{error}</p> : null}
          <DialogFooter className="shrink-0">
            <Button variant="outline" disabled={saving} onClick={close}>
              {t('common.cancel')}
            </Button>
            <Button disabled={saving} onClick={() => void save()}>
              {saving ? t('comp.settings.saving') : t('common.save')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {savedNotice > 0
        ? createPortal(
            <div
              key={savedNotice}
              role="status"
              className="fixed right-5 bottom-5 z-[80] max-w-xs rounded-lg border border-border bg-popover px-4 py-2.5 text-sm text-popover-foreground shadow-lg animate-in fade-in slide-in-from-bottom-2 duration-200"
            >
              {t('comp.settings.savedNextRound')}
            </div>,
            document.body,
          )
        : null}
    </>
  )
}
