import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api, formatApiError, type CustomAuditMode } from '../api'
import { AuditModeDialog, AuditModeDialogButton } from '../components/AuditModeDialog'
import { DEFAULT_BOUNTY_FOCUS_IDS } from '../components/BountyFocusDialog'
import { AuditFlowPreview, type FlowToggleId } from '../components/AuditFlowPreview'
import { CreateProjectGuide, createGuideSeen, markCreateGuideSeen, type CreateGuideStep } from '../components/CreateProjectGuide'
import { DynamicVerifyToggle, type DynamicVerifyMode } from '../components/DynamicVerifyToggle'
import { ManualLabToggle } from '../components/ManualLabFields'
import { applyMiningPathToggle, applyReconToggle, type ReconOptionId } from '../components/MiningPathSelect'
import { AdvancedProjectOptions, AdvancedProjectOptionsButton } from '../components/AdvancedProjectOptions'
import { parseMaxSpendInput } from '../components/MaxSpendField'
import { TargetKindSelect } from '../components/TargetKindSelect'
import { ZipUploadStatus } from '../components/ZipUploadStatus'
import { Button, buttonVariants } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { cn, type AuditMode, type TargetKind, type VulnCategory } from '@/lib/utils'
import { useRuntime } from '@/lib/runtime'
import { useI18n } from '@/i18n'
import { dockerManualLabHint } from '../components/dockerLabCopy'
import { manualLabPlaceholder } from '../components/ManualLabFields'

function formatUploadError(e: unknown, fallback: string): string {
  return formatApiError(e, fallback)
}

function readTargetKind(raw: string | null): TargetKind | undefined {
  if (raw === 'web' || raw === 'library' || raw === 'mixed') return raw
  return undefined
}

export default function CreateProjectPage() {
  const { dockerLabBuildEnabled } = useRuntime()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const initialUrl = (searchParams.get('url') || '').trim()
  const initialTargetKind = readTargetKind(searchParams.get('kind'))
  const [url, setUrl] = useState(initialUrl)
  const [auditMode, setAuditMode] = useState<AuditMode>('bounty')
  const [bountyFocus, setBountyFocus] = useState<string[]>([...DEFAULT_BOUNTY_FOCUS_IDS])
  const [modeOpen, setModeOpen] = useState(false)
  const [vulnCategories, setVulnCategories] = useState<VulnCategory[]>(['frontend'])
  const [targetKind, setTargetKind] = useState<TargetKind>(initialTargetKind || 'web')
  const [verifyTouched, setVerifyTouched] = useState(false)
  const [customModes, setCustomModes] = useState<CustomAuditMode[]>([])
  const [customModeId, setCustomModeId] = useState<number | null>(null)
  const [manualLab, setManualLab] = useState(false)
  const [manualLabPrompt, setManualLabPrompt] = useState('')
  const [dynamicVerifyMode, setDynamicVerifyMode] = useState<DynamicVerifyMode>('off')
  const [verifierEnabled, setVerifierEnabled] = useState(false)
  const [attackChainEnabled, setAttackChainEnabled] = useState(false)
  const [codeIntelEnabled, setCodeIntelEnabled] = useState(false)
  const [sourceExtEnabled, setSourceExtEnabled] = useState(false)
  const [oldVulnEnabled, setOldVulnEnabled] = useState(false)
  const [markEnabled, setMarkEnabled] = useState(false)
  const [heuristicEnabled, setHeuristicEnabled] = useState(false)
  const [heuristicLite, setHeuristicLite] = useState(false)
  const [fastEnabled, setFastEnabled] = useState(false)
  const [bypassEnabled, setBypassEnabled] = useState(false)
  const [unconstrainedEnabled, setUnconstrainedEnabled] = useState(true)
  const [guideStep, setGuideStep] = useState<CreateGuideStep | null>(null)
  const [llmModel, setLlmModel] = useState('')
  const [workerHint, setWorkerHint] = useState('')
  const [reconHint, setReconHint] = useState('')
  const [maxSpend, setMaxSpend] = useState('')
  const [continueReview, setContinueReview] = useState(false)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [flowNotice, setFlowNotice] = useState('')
  const [flowFlash, setFlowFlash] = useState<{ id: string; n: number } | null>(null)
  const [busy, setBusy] = useState(false)
  const [uploadingFile, setUploadingFile] = useState<File | null>(null)
  const [error, setError] = useState('')
  const dynamicVerifyEnabled = dynamicVerifyMode !== 'off'
  const { t } = useI18n()
  const labMode = dynamicVerifyMode === 'lab'
  const selectedCustomName = customModes.find((m) => m.id === customModeId)?.name

  useEffect(() => {
    if (!dockerLabBuildEnabled && !verifyTouched && targetKind === 'web') {
      setDynamicVerifyMode('harness')
    }
  }, [dockerLabBuildEnabled, verifyTouched, targetKind])

  useEffect(() => {
    api.listCustomAuditModes().then(setCustomModes).catch(() => setCustomModes([]))
  }, [])

  useEffect(() => {
    if (!createGuideSeen()) setGuideStep('target')
  }, [])

  useEffect(() => {
    if (!initialTargetKind) return
    setTargetKind(initialTargetKind)
    setVerifyTouched(false)
    if (initialTargetKind === 'library' || initialTargetKind === 'mixed') {
      setDynamicVerifyMode('harness')
      setVerifierEnabled(false)
      setManualLab(false)
    } else {
      setDynamicVerifyMode('off')
      setVerifierEnabled(false)
    }
  }, [initialTargetKind])

  function onTargetKindChange(next: TargetKind) {
    setTargetKind(next)
    if (verifyTouched) return
    if (next === 'library' || next === 'mixed') {
      setDynamicVerifyMode('harness')
      setVerifierEnabled(false)
      setManualLab(false)
    } else if (!dockerLabBuildEnabled) {
      setDynamicVerifyMode('harness')
      setVerifierEnabled(false)
    } else {
      setDynamicVerifyMode('off')
      setVerifierEnabled(false)
    }
  }

  function clearFlowCue() {
    setFlowNotice('')
    setFlowFlash(null)
  }

  function blockFlow(id: string, message: string) {
    setFlowNotice(message)
    setFlowFlash((prev) => ({ id, n: (prev?.n ?? 0) + 1 }))
  }

  function toggleNode(id: FlowToggleId) {
    if (id === 'code_intel') {
      clearFlowCue()
      setCodeIntelEnabled((v) => !v)
      return
    }
    if (id === 'verifier') {
      clearFlowCue()
      setVerifyTouched(true)
      setVerifierEnabled((v) => !v)
      return
    }
    if (id === 'attack_chain') {
      clearFlowCue()
      setAttackChainEnabled((v) => !v)
      return
    }
    const applied = applyMiningPathToggle(
      {
        heuristicEnabled,
        heuristicLite,
        fastEnabled,
        bypassEnabled,
        unconstrainedEnabled,
      },
      id,
      { markEnabled, oldVulnEnabled },
    )
    if (!applied) {
      if (id === 'heuristic' && !markEnabled) blockFlow('mark', t('flow.preview.needMark'))
      else if (id === 'bypass' && !oldVulnEnabled) blockFlow('old_vulns', t('flow.preview.needOld'))
      else blockFlow(id, t('flow.preview.keepOne'))
      return
    }
    clearFlowCue()
    setHeuristicEnabled(applied.heuristicEnabled)
    setHeuristicLite(applied.heuristicLite)
    setFastEnabled(applied.fastEnabled)
    setBypassEnabled(applied.bypassEnabled)
    setUnconstrainedEnabled(applied.unconstrainedEnabled)
  }

  function toggleRecon(id: ReconOptionId) {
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
      if (id === 'mark') blockFlow('heuristic', t('flow.preview.markBlocks'))
      else blockFlow('bypass', t('flow.preview.oldBlocks'))
      return
    }
    clearFlowCue()
    setSourceExtEnabled(applied.recon.sourceExtEnabled)
    setOldVulnEnabled(applied.recon.oldVulnEnabled)
    setMarkEnabled(applied.recon.markEnabled)
    setHeuristicEnabled(applied.mining.heuristicEnabled)
    setHeuristicLite(applied.mining.heuristicLite)
    setFastEnabled(applied.mining.fastEnabled)
    setBypassEnabled(applied.mining.bypassEnabled)
    setUnconstrainedEnabled(applied.mining.unconstrainedEnabled)
  }

  function createOpts() {
    if (labMode && !dockerLabBuildEnabled && !manualLabPrompt.trim()) {
      throw new Error(t('comp.create.needManual'))
    }
    const useManual = labMode && (dockerLabBuildEnabled ? manualLab : true)
    return {
      target_kind: targetKind,
      vuln_categories: vulnCategories,
      bounty_focus: bountyFocus,
      custom_audit_mode_id: auditMode === 'custom' ? customModeId : null,
      manual_lab: useManual,
      manual_lab_prompt: useManual ? manualLabPrompt : '',
      verifier_enabled: verifierEnabled,
      attack_chain_enabled: attackChainEnabled,
      code_intel_enabled: codeIntelEnabled,
      dynamic_verify_enabled: dynamicVerifyEnabled,
      dynamic_verify_mode: dynamicVerifyMode,
      recon_source_ext_enabled: sourceExtEnabled,
      recon_old_vuln_enabled: oldVulnEnabled,
      recon_mark_enabled: markEnabled,
      heuristic_enabled: heuristicEnabled,
      heuristic_lite: heuristicLite,
      fast_enabled: fastEnabled,
      bypass_enabled: bypassEnabled,
      unconstrained_enabled: unconstrainedEnabled,
      llm_model: llmModel,
      worker_hint: workerHint,
      recon_hint: reconHint,
      max_llm_spend_usd: parseMaxSpendInput(maxSpend),
      continue_review_on_budget_exhausted: continueReview,
    }
  }

  async function createGithub() {
    if (!url.trim()) return
    if (auditMode === 'custom' && customModeId == null) {
      setError(t('comp.create.needCustom'))
      return
    }
    let opts
    try {
      opts = createOpts()
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e))
      return
    }
    setBusy(true)
    setError('')
    try {
      const project = await api.createGithub(url.trim(), '', auditMode, opts)
      navigate(`/projects/${project.id}`)
    } catch (e) {
      setError(formatApiError(e))
    } finally {
      setBusy(false)
    }
  }

  async function onZip(file: File | null) {
    if (!file) return
    if (auditMode === 'custom' && customModeId == null) {
      setError(t('comp.create.needCustom'))
      return
    }
    let opts
    try {
      opts = createOpts()
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e))
      return
    }
    setBusy(true)
    setUploadingFile(file)
    setError('')
    try {
      const project = await api.uploadZip(file, '', auditMode, opts)
      navigate(`/projects/${project.id}`)
    } catch (e) {
      setError(formatUploadError(e, t('comp.create.zipTimeout')))
    } finally {
      setBusy(false)
      setUploadingFile(null)
    }
  }

  function closeGuide() {
    markCreateGuideSeen()
    setGuideStep(null)
  }

  const guide = guideStep ? (
    <CreateProjectGuide
      step={guideStep}
      onStepChange={setGuideStep}
      onClose={closeGuide}
      dockerLabBuildEnabled={dockerLabBuildEnabled}
    />
  ) : null

  return (
    <div className="w-full space-y-4">
      <div>
        <Link
          to="/"
          className={cn(buttonVariants({ variant: 'ghost', size: 'sm' }), '-ml-2', busy && 'pointer-events-none opacity-50')}
          aria-disabled={busy}
        >
          {t('comp.create.back')}
        </Link>
        <h1 className="mt-1 text-2xl font-semibold">{t('comp.create.title')}</h1>
      </div>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,23rem)_minmax(0,1fr)] lg:items-start lg:gap-x-6 xl:grid-cols-[minmax(0,24rem)_minmax(0,1fr)]">
        <div className="min-w-0 space-y-3 lg:-ml-2">
          <div data-guide-anchor="target">
            <TargetKindSelect value={targetKind} onValueChange={onTargetKindChange} />
          </div>
          <AuditModeDialogButton
            onClick={() => setModeOpen(true)}
            auditMode={auditMode}
            customModeName={selectedCustomName}
            vulnCategories={vulnCategories}
            disabled={busy}
          />
          <AdvancedProjectOptionsButton
            onClick={() => setAdvancedOpen(true)}
            llmModel={llmModel}
            maxSpend={maxSpend}
            continueReview={continueReview}
            workerHint={workerHint}
            reconHint={reconHint}
            disabled={busy}
          />
          <div data-guide-anchor="verify">
            <DynamicVerifyToggle
              mode={dynamicVerifyMode}
              dockerLabBuildEnabled={dockerLabBuildEnabled}
              guideOpen={guideStep === 'verify'}
              onModeChange={(mode) => {
                setVerifyTouched(true)
                setDynamicVerifyMode(mode)
                if (mode === 'lab' && !dockerLabBuildEnabled) {
                  setManualLab(true)
                }
              }}
            />
          </div>
          {labMode && dockerLabBuildEnabled ? (
            <ManualLabToggle
              enabled={manualLab}
              prompt={manualLabPrompt}
              onEnabledChange={setManualLab}
              onPromptChange={setManualLabPrompt}
            />
          ) : null}
          {labMode && !dockerLabBuildEnabled ? (
            <div className="space-y-2">
              <Label htmlFor="create-manual-lab" className="font-medium">
                {t('comp.create.manualLabel')}
              </Label>
              <p className="text-xs leading-relaxed text-muted-foreground">{dockerManualLabHint()}</p>
              <Textarea
                id="create-manual-lab"
                value={manualLabPrompt}
                onChange={(e) => setManualLabPrompt(e.target.value)}
                placeholder={manualLabPlaceholder()}
                rows={4}
                disabled={busy}
              />
            </div>
          ) : null}
        </div>
        <div className="lg:sticky lg:top-20">
          <div className="mb-2 flex justify-end">
            <Button type="button" variant="outline" className="h-7 px-2 text-xs" onClick={() => setGuideStep('target')}>
              {t('guide.open')}
            </Button>
          </div>
          <AuditFlowPreview
            interactive
            notice={flowNotice}
            attention={flowFlash}
            onToggle={toggleNode}
            onReconToggle={toggleRecon}
            sourceExtEnabled={sourceExtEnabled}
            oldVulnEnabled={oldVulnEnabled}
            markEnabled={markEnabled}
            onHeuristicLiteToggle={() => {
              if (!heuristicEnabled) return
              setHeuristicLite((v) => !v)
            }}
            auditMode={auditMode}
            dynamicVerifyEnabled={dynamicVerifyEnabled}
            dynamicVerifyMode={dynamicVerifyMode}
            manualLab={labMode && (dockerLabBuildEnabled ? manualLab : true)}
            dockerLabBuildEnabled={dockerLabBuildEnabled}
            verifierEnabled={verifierEnabled}
            attackChainEnabled={attackChainEnabled}
            codeIntelEnabled={codeIntelEnabled}
            heuristicEnabled={heuristicEnabled}
            heuristicLite={heuristicLite}
            fastEnabled={fastEnabled}
            bypassEnabled={bypassEnabled}
            unconstrainedEnabled={unconstrainedEnabled}
          />
        </div>
      </div>

      {guideStep !== 'mode' && guideStep !== 'advanced' ? guide : null}

      <AuditModeDialog
        open={modeOpen || guideStep === 'mode'}
        onOpenChange={guideStep === 'mode' ? closeGuide : setModeOpen}
        guide={guideStep === 'mode' ? guide : null}
        value={auditMode}
        bountyFocus={bountyFocus}
        onBountyFocusChange={setBountyFocus}
        customModeId={customModeId}
        customModes={customModes}
        customModeName={selectedCustomName}
        onValueChange={setAuditMode}
        onCustomModeIdChange={setCustomModeId}
        vulnCategories={vulnCategories}
        onVulnCategoriesChange={setVulnCategories}
        disabled={busy}
      />

      <div
        className="sticky bottom-0 z-10 -mx-4 space-y-3 border-t border-border bg-background/95 px-4 py-4 backdrop-blur"
        data-guide-anchor="submit"
      >
        {uploadingFile ? <ZipUploadStatus file={uploadingFile} /> : null}
        {error ? <p className="text-sm text-red-300">{error}</p> : null}
        <div className="grid w-full gap-3 md:grid-cols-[minmax(0,1fr)_auto_auto]">
          <Input
            className="w-full"
            placeholder="https://github.com/owner/repo"
            value={url}
            disabled={busy}
            onChange={(e) => setUrl(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void createGithub()
            }}
          />
          <Button disabled={busy} onClick={() => void createGithub()}>
            {t('comp.create.github')}
          </Button>
          <Label className="inline-flex h-8 cursor-pointer items-center justify-center rounded-lg border border-input px-3 text-sm font-medium hover:bg-muted">
            {t('comp.create.zip')}
            <Input
              type="file"
              accept=".zip"
              className="hidden"
              disabled={busy}
              onChange={(e) => {
                void onZip(e.target.files?.[0] || null)
                e.target.value = ''
              }}
            />
          </Label>
        </div>
      </div>

      <AdvancedProjectOptions
        open={advancedOpen || guideStep === 'advanced'}
        onOpenChange={guideStep === 'advanced' ? closeGuide : setAdvancedOpen}
        guide={guideStep === 'advanced' ? guide : null}
        llmModel={llmModel}
        onLlmModelChange={setLlmModel}
        maxSpend={maxSpend}
        onMaxSpendChange={setMaxSpend}
        continueReview={continueReview}
        onContinueReviewChange={setContinueReview}
        workerHint={workerHint}
        onWorkerHintChange={setWorkerHint}
        reconHint={reconHint}
        onReconHintChange={setReconHint}
        disabled={busy}
      />
    </div>
  )
}
