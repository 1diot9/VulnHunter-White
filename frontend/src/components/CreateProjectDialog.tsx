import { useEffect, useRef, useState } from 'react'
import { api, formatApiError, type CustomAuditMode } from '../api'
import { AuditModeSelect } from './AuditModeSelect'
import { BOUNTY_FOCUS_IDS } from './BountyFocusDialog'
import { AttackChainToggle } from './AttackChainToggle'
import { AuditFlowPreview } from './AuditFlowPreview'
import { DynamicVerifyToggle, type DynamicVerifyMode } from './DynamicVerifyToggle'
import { ManualLabToggle } from './ManualLabFields'
import { MiningPathSelect } from './MiningPathSelect'
import { AdvancedProjectOptions, AdvancedProjectOptionsButton } from './AdvancedProjectOptions'
import { parseMaxTokenUsageInput } from './MaxTokenUsageField'
import { TargetKindSelect } from './TargetKindSelect'
import { VerifierToggle } from './VerifierToggle'
import { CodeIntelToggle } from './CodeIntelToggle'
import { ZipUploadStatus } from './ZipUploadStatus'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { type AuditMode, type TargetKind } from '@/lib/utils'
import { useRuntime } from '@/lib/runtime'
import { useI18n } from '@/i18n'
import { dockerManualLabHint } from './dockerLabCopy'
import { manualLabPlaceholder } from './ManualLabFields'

function formatUploadError(e: unknown, fallback: string): string {
  return formatApiError(e, fallback)
}

type Props = {
  open: boolean
  onOpenChange: (open: boolean) => void
  onCreated: () => void | Promise<void>
  /** Prefill GitHub URL when opening from discovery. */
  initialUrl?: string
  /** Prefill audit target kind when opening from discovery. */
  initialTargetKind?: TargetKind
}

export function CreateProjectDialog({
  open,
  onOpenChange,
  onCreated,
  initialUrl = '',
  initialTargetKind,
}: Props) {
  const { dockerLabBuildEnabled } = useRuntime()
  const [url, setUrl] = useState('')
  const [auditMode, setAuditMode] = useState<AuditMode>('bounty')
  const [bountyFocus, setBountyFocus] = useState<string[]>([...BOUNTY_FOCUS_IDS])
  const [targetKind, setTargetKind] = useState<TargetKind>('web')
  const [verifyTouched, setVerifyTouched] = useState(false)
  const [customModes, setCustomModes] = useState<CustomAuditMode[]>([])
  const [customModeId, setCustomModeId] = useState<number | null>(null)
  const [manualLab, setManualLab] = useState(false)
  const [manualLabPrompt, setManualLabPrompt] = useState('')
  const [dynamicVerifyMode, setDynamicVerifyMode] = useState<DynamicVerifyMode>('off')
  const [verifierEnabled, setVerifierEnabled] = useState(false)
  const [attackChainEnabled, setAttackChainEnabled] = useState(false)
  const [codeIntelEnabled, setCodeIntelEnabled] = useState(false)
  const [heuristicEnabled, setHeuristicEnabled] = useState(true)
  const [heuristicLite, setHeuristicLite] = useState(false)
  const [fastEnabled, setFastEnabled] = useState(false)
  const [bypassEnabled, setBypassEnabled] = useState(false)
  const [unconstrainedEnabled, setUnconstrainedEnabled] = useState(false)
  const [llmModel, setLlmModel] = useState('')
  const [workerHint, setWorkerHint] = useState('')
  const [reconHint, setReconHint] = useState('')
  const [maxTokenUsage, setMaxTokenUsage] = useState('')
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const advancedOpenRef = useRef(false)
  const [busy, setBusy] = useState(false)
  const [uploadingFile, setUploadingFile] = useState<File | null>(null)
  const [error, setError] = useState('')
  const dynamicVerifyEnabled = dynamicVerifyMode !== 'off'
  const { t } = useI18n()
  const labMode = dynamicVerifyMode === 'lab'
  const selectedCustomName = customModes.find((m) => m.id === customModeId)?.name

  useEffect(() => {
    // Docker Desktop default: harness (sandboxes are auto-built).
    if (!dockerLabBuildEnabled && !verifyTouched && targetKind === 'web') {
      setDynamicVerifyMode('harness')
    }
  }, [dockerLabBuildEnabled, verifyTouched, targetKind])

  useEffect(() => {
    advancedOpenRef.current = advancedOpen
  }, [advancedOpen])

  useEffect(() => {
    if (!open) {
      advancedOpenRef.current = false
      setAdvancedOpen(false)
      return
    }
    setError('')
    api.listCustomAuditModes().then(setCustomModes).catch(() => setCustomModes([]))
    const nextUrl = (initialUrl || '').trim()
    if (nextUrl) setUrl(nextUrl)
    if (initialTargetKind) {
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
    }
  }, [open, initialUrl, initialTargetKind])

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

  const close = () => {
    if (busy) return
    onOpenChange(false)
  }

  function createOpts() {
    if (labMode && !dockerLabBuildEnabled && !manualLabPrompt.trim()) {
      throw new Error(t('comp.create.needManual'))
    }
    const useManual = labMode && (dockerLabBuildEnabled ? manualLab : true)
    return {
      target_kind: targetKind,
      bounty_focus: bountyFocus,
      custom_audit_mode_id: auditMode === 'custom' ? customModeId : null,
      manual_lab: useManual,
      manual_lab_prompt: useManual ? manualLabPrompt : '',
      verifier_enabled: verifierEnabled,
      attack_chain_enabled: attackChainEnabled,
      code_intel_enabled: codeIntelEnabled,
      dynamic_verify_enabled: dynamicVerifyEnabled,
      dynamic_verify_mode: dynamicVerifyMode,
      heuristic_enabled: heuristicEnabled,
      heuristic_lite: heuristicLite,
      fast_enabled: fastEnabled,
      bypass_enabled: bypassEnabled,
      unconstrained_enabled: unconstrainedEnabled,
      llm_model: llmModel,
      worker_hint: workerHint,
      recon_hint: reconHint,
      max_token_usage: parseMaxTokenUsageInput(maxTokenUsage),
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
      await api.createGithub(url.trim(), '', auditMode, opts)
      setUrl('')
      onOpenChange(false)
      await onCreated()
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
      await api.uploadZip(file, '', auditMode, opts)
      onOpenChange(false)
      await onCreated()
    } catch (e) {
      setError(formatUploadError(e, t('comp.create.zipTimeout')))
    } finally {
      setBusy(false)
      setUploadingFile(null)
    }
  }

  return (
    <>
      <Dialog
        open={open}
        onOpenChange={(next) => {
          if (advancedOpenRef.current && !next) return
          if (next) onOpenChange(true)
          else close()
        }}
      >
      <DialogContent
        className="flex max-h-[min(90vh,56rem)] w-full max-w-[calc(100%-2rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-5xl"
        showCloseButton={!busy}
      >
        <DialogHeader className="shrink-0 border-b border-border px-5 py-4 pr-12">
          <DialogTitle>{t('comp.create.title')}</DialogTitle>
          <DialogDescription>
            {t('comp.create.body')}
          </DialogDescription>
        </DialogHeader>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
          <div className="grid gap-4 xl:grid-cols-[minmax(0,26rem)_minmax(0,1fr)] xl:items-start">
            <div className="space-y-3">
              <TargetKindSelect value={targetKind} onValueChange={onTargetKindChange} />
              <AuditModeSelect
                value={auditMode}
                bountyFocus={bountyFocus}
                onBountyFocusChange={setBountyFocus}
                customModeId={customModeId}
                customModes={customModes}
                customModeName={selectedCustomName}
                onValueChange={setAuditMode}
                onCustomModeIdChange={setCustomModeId}
              />
              <AdvancedProjectOptionsButton
                onClick={() => setAdvancedOpen(true)}
                llmModel={llmModel}
                maxTokenUsage={maxTokenUsage}
                workerHint={workerHint}
                reconHint={reconHint}
                disabled={busy}
              />
              <CodeIntelToggle enabled={codeIntelEnabled} onEnabledChange={setCodeIntelEnabled} />
              <MiningPathSelect
                heuristicEnabled={heuristicEnabled}
                heuristicLite={heuristicLite}
                fastEnabled={fastEnabled}
                bypassEnabled={bypassEnabled}
                unconstrainedEnabled={unconstrainedEnabled}
                onChange={({
                  heuristicEnabled: nextH,
                  heuristicLite: nextL,
                  fastEnabled: nextF,
                  bypassEnabled: nextB,
                  unconstrainedEnabled: nextU,
                }) => {
                  setHeuristicEnabled(nextH)
                  setHeuristicLite(nextL)
                  setFastEnabled(nextF)
                  setBypassEnabled(nextB)
                  setUnconstrainedEnabled(nextU)
                }}
              />
              <DynamicVerifyToggle
                mode={dynamicVerifyMode}
                dockerLabBuildEnabled={dockerLabBuildEnabled}
                onModeChange={(mode) => {
                  setVerifyTouched(true)
                  setDynamicVerifyMode(mode)
                  if (mode === 'lab' && !dockerLabBuildEnabled) {
                    setManualLab(true)
                  }
                }}
              />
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
              <VerifierToggle
                enabled={verifierEnabled}
                onEnabledChange={(enabled) => {
                  setVerifyTouched(true)
                  setVerifierEnabled(enabled)
                }}
              />
              <AttackChainToggle enabled={attackChainEnabled} onEnabledChange={setAttackChainEnabled} />
            </div>
            <AuditFlowPreview
              className="xl:sticky xl:top-0"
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
        <div className="shrink-0 space-y-3 border-t border-border bg-muted/50 px-5 py-4">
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
        </DialogContent>
      </Dialog>
      <AdvancedProjectOptions
        open={advancedOpen}
        onOpenChange={setAdvancedOpen}
        llmModel={llmModel}
        onLlmModelChange={setLlmModel}
        maxTokenUsage={maxTokenUsage}
        onMaxTokenUsageChange={setMaxTokenUsage}
        workerHint={workerHint}
        onWorkerHintChange={setWorkerHint}
        reconHint={reconHint}
        onReconHintChange={setReconHint}
        disabled={busy}
      />
    </>
  )
}
