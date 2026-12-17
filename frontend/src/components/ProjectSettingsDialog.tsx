import { useEffect, useState } from 'react'
import { api, formatApiError, type Project } from '../api'
import { DynamicVerifyToggle, normalizeDynamicVerifyMode, type DynamicVerifyMode } from './DynamicVerifyToggle'
import { manualLabHint, manualLabPlaceholder } from './ManualLabFields'
import { dockerManualLabHint } from './dockerLabCopy'
import { MiningPathSelect, ReconOptionSelect, applyReconToggle, type ReconOptionId } from './MiningPathSelect'
import { ProjectModelSelect } from './ProjectModelSelect'
import { MaxSpendField, formatMaxSpendInput, parseMaxSpendInput } from './MaxSpendField'
import { TargetKindSelect } from './TargetKindSelect'
import { VerifierToggle } from './VerifierToggle'
import { AttackChainToggle } from './AttackChainToggle'
import { CodeIntelToggle } from './CodeIntelToggle'
import { ReconHintFields } from './ReconHintFields'
import { WorkerHintFields } from './WorkerHintFields'
import { BountyFocusDialog, BOUNTY_FOCUS_IDS } from './BountyFocusDialog'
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
import { normalizeTargetKind, type TargetKind } from '@/lib/utils'
import { useRuntime } from '@/lib/runtime'
import { useI18n } from '@/i18n'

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
  const [prompt, setPrompt] = useState(project.manual_lab_prompt || '')
  const [targetKind, setTargetKind] = useState<TargetKind>(normalizeTargetKind(project.target_kind))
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
  const [reconHint, setReconHint] = useState(project.recon_hint || '')
  const [maxSpend, setMaxSpend] = useState(formatMaxSpendInput(project.max_llm_spend_usd))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const canEditKind = project.status === 'paused' || project.status === 'completed'

  useEffect(() => {
    if (!open) return
    setPrompt(project.manual_lab_prompt || '')
    setTargetKind(normalizeTargetKind(project.target_kind))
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
    setReconHint(project.recon_hint || '')
    setMaxSpend(formatMaxSpendInput(project.max_llm_spend_usd))
    setError('')
  }, [
    open,
    project.manual_lab_prompt,
    project.target_kind,
    project.dynamic_verify_mode,
    project.dynamic_verify_enabled,
    project.verifier_enabled,
    project.attack_chain_enabled,
    project.code_intel_enabled,
    project.recon_source_ext_enabled,
    project.recon_old_vuln_enabled,
    project.recon_mark_enabled,
    project.heuristic_enabled,
    project.heuristic_lite,
    project.fast_enabled,
    project.bypass_enabled,
    project.unconstrained_enabled,
    project.llm_model,
    project.worker_hint,
    project.bounty_focus,
    project.recon_hint,
    project.max_llm_spend_usd,
  ])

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
      const text = dynamicVerifyMode === 'lab' ? prompt.trim() : ''
      const canEditPaths = project.status === 'paused' || project.status === 'completed'
      const next = await api.updateProject(project.id, {
        manual_lab: Boolean(text),
        manual_lab_prompt: text,
        verifier_enabled: verifier,
        attack_chain_enabled: attackChain,
        ...(canEditPaths
          ? {
              code_intel_enabled: codeIntel,
            }
          : {}),
        dynamic_verify_enabled: dynamicVerifyMode !== 'off',
        dynamic_verify_mode: dynamicVerifyMode,
        llm_model: llmModel.trim(),
        worker_hint: workerHint.trim(),
        ...(project.audit_mode === 'bounty' ? { bounty_focus: bountyFocus } : {}),
        recon_hint: reconHint.trim(),
        max_llm_spend_usd: parseMaxSpendInput(maxSpend),
        ...(canEditKind ? { target_kind: targetKind } : {}),
        ...(canEditPaths
          ? {
              recon_source_ext_enabled: sourceExtEnabled,
              recon_old_vuln_enabled: oldVulnEnabled,
              recon_mark_enabled: markEnabled,
              heuristic_enabled: heuristicEnabled,
              heuristic_lite: heuristicLite,
              fast_enabled: fastEnabled,
              bypass_enabled: bypassEnabled,
              unconstrained_enabled: unconstrainedEnabled,
            }
          : {}),
      })
      onSaved(next)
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
        onClick={() => setOpen(true)}
      >
        {t('comp.settings.btn')}
      </Button>
      <Dialog
        open={open}
        onOpenChange={(next) => {
          if (!next) close()
          else setOpen(true)
        }}
      >
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg" showCloseButton={!saving}>
          <DialogHeader>
            <DialogTitle>{t('comp.settings.title')}</DialogTitle>
            <DialogDescription>
              {t('comp.settings.bodyHead')}
              {dockerLabBuildEnabled ? t('comp.settings.bodyDocker') : t('comp.settings.bodyManual')}
              {t('comp.settings.bodyTail')}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <TargetKindSelect
              value={targetKind}
              onValueChange={setTargetKind}
              disabled={!canEditKind}
            />
            <ProjectModelSelect value={llmModel} onValueChange={setLlmModel} />
            <MaxSpendField value={maxSpend} onChange={setMaxSpend} disabled={saving} />
            <ReconHintFields value={reconHint} onChange={setReconHint} disabled={saving} />
            <CodeIntelToggle
              enabled={codeIntel}
              onEnabledChange={setCodeIntel}
              disabled={project.status !== 'paused' && project.status !== 'completed'}
            />
            <WorkerHintFields value={workerHint} onChange={setWorkerHint} disabled={saving} />
            {project.audit_mode === 'bounty' && <BountyFocusDialog value={bountyFocus} onChange={setBountyFocus} />}
            <ReconOptionSelect
              sourceExtEnabled={sourceExtEnabled}
              oldVulnEnabled={oldVulnEnabled}
              markEnabled={markEnabled}
              disabled={project.status !== 'paused' && project.status !== 'completed'}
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
              disabled={project.status !== 'paused' && project.status !== 'completed'}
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
              onModeChange={setDynamicVerifyMode}
            />
            {dynamicVerifyMode === 'lab' ? (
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
            ) : null}
            <VerifierToggle enabled={verifier} onEnabledChange={setVerifier} />
            <AttackChainToggle enabled={attackChain} onEnabledChange={setAttackChain} />
            {error ? <p className="text-sm text-red-300">{error}</p> : null}
          </div>
          <DialogFooter>
            <Button variant="outline" disabled={saving} onClick={close}>
              {t('common.cancel')}
            </Button>
            <Button disabled={saving} onClick={() => void save()}>
              {saving ? t('comp.settings.saving') : t('common.save')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  )
}
