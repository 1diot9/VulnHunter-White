import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { getBountyScopeRows } from '@/lib/utils'
import { useI18n } from '@/i18n'

export const BOUNTY_FOCUS_IDS = [
  'rce', 'ssti', 'deserialization', 'sqli', 'xml', 'file_ops', 'upload', 'traversal',
  'ssrf', 'disclosure', 'auth', 'idor', 'dos', 'stored_xss', 'csrf', 'secret', 'other',
]

export const DEFAULT_BOUNTY_FOCUS_IDS = BOUNTY_FOCUS_IDS.filter(
  (id) => !['dos', 'csrf', 'idor'].includes(id),
)

export function BountyFocusDialog({ value, onChange }: { value: string[]; onChange: (value: string[]) => void }) {
  const [open, setOpen] = useState(false)
  const { t } = useI18n()
  const rows = getBountyScopeRows().slice(0, BOUNTY_FOCUS_IDS.length)
  return <>
    <Button type="button" variant="outline" size="sm" onClick={() => setOpen(true)}>
      {t('bounty.focus.button')} ({value.length}/{BOUNTY_FOCUS_IDS.length})
    </Button>
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent className="max-h-[85vh] overflow-y-auto max-w-3xl">
        <DialogHeader>
          <DialogTitle>{t('bounty.focus.title')}</DialogTitle>
          <DialogDescription>{t('bounty.focus.description')}</DialogDescription>
        </DialogHeader>
        <div className="flex gap-3">
          <Button type="button" variant="outline" size="sm" onClick={() => onChange([...BOUNTY_FOCUS_IDS])}>{t('bounty.focus.all')}</Button>
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
          {rows.map((row, index) => {
            const id = BOUNTY_FOCUS_IDS[index]
            const checked = value.includes(id)
            return <label key={id} className="flex cursor-pointer items-start gap-2 rounded border p-3 text-sm">
              <input type="checkbox" className="mt-1" checked={checked} disabled={checked && value.length === 1}
                onChange={() => onChange(checked ? value.filter((item) => item !== id) : [...value, id])} />
              <span><span className="font-medium">{row.type}</span>{row.note && <span className="mt-1 block text-xs text-muted-foreground">{row.note}</span>}</span>
            </label>
          })}
        </div>
      </DialogContent>
    </Dialog>
  </>
}
