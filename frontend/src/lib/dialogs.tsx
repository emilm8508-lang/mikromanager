import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'

// 3.95.1: the app's own confirm / prompt / message dialogs instead of the browser's window.confirm / prompt / alert. Once the user ticks the
// browser's "prevent this page from creating additional dialogs", every window.confirm returns false at once without showing anything - seen:
// Central's update and restart commands silently did nothing. These dialogs cannot be switched off that way.
//
//   if (!(await askConfirm(text))) return          // true = confirmed
//   const reason = await askText(text)              // null = cancelled (like window.prompt)
//   showMessage(text)                                // fire and forget (like window.alert)
//
// <DialogHost /> is mounted once at the root (main.tsx); the dialogs are queued, one shown at a time.

type Req =
  | { kind: 'confirm'; text: string; resolve: (v: boolean) => void }
  | { kind: 'text'; text: string; initial: string; password: boolean; resolve: (v: string | null) => void }
  | { kind: 'message'; text: string; resolve: (v: void) => void }

let queue: Req[] = []
let notify: (() => void) | null = null

function push(r: Req) {
  queue = [...queue, r]
  if (notify) notify()
  else if (r.kind === 'confirm') r.resolve(window.confirm(r.text))           // no host mounted (should not happen): the browser's own
  else if (r.kind === 'text') r.resolve(window.prompt(r.text, r.initial))
  else { window.alert(r.text); r.resolve() }
}

export function askConfirm(text: string): Promise<boolean> {
  return new Promise(resolve => push({ kind: 'confirm', text, resolve }))
}

export function askText(text: string, initial = '', opts: { password?: boolean } = {}): Promise<string | null> {
  return new Promise(resolve => push({ kind: 'text', text, initial, password: !!opts.password, resolve }))
}

export function showMessage(text: string): Promise<void> {
  return new Promise(resolve => push({ kind: 'message', text: String(text), resolve }))
}

export function DialogHost() {
  const { t } = useTranslation()
  const [, setTick] = useState(0)
  const [value, setValue] = useState('')
  const okRef = useRef<HTMLButtonElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    notify = () => setTick(n => n + 1)
    if (queue.length) setTick(n => n + 1)
    return () => { notify = null }
  }, [])

  const cur = queue[0]

  useEffect(() => {
    if (!cur) return
    if (cur.kind === 'text') { setValue(cur.initial); setTimeout(() => inputRef.current?.focus(), 0) }
    else setTimeout(() => okRef.current?.focus(), 0)
  }, [cur])

  if (!cur) return null

  const close = (ok: boolean) => {
    queue = queue.slice(1)
    if (cur.kind === 'confirm') cur.resolve(ok)
    else if (cur.kind === 'text') cur.resolve(ok ? value : null)
    else cur.resolve()
    setTick(n => n + 1)
  }

  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center" role="dialog" aria-modal="true"
      onKeyDown={e => { if (e.key === 'Escape') { e.stopPropagation(); close(cur.kind === 'message') } }}>
      <div className="absolute inset-0 bg-slate-900/40 backdrop-blur-sm" onClick={() => close(cur.kind === 'message')} />
      <form className="relative bg-white border border-slate-200 rounded-xl shadow-2xl w-full max-w-md mx-4 p-5 space-y-4"
        onSubmit={e => { e.preventDefault(); close(true) }}>
        <p className="text-sm text-slate-800 whitespace-pre-line break-words">{cur.text}</p>
        {cur.kind === 'text' && (
          <input ref={inputRef} type={cur.password ? 'password' : 'text'} value={value} onChange={e => setValue(e.target.value)}
            className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500" />
        )}
        <div className="flex justify-end gap-2">
          {cur.kind !== 'message' && (
            <button type="button" onClick={() => close(false)}
              className="px-3 py-1.5 text-sm rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50">
              {cur.kind === 'confirm' ? t('common.no') : t('common.cancel')}
            </button>
          )}
          <button ref={okRef} type="submit" className="px-3 py-1.5 text-sm rounded-lg bg-indigo-600 text-white hover:bg-indigo-700">
            {cur.kind === 'confirm' ? t('common.yes') : 'OK'}
          </button>
        </div>
      </form>
    </div>
  )
}
