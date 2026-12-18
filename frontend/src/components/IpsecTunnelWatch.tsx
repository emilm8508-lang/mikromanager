import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Settings } from 'lucide-react'
import { centralApi, type CentralTunnelStatus } from '../lib/api'
import { formatBytes } from '../lib/utils'
import { Modal } from './ui/Modal'
import { Button } from './ui/Button'

const when = (s: string | null) => (s ? new Date(s).toLocaleString() : '—')

// 3.97: whether traffic passes through a site-to-site IPsec tunnel (backend/services/ipsec_watch.py), and how it is watched. The
// settings go to the agent as an operation; the row shows them after the agent's next report.
export function IpsecTunnelWatch({ tenant, tunnel }: { tenant: string; tunnel: CentralTunnelStatus }) {
  const { t } = useTranslation()
  const w = tunnel.ipsec
  const [open, setOpen] = useState(false)
  const [watch, setWatch] = useState(true)
  const [idle, setIdle] = useState(120)
  const [always, setAlways] = useState(false)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  if (!w) return <span className="text-xs text-slate-400">—</span>

  const show = () => {
    setWatch(w.settings.watch); setIdle(w.settings.idle_min); setAlways(w.settings.always); setMsg(null); setOpen(true)
  }
  const save = async () => {
    setBusy(true)
    try {
      await centralApi.requestAssetOp(tenant, {
        op: 'tunnel_watch', device: tunnel.device_name, tunnel: tunnel.tunnel_name, watch, idle_min: Math.min(10080, Math.max(0, Math.round(idle) || 0)), always,
      })
      setMsg({ ok: true, text: t('ipsecWatch.sent') })
    } catch (e) {
      setMsg({ ok: false, text: (e as Error).message })
    } finally {
      setBusy(false)
    }
  }
  const tone = w.traffic === 'ok' ? 'bg-green-100 text-green-700' : w.traffic === 'none' ? 'bg-slate-100 text-slate-600' : 'bg-red-100 text-red-700'
  return (
    <div className="flex items-start gap-2 text-xs">
      <div>
        <span className={`px-1.5 py-0.5 rounded ${tone}`} title={t(`ipsecWatch.hint.${w.traffic}`)}>{t(`ipsecWatch.traffic.${w.traffic}`)}</span>
        {!w.settings.watch && <span className="ml-1 text-slate-400">{t('ipsecWatch.off')}</span>}
        <div className="text-slate-500 mt-1">
          ↓ {formatBytes(w.bytes_in)} ({when(w.last_in)}) · ↑ {formatBytes(w.bytes_out)} ({when(w.last_out)})
        </div>
      </div>
      <button onClick={show} title={t('ipsecWatch.settings')} aria-label={t('ipsecWatch.settings')} className="text-slate-400 hover:text-slate-700"><Settings size={14} /></button>
      <Modal open={open} onClose={() => setOpen(false)} title={`${tunnel.tunnel_name} — ${tunnel.device_name}`}>
        <div className="p-5 space-y-3 text-sm text-slate-700">
          <p className="text-xs text-slate-500">{t('ipsecWatch.remote')}: {w.remote} · {t('ipsecWatch.checked')}: {when(w.checked_at)}</p>
          <ul className="text-xs font-mono">
            {w.policies.map((p, i) => <li key={i} className={p.up ? '' : 'text-slate-400'}>{p.src} → {p.dst} {p.up ? '✓' : '✗'}</li>)}
          </ul>
          <p className="text-xs">{t(`ipsecWatch.hint.${w.traffic}`)}</p>
          <label className="flex items-center gap-2"><input type="checkbox" checked={watch} onChange={e => setWatch(e.target.checked)} /> {t('ipsecWatch.watch')}</label>
          <label className="block">
            {t('ipsecWatch.idle')}
            <input type="number" min={0} max={10080} value={idle} onChange={e => setIdle(Number(e.target.value))} disabled={!watch}
              className="ml-2 w-24 border border-slate-300 rounded px-2 py-1" />
          </label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={always} onChange={e => setAlways(e.target.checked)} disabled={!watch} /> {t('ipsecWatch.always')}</label>
          {msg && <p className={msg.ok ? 'text-green-700 text-xs' : 'text-red-700 text-xs'}>{msg.text}</p>}
          <Button size="sm" onClick={save} disabled={busy}>{t('common.save')}</Button>
        </div>
      </Modal>
    </div>
  )
}
