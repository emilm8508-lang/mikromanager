import { useRef, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { dellApi, windowsApi, credentialsApi, DellServerOut, DellHealth, DellServerInput, DellVendor } from '../lib/api'
import { Card, CardHeader, CardContent } from '../components/ui/Card'
import { Button } from '../components/ui/Button'
import { Badge } from '../components/ui/Badge'
import { Modal } from '../components/ui/Modal'
import { Input } from '../components/ui/Input'
import { Server, Plus, Trash2, RefreshCw, ChevronDown, ChevronUp, KeyRound, Pencil, Search } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { VulnScanStatusPanel } from '../components/VulnScanStatusPanel'
import { healthBadgeVariant, VENDOR_LABELS, COMPONENT_ICONS, ComponentTile, DELL_COMPONENT_KEYS } from '../components/DellHealthTile'
import { DellServerDetail, DellSummaryStats } from '../components/DellServerDetail'
import { askConfirm } from '../lib/dialogs'

interface DellScanEvent {
  type: 'phase' | 'progress' | 'done' | 'result' | 'error'
  phase?: string
  completed?: number
  total?: number
  ip?: string
  detail?: string | null
  message?: string
}

function DellScanProgressBar({ phase, completed, total, ip }: { phase: string; completed: number; total: number; ip: string | null }) {
  const { t } = useTranslation()
  const pct = total > 0 ? Math.round((completed / total) * 100) : 0
  return (
    <div className="space-y-1.5 bg-slate-50 border border-slate-200 rounded-lg p-3">
      <div className="flex items-center justify-between text-xs">
        <span className="text-slate-700">{t(`dell.scanPhase.${phase}`, phase)}{ip && <span className="text-slate-500 font-mono"> — {ip}</span>}</span>
        <span className="text-slate-600 font-mono">{completed}/{total} ({pct}%)</span>
      </div>
      <div className="h-1.5 bg-slate-100 rounded-full overflow-hidden">
        <div className="h-full bg-indigo-500 transition-all duration-300" style={{ width: `${pct}%` }} />
      </div>
    </div>
  )
}

function DiscoverPanel() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [scanning, setScanning] = useState(false)
  const [scanPhase, setScanPhase] = useState<string | null>(null)
  const [scanProgress, setScanProgress] = useState({ completed: 0, total: 0 })
  const [scanIp, setScanIp] = useState<string | null>(null)
  const [skipNotes, setSkipNotes] = useState<Array<{ ip: string; detail: string }>>([])
  const esRef = useRef<EventSource | null>(null)

  const runDiscoverStream = () => {
    setScanning(true)
    setScanPhase(null)
    setScanProgress({ completed: 0, total: 0 })
    setScanIp(null)
    setSkipNotes([])
    const es = new EventSource('/api/dell/discover-stream')
    esRef.current = es
    es.onmessage = (e) => {
      const ev: DellScanEvent = JSON.parse(e.data)
      if (ev.type === 'phase') {
        setScanPhase(ev.phase ?? null)
        setScanProgress({ completed: 0, total: ev.total ?? 0 })
        setScanIp(null)
      } else if (ev.type === 'progress') {
        setScanPhase(ev.phase ?? null)
        setScanProgress({ completed: ev.completed ?? 0, total: ev.total ?? 0 })
        setScanIp(ev.ip ?? null)
        // dell_local_discovery's "detail" explains WHY a known Windows host
        // wasn't registered as a Dell server (e.g. neither iDRAC Service
        // Module nor RACADM reachable) — without this it silently vanished,
        // exactly the confusion the user hit ("nie wiem czy jest dostępny").
        // dell_network_discovery's "detail" is set when a real Redfish BMC
        // was found but isn't Dell (HP/Lenovo/Fujitsu/etc — not yet
        // supported), so it's surfaced here instead of silently registered
        // with the wrong vendor's default credential.
        if ((ev.phase === 'dell_local_discovery' || ev.phase === 'dell_network_discovery') && ev.detail && ev.ip) {
          setSkipNotes(prev => [...prev, { ip: ev.ip!, detail: ev.detail! }])
        }
      } else if (ev.type === 'result' || ev.type === 'error') {
        es.close()
        esRef.current = null
        setScanning(false)
        qc.invalidateQueries({ queryKey: ['dell-servers'] })
      }
    }
    es.onerror = () => {
      es.close()
      esRef.current = null
      setScanning(false)
      qc.invalidateQueries({ queryKey: ['dell-servers'] })
    }
  }

  return (
    <div className="space-y-2">
      <Button variant="secondary" onClick={runDiscoverStream} disabled={scanning}>
        <Search size={13} className={scanning ? 'animate-spin' : ''} />
        {t('dell.scanNow')}
      </Button>
      {scanning && (
        <DellScanProgressBar phase={scanPhase ?? ''} completed={scanProgress.completed} total={scanProgress.total} ip={scanIp} />
      )}
      {skipNotes.length > 0 && (
        <div className="bg-amber-50 border border-amber-200 rounded-lg p-3 space-y-1">
          <p className="text-xs font-semibold text-amber-800">{t('dell.skipNotesTitle')}</p>
          {skipNotes.map((n, i) => (
            <p key={i} className="text-xs text-amber-700">
              <span className="font-mono">{n.ip}</span>: {n.detail}
            </p>
          ))}
        </div>
      )}
    </div>
  )
}

function ServerForm({ initial, onSave, onCancel }: {
  initial?: DellServerOut
  onSave: (data: DellServerInput) => void
  onCancel: () => void
}) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { data: windowsHostsData } = useQuery({ queryKey: ['windows-hosts'], queryFn: windowsApi.hosts })
  const windowsHosts = windowsHostsData?.hosts ?? []
  const { data: creds = [] } = useQuery({ queryKey: ['credentials'], queryFn: credentialsApi.list })

  const [form, setForm] = useState({
    name: initial?.name ?? '',
    vendor: (initial?.vendor ?? 'dell') as DellVendor,
    idrac_ip: initial?.idrac_ip ?? '',
    idrac_port: initial?.idrac_port ?? 443,
    redfish_host_header: initial?.redfish_host_header ?? '',
    windows_host_id: initial?.windows_host_id != null ? String(initial.windows_host_id) : '',
    credential_id: initial?.credential_id != null ? String(initial.credential_id) : '',
  })

  // No safe universal default for every vendor — HP's iLO5+ generates a
  // random per-unit password, there's nothing sensible to offer. Only
  // Dell (root/calvin) and Fujitsu (admin/admin) have one.
  const defaultCred: Record<string, { username: string; password: string } | null> = {
    dell: { username: 'root', password: 'calvin' },
    fujitsu: { username: 'admin', password: 'admin' },
    hp: null, lenovo: null,
  }
  const vendorDefault = defaultCred[form.vendor ?? 'dell']

  const quickAddCred = useMutation({
    mutationFn: () => {
      if (!vendorDefault) throw new Error('no default credential for this vendor')
      return credentialsApi.create({
        name: `iDRAC/BMC (domyślne ${vendorDefault.username}/${vendorDefault.password})`,
        username: vendorDefault.username, password: vendorDefault.password,
      })
    },
    onSuccess: (cred) => {
      qc.invalidateQueries({ queryKey: ['credentials'] })
      setForm(f => ({ ...f, credential_id: String(cred.id) }))
    },
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    onSave({
      name: form.name || undefined,
      vendor: form.vendor,
      idrac_ip: form.idrac_ip || undefined,
      idrac_port: form.idrac_port,
      redfish_host_header: form.redfish_host_header.trim(),
      windows_host_id: form.windows_host_id ? parseInt(form.windows_host_id) : null,
      credential_id: form.credential_id ? parseInt(form.credential_id) : null,
    })
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <Input label={t('dell.nameLabel')} value={form.name}
        onChange={e => setForm(f => ({ ...f, name: e.target.value }))}
        placeholder={t('dell.namePlaceholder') as string} />

      <div>
        <label className="block text-xs font-medium text-slate-600 mb-1">{t('dell.vendorLabel')}</label>
        <select
          value={form.vendor ?? 'dell'}
          onChange={e => setForm(f => ({ ...f, vendor: e.target.value as DellVendor }))}
          className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-700 bg-white"
        >
          <option value="dell">Dell (iDRAC)</option>
          <option value="hp">HP / HPE (iLO)</option>
          <option value="fujitsu">Fujitsu (iRMC)</option>
          <option value="lenovo">Lenovo (XCC)</option>
        </select>
      </div>

      <div className="grid grid-cols-2 gap-3">
        <Input label={t('dell.idracIpLabel')} value={form.idrac_ip}
          onChange={e => setForm(f => ({ ...f, idrac_ip: e.target.value }))}
          placeholder="192.168.1.50" />
        <Input label={t('dell.idracPortLabel')} type="number" value={form.idrac_port}
          onChange={e => setForm(f => ({ ...f, idrac_port: parseInt(e.target.value) || 443 }))} />
      </div>
      <p className="text-[11px] text-slate-500 -mt-2">{t('dell.idracIpHint')}</p>

      <div>
        <Input label={t('dell.hostHeaderLabel')} value={form.redfish_host_header}
          onChange={e => setForm(f => ({ ...f, redfish_host_header: e.target.value }))}
          placeholder="169.254.1.1" />
        <p className="text-[11px] text-slate-500 mt-1">{t('dell.hostHeaderHint')}</p>
      </div>

      <div>
        <label className="block text-xs font-medium text-slate-600 mb-1">{t('dell.windowsHostLabel')}</label>
        <select
          value={form.windows_host_id}
          onChange={e => setForm(f => ({ ...f, windows_host_id: e.target.value }))}
          className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-700 bg-white"
        >
          <option value="">{t('dell.windowsHostNone')}</option>
          {windowsHosts.map(h => (
            <option key={h.id} value={h.id}>{h.hostname || h.ip}</option>
          ))}
        </select>
        <p className="text-[11px] text-slate-500 mt-1">{t('dell.windowsHostHint')}</p>
      </div>

      <div>
        <label className="block text-xs font-medium text-slate-600 mb-1">{t('dell.credentialLabel')}</label>
        <div className="flex items-center gap-2">
          <select
            value={form.credential_id}
            onChange={e => setForm(f => ({ ...f, credential_id: e.target.value }))}
            className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-700 bg-white"
          >
            <option value="">
              {vendorDefault ? t('dell.credentialDefault') : t('dell.credentialNoDefault')}
            </option>
            {creds.map(c => <option key={c.id} value={c.id}>{c.name} ({c.username})</option>)}
          </select>
          {vendorDefault && (
            <Button type="button" variant="secondary" size="sm" onClick={() => quickAddCred.mutate()} disabled={quickAddCred.isPending}>
              <KeyRound size={12} /> {vendorDefault.username}/{vendorDefault.password}
            </Button>
          )}
        </div>
        <p className="text-[11px] text-slate-500 mt-1">
          {vendorDefault ? t('dell.credentialHint') : t('dell.credentialHintNoDefault')}
        </p>
      </div>

      <div className="flex gap-2 justify-end pt-2">
        <Button type="button" variant="ghost" onClick={onCancel}>{t('common.cancel')}</Button>
        <Button type="submit" variant="primary">{t('common.save')}</Button>
      </div>
    </form>
  )
}

function SelLogSection({ serverId }: { serverId: number }) {
  const { t } = useTranslation()
  const { data: entries = [] } = useQuery({
    queryKey: ['dell-sel', serverId],
    queryFn: () => dellApi.sel(serverId),
  })

  return (
    <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 space-y-2">
      <p className="text-xs font-semibold text-slate-700">{t('dell.selTitle')}</p>
      {entries.length === 0 ? (
        <p className="text-xs text-slate-400">{t('dell.noSelEntries')}</p>
      ) : (
        <div className="space-y-1 max-h-64 overflow-y-auto">
          {entries.map(e => (
            <div key={e.id} className="flex items-start gap-2 text-xs bg-white border border-slate-200 rounded px-2 py-1.5">
              <Badge variant={healthBadgeVariant(e.severity as DellHealth)} className="text-[10px] shrink-0">
                {e.severity || '—'}
              </Badge>
              <span className="text-slate-700 flex-1">{e.message}</span>
              {e.logged_at && <span className="text-slate-400 font-mono shrink-0">{new Date(e.logged_at).toLocaleString()}</span>}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function ServerCard({ server, onEdit }: { server: DellServerOut; onEdit: () => void }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [showSel, setShowSel] = useState(false)
  const [showDetail, setShowDetail] = useState(false)

  const check = useMutation({
    mutationFn: () => dellApi.check(server.id),
    onSuccess: () => setTimeout(() => qc.invalidateQueries({ queryKey: ['dell-servers'] }), 8000),
  })

  const remove = useMutation({
    mutationFn: () => dellApi.delete(server.id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['dell-servers'] }),
  })

  const components = server.components || {}

  return (
    <div className="border border-slate-200 rounded-lg p-3 space-y-3">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div>
          <button onClick={() => setShowDetail(true)} className="font-mono text-sm text-slate-800 hover:text-indigo-600 hover:underline">
            {server.name || server.service_tag || server.idrac_ip}
          </button>
          {server.model && <span className="text-xs text-slate-500 ml-2">{server.model}</span>}
          <Badge variant="gray" className="text-[10px] ml-2">{VENDOR_LABELS[server.vendor ?? 'dell'] ?? server.vendor}</Badge>
          {server.access_method && (
            <Badge variant="blue" className="text-[10px] ml-2">{t(`dell.accessMethod.${server.access_method}`)}</Badge>
          )}
        </div>
        {server.health_rollup && (
          <Badge variant={healthBadgeVariant(server.health_rollup)} className="text-xs">
            {t('dell.overallHealth')}: {server.health_rollup}
          </Badge>
        )}
      </div>

      <div className="flex flex-wrap gap-2 bg-slate-50 border border-slate-200 rounded-xl p-2">
        {DELL_COMPONENT_KEYS.map(k => (
          <ComponentTile key={k} label={t(`dell.component.${k}`) as string}
            value={(components[k] as DellHealth) ?? null} Icon={COMPONENT_ICONS[k]} />
        ))}
      </div>

      <DellSummaryStats details={server.details} />

      <div className="flex items-center justify-between flex-wrap gap-2 text-xs text-slate-500">
        <div>
          {server.last_check_at && <span>{t('dell.lastCheck')}: {new Date(server.last_check_at).toLocaleString()}</span>}
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="secondary" onClick={() => setShowDetail(true)}>{t('dellDetail.open')}</Button>
          <Button size="sm" variant="secondary" onClick={() => check.mutate()} disabled={check.isPending}>
            <RefreshCw size={12} className={check.isPending ? 'animate-spin' : ''} /> {t('dell.checkNow')}
          </Button>
          <Button size="sm" variant="secondary" onClick={onEdit}><Pencil size={12} /></Button>
          <Button size="sm" variant="secondary" onClick={() => setShowSel(s => !s)}>
            {showSel ? <ChevronUp size={12} /> : <ChevronDown size={12} />} {t('dell.selToggle')}
          </Button>
          <Button size="sm" variant="danger" onClick={async () => { if (await askConfirm(t('dell.deleteConfirm') as string)) remove.mutate() }}>
            <Trash2 size={12} />
          </Button>
        </div>
      </div>

      {showSel && <SelLogSection serverId={server.id} />}

      <Modal open={showDetail} onClose={() => setShowDetail(false)} className="max-w-6xl"
        title={`${server.name || server.service_tag || server.idrac_ip}${server.model ? ` — ${server.model}` : ''}`}>
        <div className="max-h-[78vh] overflow-y-auto pr-1 space-y-3">
          <DellServerDetail details={server.details} serverId={server.id} />
          <SelLogSection serverId={server.id} />
        </div>
      </Modal>

      {server.last_status === 'error' && server.last_error && (
        <p className="text-xs text-red-600">{server.last_error}</p>
      )}
    </div>
  )
}

export function DellServers() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { data: servers = [], isLoading } = useQuery({
    queryKey: ['dell-servers'],
    queryFn: dellApi.servers,
    refetchInterval: 30_000,
  })

  const [modal, setModal] = useState<'add' | 'edit' | null>(null)
  const [editing, setEditing] = useState<DellServerOut | null>(null)

  const add = useMutation({
    mutationFn: dellApi.add,
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['dell-servers'] }); setModal(null) },
  })

  const update = useMutation({
    mutationFn: ({ id, data }: { id: number; data: DellServerInput }) => dellApi.update(id, data),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['dell-servers'] }); setModal(null) },
  })

  const checkAll = useMutation({
    // Redfish GET / local iDRAC-Service-Module query, same read-only
    // per-server check as ServerCard's own "Sprawdź teraz" — safe to fan
    // out to every server at once, nothing here writes to the hardware.
    mutationFn: () => Promise.all(servers.map(s => dellApi.check(s.id))),
    onSuccess: () => setTimeout(() => qc.invalidateQueries({ queryKey: ['dell-servers'] }), 8000),
  })

  return (
    <div className="p-6 space-y-4 max-w-5xl">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Server size={20} className="text-indigo-600" />
          <h1 className="text-lg font-semibold text-slate-900">{t('nav.dellServers')}</h1>
        </div>
        <Button variant="primary" onClick={() => setModal('add')}>
          <Plus size={16} /> {t('common.add')}
        </Button>
      </div>
      <p className="text-sm text-slate-500 -mt-2">{t('dell.subtitle')}</p>

      {/* One shared "scan everything" trigger (CVE + Linux/Windows/Dell
          discovery + Mikrotik/Cisco RouterOS refresh), same component as
          Scanner/Vulnerabilities — sits above this page's OWN narrower
          "just Dell, from already-known Windows hosts/ports" button below. */}
      <VulnScanStatusPanel hint={t('dell.fullScanHintText') as string} />

      <DiscoverPanel />

      <Card>
        <CardHeader className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-700">{t('dell.serversTitle')}</h2>
          {servers.length > 0 && (
            <Button size="sm" variant="secondary" onClick={() => checkAll.mutate()} disabled={checkAll.isPending}>
              <RefreshCw size={12} className={checkAll.isPending ? 'animate-spin' : ''} /> {t('dell.checkAllNow', { count: servers.length })}
            </Button>
          )}
        </CardHeader>
        <CardContent className="space-y-2">
          {isLoading ? (
            <p className="text-sm text-slate-500">{t('common.loading')}</p>
          ) : servers.length === 0 ? (
            <p className="text-sm text-slate-500">{t('dell.noServers')}</p>
          ) : (
            servers.map(s => (
              <ServerCard key={s.id} server={s} onEdit={() => { setEditing(s); setModal('edit') }} />
            ))
          )}
        </CardContent>
      </Card>

      <Modal open={modal === 'add'} onClose={() => setModal(null)} title={t('dell.addTitle')}>
        <ServerForm onSave={data => add.mutate(data)} onCancel={() => setModal(null)} />
      </Modal>

      <Modal open={modal === 'edit'} onClose={() => setModal(null)} title={t('dell.editTitle')}>
        {editing && (
          <ServerForm initial={editing}
            onSave={data => update.mutate({ id: editing.id, data })}
            onCancel={() => setModal(null)} />
        )}
      </Modal>
    </div>
  )
}
