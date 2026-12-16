import { useMemo, useRef, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { linuxApi, credentialsApi, LinuxHostOut } from '../lib/api'
import { Card, CardHeader, CardContent } from '../components/ui/Card'
import {
  fromLinux, SrvSummary, SrvSectionView, NewGroupButton, GroupActionModal, HostDrawer, useSections,
  type SrvHost, type SrvSection, type GroupActionRequest,
} from '../components/ServerBoard'
import { Button } from '../components/ui/Button'
import { Badge } from '../components/ui/Badge'
import { RunScriptModal } from '../components/RunScriptModal'
import { HostServices } from '../components/HostServices'
import { HostProcesses } from '../components/HostProcesses'
import { VulnScanStatusPanel } from '../components/VulnScanStatusPanel'
import {
  TerminalSquare, RefreshCw, Download, AlertTriangle, CheckCircle2, Terminal,
  ChevronDown, ChevronUp, HardDrive, MemoryStick, Power, ListChecks, Cpu,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { formatBytes } from '../lib/utils'
import { HostLink } from '../components/HostLink'
import { askConfirm, askText, showMessage } from '../lib/dialogs'

interface ScanProgressEvent {
  type: 'phase' | 'progress' | 'done' | 'result' | 'error'
  phase?: string
  completed?: number
  total?: number
  ip?: string
  detail?: string | null
  message?: string
}

function ScanProgressBar({ phase, completed, total, ip }: { phase: string; completed: number; total: number; ip: string | null }) {
  const { t } = useTranslation()
  const pct = total > 0 ? Math.round((completed / total) * 100) : 0
  return (
    <div className="space-y-1.5 bg-slate-50 border border-slate-200 rounded-lg p-3">
      <div className="flex items-center justify-between text-xs">
        <span className="text-slate-700">{t(`linux.scanPhase.${phase}`, phase)}{ip && <span className="text-slate-500 font-mono"> — {ip}</span>}</span>
        <span className="text-slate-600 font-mono">{completed}/{total} ({pct}%)</span>
      </div>
      <div className="h-1.5 bg-slate-100 rounded-full overflow-hidden">
        <div className="h-full bg-indigo-500 transition-all duration-300" style={{ width: `${pct}%` }} />
      </div>
    </div>
  )
}

function SettingsPanel() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { data: settings } = useQuery({ queryKey: ['linux-settings'], queryFn: linuxApi.getSettings })
  const { data: creds = [] } = useQuery({ queryKey: ['credentials'], queryFn: credentialsApi.list })
  const [selected, setSelected] = useState<string>('')

  const save = useMutation({
    mutationFn: (credentialId: number | null) => linuxApi.setSettings(credentialId),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['linux-settings'] }),
  })

  // Live progress via SSE instead of a fire-and-forget POST — clicking
  // "Skanuj sieć teraz" used to give zero visible feedback for however
  // long the scan takes (confirmed: looked like nothing happened at all).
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
    const es = new EventSource('/api/linux/discover-stream')
    esRef.current = es
    es.onmessage = (e) => {
      const ev: ScanProgressEvent = JSON.parse(e.data)
      if (ev.type === 'phase') {
        setScanPhase(ev.phase ?? null)
        setScanProgress({ completed: 0, total: ev.total ?? 0 })
        setScanIp(null)
      } else if (ev.type === 'progress') {
        setScanPhase(ev.phase ?? null)
        setScanProgress({ completed: ev.completed ?? 0, total: ev.total ?? 0 })
        setScanIp(ev.ip ?? null)
        // linux_identify's "detail" explains WHY a host visible elsewhere
        // (e.g. in Vulnerabilities, which tries every saved credential)
        // didn't become a Linux Hosts candidate — this module only ever
        // uses the ONE shared credential above, so a wrong password for a
        // specific host used to just vanish with zero trace.
        if (ev.phase === 'linux_identify' && ev.detail && ev.ip) {
          setSkipNotes(prev => [...prev, { ip: ev.ip!, detail: ev.detail! }])
        }
      } else if (ev.type === 'result' || ev.type === 'error') {
        es.close()
        esRef.current = null
        setScanning(false)
        qc.invalidateQueries({ queryKey: ['linux-hosts'] })
      }
    }
    es.onerror = () => {
      es.close()
      esRef.current = null
      setScanning(false)
      qc.invalidateQueries({ queryKey: ['linux-hosts'] })
    }
  }

  const current = selected || (settings?.credential_id ? String(settings.credential_id) : '')

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <TerminalSquare size={15} className="text-indigo-600" />
          <h2 className="text-sm font-semibold text-slate-700">{t('linux.settingsTitle')}</h2>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-xs text-slate-500">{t('linux.settingsHint')}</p>
        {settings && !settings.enabled && (
          <div className="flex items-start gap-2 bg-amber-50 border border-amber-200 rounded-lg p-3 text-xs text-amber-800">
            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
            <span>{t('linux.disabledWarning')}</span>
          </div>
        )}
        <div className="flex items-center gap-2">
          <select
            value={current}
            onChange={e => setSelected(e.target.value)}
            className="border border-slate-300 rounded-lg px-2 py-1.5 text-sm flex-1"
          >
            <option value="">{t('linux.noCredential')}</option>
            {creds.map(c => (
              <option key={c.id} value={c.id}>{c.name} ({c.username})</option>
            ))}
          </select>
          <Button
            variant="secondary"
            onClick={() => save.mutate(current ? parseInt(current) : null)}
            disabled={save.isPending}
          >
            {t('common.save')}
          </Button>
        </div>
        {settings?.credential_name && (
          <p className="text-xs text-slate-500">
            {t('linux.currentCredential')}: <span className="font-mono">{settings.credential_name}</span>
          </p>
        )}
        <Button variant="secondary" onClick={runDiscoverStream} disabled={scanning}>
          <RefreshCw size={13} className={scanning ? 'animate-spin' : ''} />
          {t('linux.scanNow')}
        </Button>
        {scanning && (
          <ScanProgressBar phase={scanPhase ?? ''} completed={scanProgress.completed} total={scanProgress.total} ip={scanIp} />
        )}
        {skipNotes.length > 0 && (
          <div className="bg-amber-50 border border-amber-200 rounded-lg p-3 space-y-1">
            <p className="text-xs font-semibold text-amber-800">{t('linux.skipNotesTitle')}</p>
            {skipNotes.map((n, i) => (
              <p key={i} className="text-xs text-amber-700">
                <span className="font-mono">{n.ip}</span>: {n.detail}
              </p>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  )
}

function pctBadgeVariant(pct: number | null | undefined): 'red' | 'yellow' | 'green' | 'gray' {
  if (pct == null) return 'gray'
  if (pct >= 90) return 'red'
  if (pct >= 75) return 'yellow'
  return 'green'
}

function DisksSection({ host }: { host: LinuxHostOut }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { data: disks = [] } = useQuery({
    queryKey: ['linux-disks', host.id],
    queryFn: () => linuxApi.listDisks(host.id),
  })

  const check = useMutation({
    mutationFn: () => linuxApi.checkResources(host.id),
    onSuccess: () => setTimeout(() => {
      qc.invalidateQueries({ queryKey: ['linux-disks', host.id] })
      qc.invalidateQueries({ queryKey: ['linux-hosts'] })
    }, 5000),
  })

  return (
    <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 space-y-2">
      <div className="flex items-center justify-between flex-wrap gap-1">
        <p className="text-xs font-semibold text-slate-700">{t('linux.disksTitle')}</p>
        <div className="flex items-center gap-2">
          {host.last_resources_check_at && (
            <span className="text-[10px] text-slate-400">
              {t('linux.lastResourcesCheck')}: {new Date(host.last_resources_check_at).toLocaleString()}
            </span>
          )}
          <Button size="sm" variant="secondary" onClick={() => check.mutate()} disabled={check.isPending}>
            <RefreshCw size={11} className={check.isPending ? 'animate-spin' : ''} /> {t('linux.checkResourcesNow')}
          </Button>
        </div>
      </div>
      {disks.length === 0 ? (
        <p className="text-xs text-slate-400">{t('linux.noDisks')}</p>
      ) : (
        <div className="space-y-1">
          {disks.map(d => (
            <div key={d.id} className="flex items-center justify-between text-xs bg-white border border-slate-200 rounded px-2 py-1">
              <span className="font-mono text-slate-700">{d.mount_point}</span>
              <div className="flex items-center gap-2 text-slate-500">
                <span>{formatBytes(d.used_bytes)} / {formatBytes(d.total_bytes)}</span>
                <Badge variant={pctBadgeVariant(d.pct)} className="text-[10px]">{d.pct}%</Badge>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function HostCard({ host, selected, onToggleSelect, onRunScript }: {
  host: LinuxHostOut; selected: boolean; onToggleSelect: () => void; onRunScript: () => void
}) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const [polling, setPolling] = useState(false)
  const [showDisks, setShowDisks] = useState(false)
  const [showServices, setShowServices] = useState(false)
  const [showProcs, setShowProcs] = useState(false)

  const { data: job } = useQuery({
    queryKey: ['linux-job', host.id],
    queryFn: () => linuxApi.status(host.id),
    enabled: polling,
    refetchInterval: (q) => {
      const s = q.state.data?.status
      return (s === 'starting' || s === 'checking' || s === 'updating' || s === 'upgrading' || s === 'running_script') ? 3000 : false
    },
  })

  const setManaged = useMutation({
    mutationFn: (managed: boolean) => linuxApi.setManaged(host.id, managed),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['linux-hosts'] }),
  })

  const runCheck = useMutation({
    mutationFn: () => linuxApi.check(host.id),
    onSuccess: () => { setPolling(true); setTimeout(() => qc.invalidateQueries({ queryKey: ['linux-hosts'] }), 5000) },
  })

  const runUpgrade = useMutation({
    mutationFn: () => linuxApi.upgrade(host.id),
    onSuccess: () => setPolling(true),
  })

  const runRestart = useMutation({
    mutationFn: (reason: string) => linuxApi.restart(host.id, reason),
    onSuccess: () => setPolling(true),
  })

  const askReasonAndRun = async (mutate: (reason: string) => void, promptKey: string) => {
    const reason = await askText(t(promptKey) as string)
    if (reason === null) return
    if (!reason.trim()) { showMessage(t('linux.reasonRequired') as string); return }
    mutate(reason.trim())
  }

  const inProgress = job && ['starting', 'checking', 'updating', 'upgrading', 'restarting', 'running_script'].includes(job.status)
  const isSupported = host.package_manager === 'apt' || host.package_manager === 'dnf'

  return (
    <div className="border border-slate-200 rounded-lg p-3 space-y-2">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div>
          <HostLink ip={host.ip} name={host.hostname} className="font-mono text-sm" />
          {host.hostname && <span className="text-xs text-slate-500 ml-2">{host.hostname}</span>}
          {host.source === 'auto' && !host.managed && (
            <Badge variant="gray" className="text-[10px] ml-2">{t('linux.pending')}</Badge>
          )}
        </div>
        <div className="flex items-center gap-1.5 flex-wrap">
          {host.distro_pretty ? (
            <Badge variant="blue" className="text-[10px]">{host.distro_pretty}</Badge>
          ) : (
            <span className="text-xs text-slate-400">—</span>
          )}
          {!isSupported && (
            <Badge variant="gray" className="text-[10px]">{t('linux.unsupportedPkgMgr')}</Badge>
          )}
          {host.upgradable_count != null && host.upgradable_count > 0 && (
            <Badge variant="yellow" className="text-[10px]">{t('linux.upgradableCount', { count: host.upgradable_count })}</Badge>
          )}
          {host.upgradable_count === 0 && (
            <Badge variant="green" className="text-[10px]"><CheckCircle2 size={10} /> {t('linux.upToDate')}</Badge>
          )}
          {host.reboot_required && (
            <Badge variant="red" className="text-[10px]">{t('linux.rebootRequired')}</Badge>
          )}
          {host.mem_used_pct != null && (
            <Badge variant={pctBadgeVariant(host.mem_used_pct)} className="text-[10px]">
              <MemoryStick size={10} /> {host.mem_used_pct}%
            </Badge>
          )}
        </div>
      </div>

      <div className="flex items-center justify-between flex-wrap gap-2 text-xs text-slate-500">
        <div>
          {host.last_check_at && <span>{t('linux.lastCheck')}: {new Date(host.last_check_at).toLocaleString()}</span>}
          {host.last_upgrade_at && <span className="ml-3">{t('linux.lastUpgrade')}: {new Date(host.last_upgrade_at).toLocaleString()}</span>}
          {host.last_restart_at && <span className="ml-3">{t('linux.lastRestart')}: {new Date(host.last_restart_at).toLocaleString()}</span>}
        </div>
        <div className="flex items-center gap-2">
          {!host.managed ? (
            <Button size="sm" variant="secondary" onClick={() => setManaged.mutate(true)} disabled={setManaged.isPending}>
              {t('linux.enableManagement')}
            </Button>
          ) : (
            <>
              <input type="checkbox" checked={selected} onChange={onToggleSelect}
                title={t('runScript.selectForBulk') as string} />
              <button onClick={() => setManaged.mutate(false)} className="text-xs text-slate-500 hover:underline">
                {t('linux.disableManagement')}
              </button>
              <Button size="sm" variant="secondary" onClick={() => runCheck.mutate()} disabled={!isSupported || !!inProgress}>
                <RefreshCw size={12} className={inProgress ? 'animate-spin' : ''} /> {t('linux.checkUpdates')}
              </Button>
              <Button size="sm" variant="danger" onClick={async () => {
                if (await askConfirm(t('linux.upgradeConfirm', { ip: host.ip }) as string)) runUpgrade.mutate()
              }} disabled={!isSupported || !!inProgress}>
                <Download size={12} /> {t('linux.upgradeNow')}
              </Button>
              <Button size="sm" variant="danger"
                onClick={() => askReasonAndRun(async reason => {
                  if (await askConfirm(t('linux.restartConfirm', { ip: host.ip }) as string)) runRestart.mutate(reason)
                }, 'linux.reasonPromptRestart')}
                disabled={!!inProgress}>
                <Power size={12} /> {t('linux.restartNow')}
              </Button>
              <Button size="sm" variant="secondary" onClick={onRunScript} disabled={!!inProgress}>
                <Terminal size={12} /> {t('runScript.button')}
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setShowServices(s => !s)}>
                {showServices ? <ChevronUp size={12} /> : <ChevronDown size={12} />} <ListChecks size={12} /> {t('hostServices.toggle')}
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setShowProcs(s => !s)}>
                {showProcs ? <ChevronUp size={12} /> : <ChevronDown size={12} />} <Cpu size={12} /> {t('hproc.toggle')}
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setShowDisks(s => !s)}>
                {showDisks ? <ChevronUp size={12} /> : <ChevronDown size={12} />} <HardDrive size={12} /> {t('linux.disksToggle')}
              </Button>
            </>
          )}
        </div>
      </div>

      {host.managed && showServices && <HostServices platform="linux" hostId={host.id} />}
      {host.managed && showProcs && <HostProcesses platform="linux" hostId={host.id} />}
      {host.managed && showDisks && <DisksSection host={host} />}

      {job && job.status !== 'no_job' && (
        <div className="bg-slate-100 rounded-lg p-2 text-xs space-y-1">
          <p className="font-semibold text-slate-800">{t('linux.jobStatus')}: {job.status}</p>
          {job.reason && <p className="text-slate-600">{t('runScript.reasonLabel')}: {job.reason}</p>}
          {job.error && <p className="text-red-600">{job.error}</p>}
          {job.log && job.log.length > 0 && (
            <div className="mt-1 max-h-40 overflow-auto bg-slate-900 text-green-300 p-2 rounded text-[10px] font-mono whitespace-pre-wrap">
              {job.log.join('\n')}
            </div>
          )}
        </div>
      )}
      {host.last_status === 'error' && host.last_error && !job && (
        <p className="text-xs text-red-600">{host.last_error}</p>
      )}
      {host.last_upgrade_error && host.last_upgrade_error !== host.last_error && !job && (
        <p className="text-xs text-red-600">
          {t('linux.lastUpgradeFailed', { when: host.last_upgrade_error_at ? new Date(host.last_upgrade_error_at + 'Z').toLocaleString() : '—' })} {host.last_upgrade_error}
        </p>
      )}
    </div>
  )
}

export function LinuxHosts() {
  const { t } = useTranslation()
  const qc = useQueryClient()
  const { data, isLoading } = useQuery({
    queryKey: ['linux-hosts'],
    queryFn: linuxApi.hosts,
    refetchInterval: q => (q.state.data?.hosts.some(h => h.job && ['starting', 'checking', 'updating', 'upgrading', 'restarting', 'running_script'].includes(h.job.status ?? '')) ? 4_000 : 15_000),
  })
  const { data: groups = [] } = useQuery({ queryKey: ['linux-groups'], queryFn: linuxApi.groups })
  const refreshAll = () => { qc.invalidateQueries({ queryKey: ['linux-hosts'] }); qc.invalidateQueries({ queryKey: ['linux-groups'] }) }
  const createGroup = useMutation({ mutationFn: (name: string) => linuxApi.createGroup(name), onSuccess: refreshAll })
  const renameGroup = useMutation({ mutationFn: ({ id, name }: { id: number; name: string }) => linuxApi.renameGroup(id, name), onSuccess: refreshAll })
  const deleteGroup = useMutation({ mutationFn: (id: number) => linuxApi.deleteGroup(id), onSuccess: refreshAll })
  const setGroup = useMutation({ mutationFn: ({ hostId, groupId }: { hostId: number; groupId: number | null }) => linuxApi.setHostGroup(hostId, groupId), onSuccess: refreshAll })
  const [openHost, setOpenHost] = useState<number | null>(null)
  const [groupAction, setGroupAction] = useState<{ kind: 'upgrade' | 'restart'; section: SrvSection } | null>(null)

  const upgradeAll = useMutation({
    mutationFn: (ids: number[]) => linuxApi.upgradeBulk(ids),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['linux-hosts'] }),
  })

  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set())
  const [scriptTarget, setScriptTarget] = useState<{ hostIds: number[]; label: string } | null>(null)

  const toggleSelect = (id: number) => {
    setSelectedIds(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id); else next.add(id)
      return next
    })
  }

  const runScriptOn = async ({ script, useSudo, reason }: { script: string; useSudo: boolean; reason: string }) => {
    if (!scriptTarget) return
    if (scriptTarget.hostIds.length === 1) {
      await linuxApi.runScript(scriptTarget.hostIds[0], script, useSudo, reason)
    } else {
      await linuxApi.runScriptBulk(scriptTarget.hostIds, script, useSudo, reason)
    }
    qc.invalidateQueries({ queryKey: ['linux-hosts'] })
  }

  const hosts = data?.hosts ?? []
  const srv: SrvHost[] = useMemo(() => hosts.map(fromLinux), [hosts])
  const sections = useSections(srv, groups, 'linux')
  const managedApt = hosts.filter(h => h.managed && (h.package_manager === 'apt' || h.package_manager === 'dnf'))

  return (
    <div className="p-6 space-y-4 max-w-6xl">
      <div className="flex items-center gap-2">
        <TerminalSquare size={20} className="text-indigo-600" />
        <h1 className="text-lg font-semibold text-slate-900">{t('nav.linuxHosts')}</h1>
      </div>

      {/* One shared "scan everything" trigger (CVE + Linux/Windows/Dell
          discovery + Mikrotik/Cisco RouterOS refresh), same component as
          Scanner/Vulnerabilities — sits above this page's OWN narrower
          "just Linux, from already-known ports" button below, so both
          options are visible together instead of scattered per page. */}
      <VulnScanStatusPanel hint={t('linux.fullScanHintText') as string} />

      <SettingsPanel />

      {isLoading ? (
        <p className="text-sm text-slate-500">{t('common.loading')}</p>
      ) : hosts.length === 0 ? (
        <p className="text-sm text-slate-500">{t('linux.noHosts')}</p>
      ) : (
        <>
          <SrvSummary hosts={srv} />
          <div className="flex items-center justify-between flex-wrap gap-2">
            <h2 className="text-sm font-semibold text-slate-700">{t('linux.hostsTitle')}</h2>
            <div className="flex items-center gap-2">
              <NewGroupButton onCreate={name => createGroup.mutateAsync(name)} />
              {selectedIds.size > 0 && (
                <Button size="sm" variant="secondary"
                  onClick={() => setScriptTarget({ hostIds: [...selectedIds], label: t('runScript.selectedCount', { count: selectedIds.size }) as string })}>
                  <Terminal size={12} /> {t('runScript.buttonBulk', { count: selectedIds.size })}
                </Button>
              )}
              {managedApt.length > 1 && (
                <Button
                  size="sm" variant="secondary"
                  onClick={async () => {
                    if (await askConfirm(t('linux.upgradeAllConfirm', { count: managedApt.length }) as string)) {
                      upgradeAll.mutate(managedApt.map(h => h.id))
                    }
                  }}
                  disabled={upgradeAll.isPending}
                >
                  <Download size={12} /> {t('linux.upgradeAll', { count: managedApt.length })}
                </Button>
              )}
            </div>
          </div>
          {sections.map(sec => (
            <SrvSectionView key={sec.key} section={sec} selected={selectedIds} enabled={data?.enabled ?? true}
              onToggleSelect={toggleSelect} onOpen={h => setOpenHost(h.id)} onAction={(kind, section) => setGroupAction({ kind, section })}
              onRename={sec.groupId != null ? name => renameGroup.mutate({ id: sec.groupId!, name }) : undefined}
              onDelete={sec.groupId != null ? () => deleteGroup.mutate(sec.groupId!) : undefined} />
          ))}
        </>
      )}

      {openHost != null && hosts.find(h => h.id === openHost) && (
        <HostDrawer host={srv.find(h => h.id === openHost)!} groups={groups} onClose={() => setOpenHost(null)}
          onGroup={groupId => setGroup.mutate({ hostId: openHost, groupId })}>
          {(() => { const h = hosts.find(x => x.id === openHost)!; return (
            <HostCard host={h} selected={selectedIds.has(h.id)} onToggleSelect={() => toggleSelect(h.id)}
              onRunScript={() => setScriptTarget({ hostIds: [h.id], label: h.hostname || h.ip })} />
          ) })()}
        </HostDrawer>
      )}

      {groupAction && (
        <GroupActionModal kind={groupAction.kind} section={groupAction.section} platform="linux" onClose={() => setGroupAction(null)}
          onRun={async (req: GroupActionRequest) => {
            if (groupAction.kind === 'upgrade') await linuxApi.upgradeBulk(req.ids)
            else await linuxApi.restartBulk({ ids: req.ids, reason: req.reason, stagger_sec: req.staggerSec })
            qc.invalidateQueries({ queryKey: ['linux-hosts'] })
          }} />
      )}

      <RunScriptModal
        open={scriptTarget !== null}
        onClose={() => setScriptTarget(null)}
        platform="linux"
        targetLabel={scriptTarget?.label ?? ''}
        onRun={runScriptOn}
      />
    </div>
  )
}
