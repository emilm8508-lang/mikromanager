import { Fragment, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Cpu, MemoryStick, HardDrive, Thermometer } from 'lucide-react'
import { centralApi, centralConfig, type AlertChannel, type AlertRule, type AlertHistoryEntry, type EdgeDevice, type EdgeEvent, type CentralSupplyChainStatus, type CentralSupplyChainToolSummary, type CentralLinuxHostStatus, type CentralWindowsHostStatus, type CentralTunnelStatus, type CentralHypervHostStatus, type CentralDellServerStatus, type CentralWanLinkStatus, type CentralRouterStatus } from '../lib/api'
import { VENDOR_LABELS, COMPONENT_ICONS, ComponentTile, DELL_COMPONENT_KEYS } from '../components/DellHealthTile'
import { DellServerDetail, DellSummaryStats } from '../components/DellServerDetail'
import { Modal } from '../components/ui/Modal'
import { HostUtilizationRow, UtilizationTile, temperatureColor } from '../components/UtilizationTile'
import { IpsecTunnelWatch } from '../components/IpsecTunnelWatch'
import { askConfirm, askText, showMessage } from '../lib/dialogs'

function formatDate(iso: string): string {
  try {
    return new Date(iso).toLocaleString()
  } catch {
    return iso
  }
}

function ChannelsPanel({ onChange }: { onChange: () => void }) {
  const { t } = useTranslation()
  const [channels, setChannels] = useState<AlertChannel[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)
  const [showForm, setShowForm] = useState(false)
  const [testing, setTesting] = useState<number | null>(null)
  const [testResult, setTestResult] = useState<{ id: number; ok: boolean; msg: string } | null>(null)

  // Form state
  const [name, setName] = useState('')
  const [type, setType] = useState<'telegram' | 'webhook'>('telegram')
  const [botToken, setBotToken] = useState('')
  const [chatId, setChatId] = useState('')
  const [url, setUrl] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const reload = async () => {
    setLoading(true)
    try {
      const r = await centralApi.alertChannels()
      setChannels(r.channels ?? [])
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { reload() }, [])

  const submit = async () => {
    setSubmitting(true)
    try {
      const config = type === 'telegram'
        ? { bot_token: botToken.trim(), chat_id: chatId.trim() }
        : { url: url.trim() }
      await centralApi.alertChannelAdd({ name: name.trim(), type, config })
      setShowForm(false)
      setName(''); setBotToken(''); setChatId(''); setUrl('')
      await reload()
      onChange()
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setSubmitting(false)
    }
  }

  const test = async (id: number) => {
    setTesting(id)
    setTestResult(null)
    try {
      const r = await centralApi.alertChannelTest(id)
      setTestResult({
        id,
        ok: r.result.ok,
        msg: r.result.ok ? t('alerts.testOk') : (r.result.error ?? t('alerts.testFailed')),
      })
    } catch (e) {
      setTestResult({ id, ok: false, msg: (e as Error).message })
    } finally {
      setTesting(null)
    }
  }

  const del = async (id: number, name: string) => {
    if (!await askConfirm(t('alerts.confirmDeleteChannel', { name }) as string)) return
    try {
      await centralApi.alertChannelDelete(id)
      await reload()
      onChange()
    } catch (e) {
      showMessage((e as Error).message)
    }
  }

  const toggle = async (id: number) => {
    try {
      await centralApi.alertChannelToggle(id)
      await reload()
    } catch (e) {
      showMessage((e as Error).message)
    }
  }

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">{t('alerts.channelsTitle')}</h3>
        <button onClick={() => setShowForm(v => !v)}
          className="px-3 py-1.5 text-sm bg-indigo-600 text-white rounded hover:bg-indigo-700">
          {showForm ? t('common.cancel') : `+ ${t('alerts.addChannel')}`}
        </button>
      </div>

      {showForm && (
        <div className="border border-slate-200 rounded p-3 space-y-2 bg-slate-50">
          <div className="grid grid-cols-2 gap-2">
            <label className="text-sm">
              <span className="text-slate-600">{t('alerts.channelName')}</span>
              <input value={name} onChange={e => setName(e.target.value)}
                className="w-full mt-1 border border-slate-300 rounded px-2 py-1" />
            </label>
            <label className="text-sm">
              <span className="text-slate-600">{t('alerts.channelType')}</span>
              <select value={type} onChange={e => setType(e.target.value as any)}
                className="w-full mt-1 border border-slate-300 rounded px-2 py-1">
                <option value="telegram">Telegram</option>
                <option value="webhook">Webhook</option>
              </select>
            </label>
          </div>
          {type === 'telegram' ? (
            <div className="grid grid-cols-2 gap-2">
              <label className="text-sm">
                <span className="text-slate-600">Bot token</span>
                <input value={botToken} onChange={e => setBotToken(e.target.value)}
                  placeholder="123456:ABC-..."
                  className="w-full mt-1 border border-slate-300 rounded px-2 py-1 font-mono text-xs" />
              </label>
              <label className="text-sm">
                <span className="text-slate-600">Chat ID</span>
                <input value={chatId} onChange={e => setChatId(e.target.value)}
                  placeholder="-1001234567890"
                  className="w-full mt-1 border border-slate-300 rounded px-2 py-1 font-mono text-xs" />
              </label>
            </div>
          ) : (
            <label className="text-sm block">
              <span className="text-slate-600">URL</span>
              <input value={url} onChange={e => setUrl(e.target.value)}
                placeholder="https://hooks.example.com/..."
                className="w-full mt-1 border border-slate-300 rounded px-2 py-1 font-mono text-xs" />
            </label>
          )}
          <div className="text-xs text-slate-500">
            {type === 'telegram' ? t('alerts.telegramHint') : t('alerts.webhookHint')}
          </div>
          <button onClick={submit} disabled={submitting || !name.trim()}
            className="px-3 py-1.5 text-sm bg-green-600 text-white rounded hover:bg-green-700 disabled:opacity-50">
            {submitting ? '...' : t('common.save')}
          </button>
        </div>
      )}

      {err && <div className="text-sm text-red-600">{err}</div>}
      {loading ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : channels.length === 0 ? (
        <div className="text-sm text-slate-500">{t('alerts.noChannels')}</div>
      ) : (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-slate-500 border-b">
              <th className="py-1">{t('alerts.channelName')}</th>
              <th>{t('alerts.channelType')}</th>
              <th>{t('alerts.channelDetail')}</th>
              <th>{t('alerts.channelStatus')}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {channels.map(c => (
              <tr key={c.id} className="border-b border-slate-100">
                <td className="py-2">{c.name}</td>
                <td className="capitalize">{c.type}</td>
                <td className="font-mono text-xs">
                  {c.type === 'telegram'
                    ? `chat ${c.config.chat_id ?? '?'} · token ${c.config.bot_token_suffix ?? ''}`
                    : c.config.url_host ?? ''}
                </td>
                <td>
                  <button onClick={() => toggle(c.id)}
                    className={`text-xs px-2 py-0.5 rounded ${c.enabled ? 'bg-green-100 text-green-700' : 'bg-slate-100 text-slate-500'}`}>
                    {c.enabled ? t('alerts.enabled') : t('alerts.disabled')}
                  </button>
                </td>
                <td className="text-right space-x-2">
                  <button onClick={() => test(c.id)} disabled={testing === c.id}
                    className="text-xs text-indigo-600 hover:underline disabled:opacity-50">
                    {testing === c.id ? '...' : t('alerts.test')}
                  </button>
                  <button onClick={() => del(c.id, c.name)}
                    className="text-xs text-red-600 hover:underline">
                    {t('common.delete')}
                  </button>
                  {testResult?.id === c.id && (
                    <span className={`text-xs ml-2 ${testResult.ok ? 'text-green-600' : 'text-red-600'}`}>
                      {testResult.msg}
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}


function RulesPanel({ channels, tenants }: { channels: AlertChannel[]; tenants: string[] }) {
  const { t } = useTranslation()
  const [rules, setRules] = useState<AlertRule[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)
  const [showForm, setShowForm] = useState(false)

  const [name, setName] = useState('')
  const [tenant, setTenant] = useState('')
  const [eventType, setEventType] = useState('failed_logins')
  const [route, setRoute] = useState('')               // 3.88: an escalation group's route - the event type soc_escalated.<route>
  // Default 1, not some higher number - most event types (anything that's
  // a one-off "it happened" transition: temperature_high, memory_high,
  // disk_space_low, tunnel_down, device_log_critical, ...) always report
  // count=1 per event, so a threshold above 1 can never match at all.
  // Only failed_logins-style events report a real multi-occurrence count -
  // see alerts.minCountHint below, shown right next to the field.
  const [minCount, setMinCount] = useState(1)
  const [cooldownMin, setCooldownMin] = useState(60)
  const [selectedChannels, setSelectedChannels] = useState<number[]>([])
  const [submitting, setSubmitting] = useState(false)
  const [editingId, setEditingId] = useState<number | null>(null)

  const reload = async () => {
    setLoading(true)
    try {
      const r = await centralApi.alertRules()
      setRules(r.rules ?? [])
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { reload() }, [])

  const resetForm = () => {
    setShowForm(false); setEditingId(null)
    setName(''); setTenant(''); setEventType('failed_logins'); setRoute('')
    setMinCount(1); setCooldownMin(60); setSelectedChannels([])
  }

  const beginEdit = (r: AlertRule) => {
    setEditingId(r.id)
    setName(r.name ?? ''); setTenant(r.tenant ?? '')
    if (r.event_type.startsWith('soc_escalated.')) { setEventType('__route'); setRoute(r.event_type.slice(14)) } else { setEventType(r.event_type); setRoute('') }
    setMinCount(r.min_count); setCooldownMin(Math.round(r.cooldown_sec / 60))
    setSelectedChannels(r.channel_ids)
    setShowForm(true)
  }

  const submit = async () => {
    if (selectedChannels.length === 0) { showMessage(t('alerts.selectChannel')); return }
    const routeSlug = route.trim().toLowerCase()
    if (eventType === '__route' && !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(routeSlug)) { showMessage(t('alerts.routeInvalid')); return }
    setSubmitting(true)
    try {
      const payload = {
        name: name.trim() || undefined,
        tenant: tenant || undefined,
        event_type: eventType === '__route' ? `soc_escalated.${routeSlug}` : eventType,
        min_count: minCount,
        cooldown_sec: cooldownMin * 60,
        channel_ids: selectedChannels,
      }
      if (editingId != null) {
        await centralApi.alertRuleUpdate(editingId, payload)
      } else {
        await centralApi.alertRuleAdd(payload)
      }
      resetForm()
      await reload()
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setSubmitting(false)
    }
  }

  const del = async (id: number) => {
    if (!await askConfirm(t('alerts.confirmDeleteRule') as string)) return
    try { await centralApi.alertRuleDelete(id); await reload() }
    catch (e) { showMessage((e as Error).message) }
  }

  const toggle = async (id: number) => {
    try { await centralApi.alertRuleToggle(id); await reload() }
    catch (e) { showMessage((e as Error).message) }
  }

  const toggleChannel = (id: number) => {
    setSelectedChannels(prev => prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id])
  }

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">{t('alerts.rulesTitle')}</h3>
        <button onClick={() => showForm ? resetForm() : setShowForm(true)} disabled={channels.length === 0}
          className="px-3 py-1.5 text-sm bg-indigo-600 text-white rounded hover:bg-indigo-700 disabled:opacity-50">
          {showForm ? t('common.cancel') : `+ ${t('alerts.addRule')}`}
        </button>
      </div>
      {channels.length === 0 && (
        <div className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded p-2">
          {t('alerts.needChannelFirst')}
        </div>
      )}

      {showForm && (
        <div className="border border-slate-200 rounded p-3 space-y-2 bg-slate-50">
          <div className="grid grid-cols-2 gap-2">
            <label className="text-sm">
              <span className="text-slate-600">{t('alerts.ruleName')}</span>
              <input value={name} onChange={e => setName(e.target.value)}
                placeholder={t('alerts.ruleNamePlaceholder') as string}
                className="w-full mt-1 border border-slate-300 rounded px-2 py-1" />
            </label>
            <label className="text-sm">
              <span className="text-slate-600">Tenant</span>
              <select value={tenant} onChange={e => setTenant(e.target.value)}
                className="w-full mt-1 border border-slate-300 rounded px-2 py-1">
                <option value="">{t('alerts.allTenants')}</option>
                {tenants.map(tn => <option key={tn} value={tn}>{tn}</option>)}
              </select>
            </label>
            <label className="text-sm">
              <span className="text-slate-600">{t('alerts.eventType')}</span>
              <select value={eventType} onChange={e => setEventType(e.target.value)}
                className="w-full mt-1 border border-slate-300 rounded px-2 py-1">
                <option value="failed_logins">{t('alerts.eventFailedLogins')}</option>
                <option value="firmware_available">{t('alerts.eventFirmwareAvailable')}</option>
                <option value="board_firmware_available">{t('alerts.eventBoardFirmwareAvailable')}</option>
                <option value="device_rebooted">{t('alerts.eventDeviceRebooted')}</option>
                <option value="wan_down">{t('alerts.eventWanDown')}</option>
                <option value="wan_up">{t('alerts.eventWanUp')}</option>
                <option value="wan_ip_changed">{t('alerts.eventWanIpChanged')}</option>
                <option value="vuln_overdue">{t('alerts.eventVulnOverdue')}</option>
                <option value="tunnel_down">{t('alerts.eventTunnelDown')}</option>
                <option value="tunnel_up">{t('alerts.eventTunnelUp')}</option>
                <option value="tunnel_stalled">{t('alerts.eventTunnelStalled')}</option>
                <option value="tunnel_flowing">{t('alerts.eventTunnelFlowing')}</option>
                <option value="hyperv_vm_down">{t('alerts.eventHypervVmDown')}</option>
                <option value="hyperv_vm_up">{t('alerts.eventHypervVmUp')}</option>
                <option value="hyperv_host_down">{t('alerts.eventHypervHostDown')}</option>
                <option value="hyperv_host_up">{t('alerts.eventHypervHostUp')}</option>
                <option value="hyperv_vm_no_heartbeat">{t('alerts.eventHypervVmNoHeartbeat')}</option>
                <option value="hyperv_snapshot_old">{t('alerts.eventHypervSnapshotOld')}</option>
                <option value="hyperv_replication_problem">{t('alerts.eventHypervReplicationProblem')}</option>
                <option value="hyperv_host_pressure">{t('alerts.eventHypervHostPressure')}</option>
                <option value="asset_down">{t('alerts.eventAssetDown')}</option>
                <option value="asset_up">{t('alerts.eventAssetUp')}</option>
                <option value="bizservice_problem">{t('alerts.eventBizserviceProblem')}</option>
                <option value="bizservice_ok">{t('alerts.eventBizserviceOk')}</option>
                <option value="soc_alert">{t('alerts.eventSocAlert')}</option>
                <option value="soc_escalated">{t('alerts.eventSocEscalated')}</option>
                <option value="__route">{t('alerts.eventSocEscalatedRoute')}</option>
                <option value="hostmon_host_down">{t('alerts.eventHostmonDown')}</option>
                <option value="hostmon_host_up">{t('alerts.eventHostmonUp')}</option>
                <option value="host_service_down">{t('alerts.eventHostServiceDown')}</option>
                <option value="host_service_up">{t('alerts.eventHostServiceUp')}</option>
                <option value="disk_space_low">{t('alerts.eventDiskSpaceLow')}</option>
                <option value="memory_high">{t('alerts.eventMemoryHigh')}</option>
                <option value="temperature_high">{t('alerts.eventTemperatureHigh')}</option>
                <option value="interface_errors">{t('alerts.eventInterfaceErrors')}</option>
                <option value="interface_overload">{t('alerts.eventInterfaceOverload')}</option>
                <option value="idrac_health_degraded">{t('alerts.eventIdracHealthDegraded')}</option>
                <option value="idrac_unreachable">{t('alerts.eventIdracUnreachable')}</option>
                <option value="idrac_reachable">{t('alerts.eventIdracReachable')}</option>
                <option value="device_log_critical">{t('alerts.eventDeviceLogCritical')}</option>
                <option value="agent_offline">{t('alerts.eventAgentOffline')}</option>
                <option value="agent_online">{t('alerts.eventAgentOnline')}</option>
                <option value="prtg_sensor_down">{t('alerts.eventPrtgSensorDown')}</option>
                <option value="prtg_sensor_up">{t('alerts.eventPrtgSensorUp')}</option>
                <option value="checkmk_service_problem">{t('alerts.eventCheckmkServiceProblem')}</option>
                <option value="checkmk_service_ok">{t('alerts.eventCheckmkServiceOk')}</option>
                <option value="checkmk_host_down">{t('alerts.eventCheckmkHostDown')}</option>
                <option value="checkmk_host_up">{t('alerts.eventCheckmkHostUp')}</option>
                <option value="wazuh_alert">{t('alerts.eventWazuhAlert')}</option>
              </select>
              {eventType === '__route' && (
                <input value={route} onChange={e => setRoute(e.target.value)} placeholder={t('alerts.routePlaceholder') as string}
                  className="w-full mt-1 border border-slate-300 rounded px-2 py-1 font-mono text-sm" />
              )}
            </label>
            <label className="text-sm">
              <span className="text-slate-600">{t('alerts.minCount')}</span>
              <input type="number" min={1} value={minCount} onChange={e => setMinCount(parseInt(e.target.value) || 1)}
                className="w-full mt-1 border border-slate-300 rounded px-2 py-1" />
              <span className="block mt-1 text-xs text-slate-400">{t('alerts.minCountHint')}</span>
            </label>
            <label className="text-sm">
              <span className="text-slate-600">{t('alerts.cooldownMin')}</span>
              <input type="number" min={0} value={cooldownMin} onChange={e => setCooldownMin(parseInt(e.target.value) || 0)}
                className="w-full mt-1 border border-slate-300 rounded px-2 py-1" />
            </label>
          </div>
          <div>
            <div className="text-sm text-slate-600 mb-1">{t('alerts.notifyVia')}</div>
            <div className="flex flex-wrap gap-2">
              {channels.filter(c => c.enabled).map(c => (
                <label key={c.id} className="text-sm flex items-center gap-1 px-2 py-1 border border-slate-300 rounded bg-white">
                  <input type="checkbox" checked={selectedChannels.includes(c.id)}
                    onChange={() => toggleChannel(c.id)} />
                  {c.name} <span className="text-xs text-slate-500">({c.type})</span>
                </label>
              ))}
            </div>
          </div>
          <button onClick={submit} disabled={submitting}
            className="px-3 py-1.5 text-sm bg-green-600 text-white rounded hover:bg-green-700 disabled:opacity-50">
            {submitting ? '...' : editingId != null ? t('common.save') : t('alerts.addRule')}
          </button>
        </div>
      )}

      {err && <div className="text-sm text-red-600">{err}</div>}
      {loading ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : rules.length === 0 ? (
        <div className="text-sm text-slate-500">{t('alerts.noRules')}</div>
      ) : (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-slate-500 border-b">
              <th className="py-1">{t('alerts.ruleName')}</th>
              <th>Tenant</th>
              <th>{t('alerts.eventType')}</th>
              <th>{t('alerts.threshold')}</th>
              <th>{t('alerts.cooldown')}</th>
              <th>{t('alerts.notifyVia')}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {rules.map(r => (
              <tr key={r.id} className="border-b border-slate-100">
                <td className="py-2">{r.name || <em className="text-slate-400">bez nazwy</em>}</td>
                <td>{r.tenant || <span className="text-slate-400">{t('alerts.allTenants')}</span>}</td>
                <td>{r.event_type}</td>
                <td>≥ {r.min_count}</td>
                <td>{Math.round(r.cooldown_sec / 60)} min</td>
                <td className="text-xs">
                  {r.channel_ids.map(cid => {
                    const ch = channels.find(c => c.id === cid)
                    return ch?.name ?? `#${cid}`
                  }).join(', ')}
                </td>
                <td className="text-right space-x-2">
                  <button onClick={() => toggle(r.id)}
                    className={`text-xs px-2 py-0.5 rounded ${r.enabled ? 'bg-green-100 text-green-700' : 'bg-slate-100 text-slate-500'}`}>
                    {r.enabled ? t('alerts.enabled') : t('alerts.disabled')}
                  </button>
                  <button onClick={() => beginEdit(r)} className="text-xs text-indigo-600 hover:underline">
                    {t('common.edit')}
                  </button>
                  <button onClick={() => del(r.id)} className="text-xs text-red-600 hover:underline">
                    {t('common.delete')}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}


function HistoryPanel() {
  const { t } = useTranslation()
  const [history, setHistory] = useState<AlertHistoryEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)

  const reload = async () => {
    setLoading(true)
    try {
      const r = await centralApi.alertHistory(undefined, 100)
      setHistory(r.history ?? [])
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
    const iv = setInterval(reload, 30000)
    return () => clearInterval(iv)
  }, [])

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">{t('alerts.historyTitle')}</h3>
        <button onClick={reload} className="text-xs text-indigo-600 hover:underline">
          {t('common.refresh')}
        </button>
      </div>
      {err && <div className="text-sm text-red-600">{err}</div>}
      {loading && history.length === 0 ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : history.length === 0 ? (
        <div className="text-sm text-slate-500">{t('alerts.noHistory')}</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500 border-b">
                <th className="py-1">{t('alerts.time')}</th>
                <th>Tenant</th>
                <th>{t('alerts.eventType')}</th>
                <th>{t('alerts.device')}</th>
                <th>{t('alerts.details')}</th>
                <th>{t('alerts.deliveryStatus')}</th>
              </tr>
            </thead>
            <tbody>
              {history.map(h => {
                const ev = h.event_data
                const okCount = Object.values(h.notifications_result ?? {}).filter(r => r.ok).length
                const total = Object.keys(h.notifications_result ?? {}).length
                return (
                  <tr key={h.id} className="border-b border-slate-100 align-top">
                    <td className="py-2 whitespace-nowrap text-xs">{formatDate(h.triggered_at)}</td>
                    <td>{h.tenant}</td>
                    <td>{h.event_type}</td>
                    <td className="text-xs">{ev.device_name ?? ev.hostname ?? ev.device_ip ?? ev.ip ?? '?'}{ev.mount ? <span className="text-slate-400"> · {ev.mount}</span> : null}{ev.value_pct != null ? <span className="text-slate-400"> · {Math.round(Number(ev.value_pct))}%</span> : null}</td>
                    <td className="text-xs text-slate-600">
                      {ev.count !== undefined && <>× {ev.count}</>}
                      {ev.sources && ev.sources.length > 0 && (
                        <div className="font-mono">{ev.sources.slice(0, 3).join(', ')}</div>
                      )}
                    </td>
                    <td className="text-xs">
                      <span className={okCount === total ? 'text-green-600' : okCount > 0 ? 'text-amber-600' : 'text-red-600'}>
                        {okCount}/{total}
                      </span>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}


function formatDuration(sec: number | null): string {
  if (sec === null) return '—'
  if (sec < 60) return `${sec}s`
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${sec % 60}s`
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  return `${h}h ${m}m`
}


function EdgeMonitoringPanel({ channels, tenants }: { channels: AlertChannel[]; tenants: string[] }) {
  const { t } = useTranslation()
  const [devices, setDevices] = useState<EdgeDevice[]>([])
  const [events, setEvents] = useState<EdgeEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState<number | null>(null)
  const [busyAll, setBusyAll] = useState(false)
  const [editing, setEditing] = useState<Record<number, { port: string; interval: string; channels: number[] }>>({})

  const [showAddForm, setShowAddForm] = useState(false)
  const [newTenant, setNewTenant] = useState('')
  const [newName, setNewName] = useState('')
  const [newIp, setNewIp] = useState('')
  const [newPort, setNewPort] = useState('')
  const [newInterval, setNewInterval] = useState(15)
  const [newChannels, setNewChannels] = useState<number[]>([])
  const [adding, setAdding] = useState(false)

  const reload = async () => {
    try {
      const [d, e] = await Promise.all([centralApi.edgeDevices(), centralApi.edgeEvents(undefined, 100)])
      setDevices(d.devices ?? [])
      setEvents(e.events ?? [])
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
    const iv = setInterval(reload, 30000)
    return () => clearInterval(iv)
  }, [])

  const beginEdit = (d: EdgeDevice) => {
    setEditing(prev => ({
      ...prev,
      [d.id]: {
        port: d.check_port !== null ? String(d.check_port) : '',
        interval: String(Math.round(d.interval_sec / 60)),
        channels: [...d.channel_ids],
      },
    }))
  }

  const saveEdit = async (d: EdgeDevice) => {
    const e = editing[d.id]; if (!e) return
    setBusy(d.id)
    try {
      await centralApi.edgeDeviceUpdate({
        id: d.id,
        check_port: e.port.trim() === '' ? null : parseInt(e.port),
        interval_sec: Math.max(60, parseInt(e.interval) * 60),
        channel_ids: e.channels,
      })
      setEditing(prev => { const c = { ...prev }; delete c[d.id]; return c })
      await reload()
    } catch (err) {
      showMessage((err as Error).message)
    } finally {
      setBusy(null)
    }
  }

  const toggle = async (d: EdgeDevice) => {
    if (!d.enabled && d.channel_ids.length === 0) {
      showMessage(t('edge.needChannelBeforeEnable'))
      return
    }
    setBusy(d.id)
    try { await centralApi.edgeDeviceToggle(d.id); await reload() }
    catch (e) { showMessage((e as Error).message) }
    finally { setBusy(null) }
  }

  const checkNow = async (d: EdgeDevice) => {
    setBusy(d.id)
    try {
      const r = await centralApi.edgeDeviceCheckNow(d.id)
      await reload()
      const ok = r.result.ok
      const label = ok ? t('edge.checkOk') : t('edge.checkFail')
      showMessage(`${label}\n\n${r.result.detail}`)
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setBusy(null)
    }
  }

  const checkAllNow = async () => {
    // Only enabled devices - a disabled one has no channel assigned yet
    // (see the needChannelBeforeEnable guard above) and checking it would
    // just report a result nobody configured an alert for.
    const targets = devices.filter(d => d.enabled)
    if (targets.length === 0) return
    setBusyAll(true)
    try {
      // Each check is a live ping/TCP probe the agent performs on its own
      // tenant's devices and reports back - safe to run concurrently,
      // no shared state between devices to race on. No per-device alert()
      // popups here (unlike the single checkNow above) - reload() below
      // refreshes every row's status/last-seen in place instead.
      await Promise.all(targets.map(d => centralApi.edgeDeviceCheckNow(d.id)))
      await reload()
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setBusyAll(false)
    }
  }

  const del = async (d: EdgeDevice) => {
    if (!await askConfirm(t('edge.confirmDelete', { name: d.name }) as string)) return
    try { await centralApi.edgeDeviceDelete(d.id); await reload() }
    catch (e) { showMessage((e as Error).message) }
  }

  const toggleNewChannel = (id: number) => {
    setNewChannels(prev => prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id])
  }

  const addManual = async () => {
    if (!newTenant || !newName.trim() || !newIp.trim()) return
    if (newChannels.length === 0) { showMessage(t('edge.needChannelBeforeEnable')); return }
    setAdding(true)
    try {
      await centralApi.edgeDeviceAdd({
        tenant: newTenant,
        name: newName.trim(),
        ip: newIp.trim(),
        check_port: newPort.trim() === '' ? null : parseInt(newPort),
        interval_sec: Math.max(60, newInterval * 60),
        channel_ids: newChannels,
      })
      setShowAddForm(false)
      setNewTenant(''); setNewName(''); setNewIp(''); setNewPort(''); setNewInterval(15); setNewChannels([])
      await reload()
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setAdding(false)
    }
  }

  const statusBadge = (s: string) => {
    const cls = s === 'online' ? 'bg-green-100 text-green-700'
              : s === 'offline' ? 'bg-red-100 text-red-700'
              : 'bg-slate-100 text-slate-500'
    return <span className={`text-xs px-2 py-0.5 rounded ${cls}`}>{s}</span>
  }

  return (
    <>
      <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold text-slate-900">{t('edge.title')}</h3>
          <div className="flex items-center gap-3">
            {devices.some(d => d.enabled) && (
              <button onClick={checkAllNow} disabled={busyAll || busy !== null}
                className="text-xs px-2.5 py-1 rounded bg-indigo-600 text-white hover:bg-indigo-700 disabled:opacity-50">
                {t('edge.checkAllNow', { count: devices.filter(d => d.enabled).length })}
              </button>
            )}
            <button onClick={() => setShowAddForm(v => !v)} disabled={channels.length === 0}
              className="px-3 py-1.5 text-sm bg-indigo-600 text-white rounded hover:bg-indigo-700 disabled:opacity-50">
              {showAddForm ? t('common.cancel') : `+ ${t('edge.addManual')}`}
            </button>
            <button onClick={reload} className="text-xs text-indigo-600 hover:underline">{t('common.refresh')}</button>
          </div>
        </div>
        <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded p-2">
          {t('edge.intro')}
        </div>
        {channels.length === 0 && (
          <div className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded p-2">
            {t('alerts.needChannelFirst')}
          </div>
        )}

        {showAddForm && (
          <div className="border border-slate-200 rounded p-3 space-y-2 bg-slate-50">
            <p className="text-xs text-slate-500">{t('edge.addManualHint')}</p>
            <div className="grid grid-cols-2 gap-2">
              <label className="text-sm">
                <span className="text-slate-600">Tenant</span>
                <select value={newTenant} onChange={e => setNewTenant(e.target.value)}
                  className="w-full mt-1 border border-slate-300 rounded px-2 py-1">
                  <option value="">{t('edge.selectTenant')}</option>
                  {tenants.map(tn => <option key={tn} value={tn}>{tn}</option>)}
                </select>
              </label>
              <label className="text-sm">
                <span className="text-slate-600">{t('edge.deviceName')}</span>
                <input value={newName} onChange={e => setNewName(e.target.value)}
                  placeholder={t('edge.deviceNamePlaceholder') as string}
                  className="w-full mt-1 border border-slate-300 rounded px-2 py-1" />
              </label>
              <label className="text-sm">
                <span className="text-slate-600">IP</span>
                <input value={newIp} onChange={e => setNewIp(e.target.value)}
                  placeholder="203.0.113.5"
                  className="w-full mt-1 border border-slate-300 rounded px-2 py-1 font-mono" />
              </label>
              <label className="text-sm">
                <span className="text-slate-600">{t('edge.port')} ({t('common.optional')})</span>
                <input value={newPort} onChange={e => setNewPort(e.target.value.replace(/\D/g, ''))}
                  placeholder="80"
                  className="w-full mt-1 border border-slate-300 rounded px-2 py-1" />
              </label>
              <label className="text-sm">
                <span className="text-slate-600">{t('edge.interval')} (min)</span>
                <input type="number" min={1} value={newInterval} onChange={e => setNewInterval(parseInt(e.target.value) || 1)}
                  className="w-full mt-1 border border-slate-300 rounded px-2 py-1" />
              </label>
            </div>
            <div>
              <div className="text-sm text-slate-600 mb-1">{t('alerts.notifyVia')}</div>
              <div className="flex flex-wrap gap-2">
                {channels.filter(c => c.enabled).map(c => (
                  <label key={c.id} className="text-sm flex items-center gap-1 px-2 py-1 border border-slate-300 rounded bg-white">
                    <input type="checkbox" checked={newChannels.includes(c.id)}
                      onChange={() => toggleNewChannel(c.id)} />
                    {c.name} <span className="text-xs text-slate-500">({c.type})</span>
                  </label>
                ))}
              </div>
            </div>
            <button onClick={addManual} disabled={adding || !newTenant || !newName.trim() || !newIp.trim()}
              className="px-3 py-1.5 text-sm bg-green-600 text-white rounded hover:bg-green-700 disabled:opacity-50">
              {adding ? '...' : t('common.save')}
            </button>
          </div>
        )}
        {err && <div className="text-sm text-red-600">{err}</div>}
        {loading ? (
          <div className="text-sm text-slate-500">{t('common.loading')}</div>
        ) : devices.length === 0 ? (
          <div className="text-sm text-slate-500">{t('edge.noDevices')}</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-slate-500 border-b">
                  <th className="py-1">Tenant</th>
                  <th>{t('edge.deviceName')}</th>
                  <th>IP</th>
                  <th>WAN</th>
                  <th>{t('edge.status')}</th>
                  <th>{t('edge.lastCheck')}</th>
                  <th>{t('edge.interval')}</th>
                  <th>{t('edge.port')}</th>
                  <th>{t('alerts.notifyVia')}</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {devices.map(d => {
                  const e = editing[d.id]
                  return (
                    <tr key={d.id} className="border-b border-slate-100 align-top">
                      <td className="py-2">{d.tenant}</td>
                      <td>
                        {d.name}
                        {d.source === 'manual' && (
                          <span className="ml-1 text-[10px] text-purple-600">(manual)</span>
                        )}
                      </td>
                      <td className="font-mono text-xs">{d.ip}</td>
                      <td className="text-xs text-slate-500">
                        {d.source_device_name && <div>{d.source_device_name}</div>}
                        {d.source_iface && <div className="font-mono">{d.source_iface}</div>}
                      </td>
                      <td>
                        {statusBadge(d.last_status)}
                        {!!d.verify_pending && (
                          <span className="ml-1 text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-700"
                            title={t('edge.verifyPendingHint') as string}>
                            {d.verify_direction === 'up' ? t('edge.verifyPendingUp') : t('edge.verifyPendingDown')}
                          </span>
                        )}
                        {d.last_check_detail && (
                          <div className="text-[10px] text-slate-400 mt-0.5 max-w-[220px]" title={d.last_check_detail}>
                            {d.last_check_detail}
                          </div>
                        )}
                      </td>
                      <td className="text-xs text-slate-500">{d.last_check ? new Date(d.last_check).toLocaleString() : '—'}</td>
                      <td>
                        {e ? (
                          <input type="number" min={1} value={e.interval}
                            onChange={ev => setEditing(p => ({...p, [d.id]: {...e, interval: ev.target.value}}))}
                            className="w-14 border border-slate-300 rounded px-1 py-0.5 text-xs" />
                        ) : (
                          <span className="text-xs">{Math.round(d.interval_sec / 60)} min</span>
                        )}
                      </td>
                      <td>
                        {e ? (
                          <input type="number" placeholder="ICMP" value={e.port}
                            onChange={ev => setEditing(p => ({...p, [d.id]: {...e, port: ev.target.value}}))}
                            className="w-16 border border-slate-300 rounded px-1 py-0.5 text-xs" />
                        ) : (
                          <span className="text-xs">{d.check_port ?? 'ICMP'}</span>
                        )}
                      </td>
                      <td className="text-xs">
                        {e ? (
                          <div className="flex flex-wrap gap-1">
                            {channels.filter(c => c.enabled).map(c => (
                              <label key={c.id} className="flex items-center gap-0.5 px-1 border rounded">
                                <input type="checkbox" checked={e.channels.includes(c.id)}
                                  onChange={() => setEditing(p => ({
                                    ...p, [d.id]: {
                                      ...e,
                                      channels: e.channels.includes(c.id) ? e.channels.filter(x=>x!==c.id) : [...e.channels, c.id]
                                    }
                                  }))} />
                                {c.name}
                              </label>
                            ))}
                          </div>
                        ) : (
                          d.channel_ids.map(cid => channels.find(c=>c.id===cid)?.name ?? `#${cid}`).join(', ') || <em className="text-slate-400">—</em>
                        )}
                      </td>
                      <td className="text-right space-x-1 whitespace-nowrap">
                        {e ? (
                          <>
                            <button onClick={() => saveEdit(d)} disabled={busy === d.id}
                              className="text-xs text-green-600 hover:underline">{t('common.save')}</button>
                            <button onClick={() => setEditing(p => { const c={...p}; delete c[d.id]; return c })}
                              className="text-xs text-slate-500 hover:underline">{t('common.cancel')}</button>
                          </>
                        ) : (
                          <>
                            <button onClick={() => toggle(d)} disabled={busy === d.id}
                              className={`text-xs px-2 py-0.5 rounded ${d.enabled ? 'bg-green-100 text-green-700' : 'bg-slate-100 text-slate-500'}`}>
                              {d.enabled ? t('alerts.enabled') : t('alerts.disabled')}
                            </button>
                            <button onClick={() => beginEdit(d)} className="text-xs text-indigo-600 hover:underline">{t('common.edit')}</button>
                            <button onClick={() => checkNow(d)} disabled={busy === d.id || busyAll}
                              className="text-xs text-indigo-600 hover:underline">{t('edge.checkNow')}</button>
                            {d.source === 'manual' && (
                              <button onClick={() => del(d)} className="text-xs text-red-600 hover:underline">{t('common.delete')}</button>
                            )}
                          </>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
        <h3 className="font-semibold text-slate-900">{t('edge.eventsTitle')}</h3>
        {events.length === 0 ? (
          <div className="text-sm text-slate-500">{t('edge.noEvents')}</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-slate-500 border-b">
                  <th className="py-1">{t('alerts.time')}</th>
                  <th>Tenant</th>
                  <th>{t('edge.deviceName')}</th>
                  <th>IP</th>
                  <th>{t('edge.event')}</th>
                  <th>{t('edge.duration')}</th>
                </tr>
              </thead>
              <tbody>
                {events.map(ev => (
                  <tr key={ev.id} className="border-b border-slate-100">
                    <td className="py-1 text-xs whitespace-nowrap">{new Date(ev.ts).toLocaleString()}</td>
                    <td>{ev.tenant}</td>
                    <td>{ev.device_name}</td>
                    <td className="font-mono text-xs">{ev.device_ip}</td>
                    <td>{statusBadge(ev.event_type)}</td>
                    <td className="text-xs">{formatDuration(ev.duration_sec)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  )
}


function ToolBadge({ label, res }: { label: string; res: CentralSupplyChainToolSummary | undefined | null }) {
  if (!res) return <span className="text-xs text-slate-400">—</span>
  if (res.ok === false) {
    return <span className="text-xs px-1.5 py-0.5 rounded bg-red-100 text-red-700" title={res.error ?? ''}>{label}: {'×'}</span>
  }
  const cls = res.count > 0 ? 'bg-amber-100 text-amber-700' : 'bg-green-100 text-green-700'
  return <span className={`text-xs px-1.5 py-0.5 rounded ${cls}`}>{label}: {res.count}</span>
}

// PHP (Centrala's own ovh/*.php code) is intentionally only scanned on
// whichever agent happens to have a PHP CLI installed — most agents won't,
// and that's expected, not an error. A red "×" there would look like every
// other tenant is broken; render that specific case as a neutral "n/a"
// instead, matching the local Security page's same distinction.
function PhpToolBadge({ res }: { res: CentralSupplyChainToolSummary | undefined | null }) {
  if (!res) return <span className="text-xs text-slate-400">—</span>
  if (res.ok === false) {
    const notInstalled = (res.error ?? '').includes('not found on PATH')
    if (notInstalled) {
      return <span className="text-xs text-slate-400" title={res.error ?? ''}>{'n/a'}</span>
    }
    return <span className="text-xs px-1.5 py-0.5 rounded bg-red-100 text-red-700" title={res.error ?? ''}>{'PHP: ×'}</span>
  }
  const cls = res.count > 0 ? 'bg-amber-100 text-amber-700' : 'bg-green-100 text-green-700'
  return <span className={`text-xs px-1.5 py-0.5 rounded ${cls}`}>{'PHP'}: {res.count}</span>
}

function SupplyChainCentralPanel() {
  const { t } = useTranslation()
  const [rows, setRows] = useState<Array<{ tenant: string; last_seen: string | null; age_sec: number | null; supply_chain_status: CentralSupplyChainStatus | null }>>([])
  const [pending, setPending] = useState<Array<{ tenant: string; queued_at: string }>>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)

  const reload = async () => {
    try {
      const [s, p] = await Promise.all([centralApi.supplyChainStatusAll(), centralApi.pendingSupplyChainScans()])
      setRows(s.tenants ?? [])
      setPending(p.pending ?? [])
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
    const iv = setInterval(reload, 30000)
    return () => clearInterval(iv)
  }, [])

  const pendingSet = new Set(pending.map(p => p.tenant))

  const scanNow = async (tenant: string) => {
    setBusy(tenant)
    try {
      await centralApi.requestSupplyChainScan(tenant)
      await reload()
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setBusy(null)
    }
  }

  const scanAll = async () => {
    const targets = rows.map(r => r.tenant).filter(tn => !pendingSet.has(tn))
    if (targets.length === 0) return
    setBusy('__all__')
    try {
      // Same reasoning as LinuxCentralPanel/WindowsCentralPanel's scanAll —
      // each request just writes an OVH-side marker file for its own
      // tenant, so firing them concurrently is safe (no shared state to
      // race on between tenants).
      await Promise.all(targets.map(tn => centralApi.requestSupplyChainScan(tn)))
      await reload()
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">{t('supplyChainCentral.title')}</h3>
        <button onClick={reload} className="text-xs text-indigo-600 hover:underline">{t('common.refresh')}</button>
      </div>
      <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded p-2">
        {t('supplyChainCentral.intro')}
      </div>
      {err && <div className="text-sm text-red-600">{err}</div>}
      {rows.length > 0 && (
        <button onClick={scanAll} disabled={busy !== null}
          className="text-xs px-2.5 py-1 rounded bg-indigo-600 text-white hover:bg-indigo-700 disabled:opacity-50">
          {t('supplyChainCentral.scanAll', { count: rows.length })}
        </button>
      )}
      {loading ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : rows.length === 0 ? (
        <div className="text-sm text-slate-500">{t('supplyChainCentral.noTenants')}</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500 border-b">
                <th className="py-1">Tenant</th>
                <th>{t('supplyChainCentral.lastScan')}</th>
                <th>pip</th>
                <th>npm</th>
                <th>Bandit</th>
                <th>ESLint</th>
                <th title={t('supplyChainCentral.phpHint') as string}>{t('supplyChainCentral.phpColumn')}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {rows.map(r => {
                const sc = r.supply_chain_status
                const queued = pendingSet.has(r.tenant)
                return (
                  <tr key={r.tenant} className="border-b border-slate-100">
                    <td className="py-2">{r.tenant}</td>
                    <td className="text-xs text-slate-500">
                      {sc?.last_run ? new Date(sc.last_run).toLocaleString() : t('supplyChainCentral.neverScanned')}
                    </td>
                    <td><ToolBadge label="pip" res={sc?.pip} /></td>
                    <td><ToolBadge label="npm" res={sc?.npm} /></td>
                    <td><ToolBadge label="Bandit" res={sc?.bandit} /></td>
                    <td><ToolBadge label="ESLint" res={sc?.eslint} /></td>
                    <td><PhpToolBadge res={sc?.php} /></td>
                    <td className="text-right">
                      {queued ? (
                        <span className="text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-700">{t('supplyChainCentral.queued')}</span>
                      ) : (
                        <button onClick={() => scanNow(r.tenant)} disabled={busy === r.tenant}
                          className="text-xs text-indigo-600 hover:underline">
                          {t('supplyChainCentral.scanNow')}
                        </button>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}


export function LinuxCentralPanel() {
  const { t } = useTranslation()
  const [rows, setRows] = useState<Array<{ tenant: string; host: CentralLinuxHostStatus }>>([])
  const [pendingScans, setPendingScans] = useState<Array<{ tenant: string; queued_at: string }>>([])
  const [pendingUpgrades, setPendingUpgrades] = useState<Array<{ tenant: string; host_id: number; queued_at: string }>>([])
  const [pendingRestarts, setPendingRestarts] = useState<Array<{ tenant: string; host_id: number; queued_at: string }>>([])
  const [tenants, setTenants] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)
  const [busyScan, setBusyScan] = useState<string | null>(null)
  const [busyUpgrade, setBusyUpgrade] = useState<string | null>(null)
  const [busyAction, setBusyAction] = useState<string | null>(null)

  const reload = async () => {
    try {
      const [s, ps, pu, pr] = await Promise.all([
        centralApi.linuxHostsStatusAll(),
        centralApi.pendingLinuxScans(),
        centralApi.pendingLinuxAptUpgrades(),
        centralApi.pendingLinuxRestarts(),
      ])
      const flat: Array<{ tenant: string; host: CentralLinuxHostStatus }> = []
      for (const tRow of s.tenants) {
        for (const h of tRow.linux_hosts) flat.push({ tenant: tRow.tenant, host: h })
      }
      setRows(flat)
      setTenants(s.tenants.map(tRow => tRow.tenant))
      setPendingScans(ps.pending ?? [])
      setPendingUpgrades(pu.pending ?? [])
      setPendingRestarts(pr.pending ?? [])
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
    const iv = setInterval(reload, 30000)
    return () => clearInterval(iv)
  }, [])

  const scanPendingSet = new Set(pendingScans.map(p => p.tenant))
  const upgradePendingSet = new Set(pendingUpgrades.map(p => `${p.tenant}:${p.host_id}`))
  const restartPendingSet = new Set(pendingRestarts.map(p => `${p.tenant}:${p.host_id}`))

  const scanNow = async (tenant: string) => {
    setBusyScan(tenant)
    try { await centralApi.requestLinuxScan(tenant); await reload() }
    catch (e) { showMessage((e as Error).message) }
    finally { setBusyScan(null) }
  }

  const scanAll = async () => {
    const targets = tenants.filter(tn => !scanPendingSet.has(tn))
    if (targets.length === 0) return
    setBusyScan('__all__')
    try {
      // Fan out to every connected tenant's agent — each just writes an
      // OVH-side marker file, so firing them concurrently is safe (no
      // shared state between tenants to race on).
      await Promise.all(targets.map(tn => centralApi.requestLinuxScan(tn)))
      await reload()
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setBusyScan(null)
    }
  }

  const upgradeNow = async (tenant: string, hostId: number) => {
    const key = `${tenant}:${hostId}`
    setBusyUpgrade(key)
    try { await centralApi.requestLinuxAptUpgrade(tenant, hostId); await reload() }
    catch (e) { showMessage((e as Error).message) }
    finally { setBusyUpgrade(null) }
  }

  const restartNow = async (tenant: string, hostId: number) => {
    const reason = await askText(t('linuxCentral.reasonPromptRestart') as string)
    if (reason === null) return
    if (!reason.trim()) { showMessage(t('linuxCentral.reasonRequired') as string); return }
    const key = `${tenant}:${hostId}`
    setBusyAction(key)
    try { await centralApi.requestLinuxRestart(tenant, hostId, reason.trim()); await reload() }
    catch (e) { showMessage((e as Error).message) }
    finally { setBusyAction(null) }
  }

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">{t('linuxCentral.title')}</h3>
        <button onClick={reload} className="text-xs text-indigo-600 hover:underline">{t('common.refresh')}</button>
      </div>
      <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded p-2">
        {t('linuxCentral.intro')}
      </div>
      {err && <div className="text-sm text-red-600">{err}</div>}

      {tenants.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <button onClick={scanAll} disabled={busyScan !== null}
            className="text-xs px-2.5 py-1 rounded bg-indigo-600 text-white hover:bg-indigo-700 disabled:opacity-50">
            {t('linuxCentral.scanAll', { count: tenants.length })}
          </button>
          <span className="text-slate-300">|</span>
          {tenants.map(tn => {
            const queued = scanPendingSet.has(tn)
            return (
              <button key={tn} onClick={() => scanNow(tn)} disabled={busyScan === tn || busyScan === '__all__' || queued}
                className={`text-xs px-2 py-1 rounded border ${queued ? 'bg-amber-100 text-amber-700 border-amber-200' : 'border-slate-300 text-indigo-600 hover:bg-indigo-50'}`}>
                {queued ? t('linuxCentral.scanQueued', { tenant: tn }) : t('linuxCentral.scanTenant', { tenant: tn })}
              </button>
            )
          })}
        </div>
      )}

      {loading ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : rows.length === 0 ? (
        <div className="text-sm text-slate-500">{t('linuxCentral.noHosts')}</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500 border-b">
                <th className="py-1">Tenant</th>
                <th>Host</th>
                <th>{t('linuxCentral.distro')}</th>
                <th>{t('linuxCentral.pending')}</th>
                <th>{t('linuxCentral.lastCheck')}</th>
                <th>{t('linuxCentral.lastUpgrade')}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ tenant, host }) => {
                const key = `${tenant}:${host.id}`
                const queued = upgradePendingSet.has(key)
                return (
                  <Fragment key={key}>
                    <tr className="border-b border-slate-100">
                      <td className="py-2">{tenant}</td>
                      <td className="font-mono text-xs">{host.hostname || host.ip}</td>
                      <td className="text-xs text-slate-500">{host.distro_pretty ?? '—'}</td>
                      <td>
                        {host.upgradable_count != null ? (
                          <span className={`text-xs px-1.5 py-0.5 rounded ${host.upgradable_count > 0 ? 'bg-amber-100 text-amber-700' : 'bg-green-100 text-green-700'}`}>
                            {host.upgradable_count}
                          </span>
                        ) : <span className="text-xs text-slate-400">—</span>}
                        {host.reboot_required && (
                          <span className="ml-1 text-xs px-1.5 py-0.5 rounded bg-red-100 text-red-700">{t('linuxCentral.rebootRequired')}</span>
                        )}
                      </td>
                      <td className="text-xs text-slate-500">{host.last_check_at ? new Date(host.last_check_at).toLocaleString() : '—'}</td>
                      <td className="text-xs text-slate-500">{host.last_upgrade_at ? new Date(host.last_upgrade_at).toLocaleString() : '—'}</td>
                      <td className="text-right space-x-2">
                        {queued ? (
                          <span className="text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-700">{t('linuxCentral.queued')}</span>
                        ) : (
                          <button onClick={() => upgradeNow(tenant, host.id)} disabled={busyUpgrade === `${tenant}:${host.id}`}
                            className="text-xs text-indigo-600 hover:underline">
                            {t('linuxCentral.upgradeNow')}
                          </button>
                        )}
                        {restartPendingSet.has(key) ? (
                          <span className="text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-700">{t('linuxCentral.queued')}</span>
                        ) : (
                          <button onClick={() => restartNow(tenant, host.id)} disabled={busyAction === key}
                            className="text-xs text-indigo-600 hover:underline">
                            {t('linuxCentral.restartNow')}
                          </button>
                        )}
                      </td>
                    </tr>
                    <tr className="border-b border-slate-100">
                      <td colSpan={6} className="pb-2">
                        <HostUtilizationRow
                          cpuPct={host.cpu_used_pct} memPct={host.mem_used_pct} memTotalBytes={host.mem_total_bytes}
                          disks={(host.disks ?? []).map(d => ({ label: d.mount_point || '?', pct: d.pct, totalBytes: d.total_bytes }))}
                          cpuLabel={t('dell.component.cpu') as string} memLabel={t('dell.component.memory') as string}
                          diskLabel={t('dell.component.storage') as string}
                          CpuIcon={Cpu} MemIcon={MemoryStick} DiskIcon={HardDrive}
                        />
                      </td>
                    </tr>
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}


export function WindowsCentralPanel() {
  const { t } = useTranslation()
  const [rows, setRows] = useState<Array<{ tenant: string; host: CentralWindowsHostStatus }>>([])
  const [pendingScans, setPendingScans] = useState<Array<{ tenant: string; queued_at: string }>>([])
  const [pendingUpdates, setPendingUpdates] = useState<Array<{ tenant: string; host_id: number; queued_at: string }>>([])
  const [pendingRestarts, setPendingRestarts] = useState<Array<{ tenant: string; host_id: number; queued_at: string }>>([])
  const [pendingToggles, setPendingToggles] = useState<Array<{ tenant: string; enabled: boolean; queued_at: string }>>([])
  const [manageEnabledByTenant, setManageEnabledByTenant] = useState<Record<string, boolean>>({})
  const [tenants, setTenants] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)
  const [busyScan, setBusyScan] = useState<string | null>(null)
  const [busyAction, setBusyAction] = useState<string | null>(null)
  const [busyToggle, setBusyToggle] = useState<string | null>(null)

  const reload = async () => {
    try {
      const [s, ps, pu, pr, pt] = await Promise.all([
        centralApi.windowsHostsStatusAll(),
        centralApi.pendingWindowsScans(),
        centralApi.pendingWindowsUpdates(),
        centralApi.pendingWindowsRestarts(),
        centralApi.pendingWindowsManageToggles(),
      ])
      const flat: Array<{ tenant: string; host: CentralWindowsHostStatus }> = []
      const enabledMap: Record<string, boolean> = {}
      for (const tRow of s.tenants) {
        for (const h of tRow.windows_hosts) flat.push({ tenant: tRow.tenant, host: h })
        enabledMap[tRow.tenant] = tRow.manage_enabled
      }
      setRows(flat)
      setManageEnabledByTenant(enabledMap)
      setTenants(s.tenants.map(tRow => tRow.tenant))
      setPendingScans(ps.pending ?? [])
      setPendingUpdates(pu.pending ?? [])
      setPendingRestarts(pr.pending ?? [])
      setPendingToggles(pt.pending ?? [])
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
    const iv = setInterval(reload, 30000)
    return () => clearInterval(iv)
  }, [])

  const scanPendingSet = new Set(pendingScans.map(p => p.tenant))
  const updatePendingSet = new Set(pendingUpdates.map(p => `${p.tenant}:${p.host_id}`))
  const restartPendingSet = new Set(pendingRestarts.map(p => `${p.tenant}:${p.host_id}`))

  const scanNow = async (tenant: string) => {
    setBusyScan(tenant)
    try { await centralApi.requestWindowsScan(tenant); await reload() }
    catch (e) { showMessage((e as Error).message) }
    finally { setBusyScan(null) }
  }

  const scanAll = async () => {
    const targets = tenants.filter(tn => !scanPendingSet.has(tn))
    if (targets.length === 0) return
    setBusyScan('__all__')
    try {
      await Promise.all(targets.map(tn => centralApi.requestWindowsScan(tn)))
      await reload()
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setBusyScan(null)
    }
  }

  const updateNow = async (tenant: string, hostId: number) => {
    const reason = await askText(t('windowsCentral.reasonPromptUpdate') as string)
    if (reason === null) return
    if (!reason.trim()) { showMessage(t('windowsCentral.reasonRequired') as string); return }
    const key = `${tenant}:${hostId}`
    setBusyAction(key)
    try { await centralApi.requestWindowsUpdate(tenant, hostId, reason.trim()); await reload() }
    catch (e) { showMessage((e as Error).message) }
    finally { setBusyAction(null) }
  }

  const restartNow = async (tenant: string, hostId: number) => {
    const reason = await askText(t('windowsCentral.reasonPromptRestart') as string)
    if (reason === null) return
    if (!reason.trim()) { showMessage(t('windowsCentral.reasonRequired') as string); return }
    const key = `${tenant}:${hostId}`
    setBusyAction(key)
    try { await centralApi.requestWindowsRestart(tenant, hostId, reason.trim()); await reload() }
    catch (e) { showMessage((e as Error).message) }
    finally { setBusyAction(null) }
  }

  const toggleManage = async (tenant: string, enabled: boolean) => {
    setBusyToggle(tenant)
    try { await centralApi.requestWindowsManageToggle(tenant, enabled); await reload() }
    catch (e) { showMessage((e as Error).message) }
    finally { setBusyToggle(null) }
  }

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">{t('windowsCentral.title')}</h3>
        <button onClick={reload} className="text-xs text-indigo-600 hover:underline">{t('common.refresh')}</button>
      </div>
      <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded p-2">
        {t('windowsCentral.intro')}
      </div>
      {err && <div className="text-sm text-red-600">{err}</div>}

      {tenants.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          {tenants.map(tn => {
            const pendingToggle = pendingToggles.find(p => p.tenant === tn)
            const enabled = manageEnabledByTenant[tn] ?? false
            return (
              <label key={tn} className="flex items-center gap-1.5 text-xs px-2 py-1 rounded border border-slate-300">
                <input type="checkbox" checked={pendingToggle ? pendingToggle.enabled : enabled}
                  disabled={busyToggle === tn || !!pendingToggle}
                  onChange={e => toggleManage(tn, e.target.checked)} />
                {tn}
                {pendingToggle && <span className="text-amber-600">({t('windowsCentral.queued')})</span>}
              </label>
            )
          })}
        </div>
      )}

      {tenants.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <button onClick={scanAll} disabled={busyScan !== null}
            className="text-xs px-2.5 py-1 rounded bg-indigo-600 text-white hover:bg-indigo-700 disabled:opacity-50">
            {t('windowsCentral.scanAll', { count: tenants.length })}
          </button>
          <span className="text-slate-300">|</span>
          {tenants.map(tn => {
            const queued = scanPendingSet.has(tn)
            return (
              <button key={tn} onClick={() => scanNow(tn)} disabled={busyScan === tn || busyScan === '__all__' || queued}
                className={`text-xs px-2 py-1 rounded border ${queued ? 'bg-amber-100 text-amber-700 border-amber-200' : 'border-slate-300 text-indigo-600 hover:bg-indigo-50'}`}>
                {queued ? t('windowsCentral.scanQueued', { tenant: tn }) : t('windowsCentral.scanTenant', { tenant: tn })}
              </button>
            )
          })}
        </div>
      )}

      {loading ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : rows.length === 0 ? (
        <div className="text-sm text-slate-500">{t('windowsCentral.noHosts')}</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500 border-b">
                <th className="py-1">Tenant</th>
                <th>Host</th>
                <th>{t('windowsCentral.os')}</th>
                <th>{t('windowsCentral.pending')}</th>
                <th>{t('windowsCentral.lastCheck')}</th>
                <th>{t('windowsCentral.lastUpgrade')}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ tenant, host }) => {
                const key = `${tenant}:${host.id}`
                const updateQueued = updatePendingSet.has(key)
                const restartQueued = restartPendingSet.has(key)
                return (
                  <Fragment key={key}>
                    <tr className="border-b border-slate-100">
                      <td className="py-2">{tenant}</td>
                      <td className="font-mono text-xs">{host.hostname || host.ip}</td>
                      <td className="text-xs text-slate-500">{host.os_name ?? '—'}</td>
                      <td>
                        {host.upgradable_count != null ? (
                          <span className={`text-xs px-1.5 py-0.5 rounded ${host.upgradable_count > 0 ? 'bg-amber-100 text-amber-700' : 'bg-green-100 text-green-700'}`}>
                            {host.upgradable_count}
                          </span>
                        ) : <span className="text-xs text-slate-400">—</span>}
                        {host.reboot_required && (
                          <span className="ml-1 text-xs px-1.5 py-0.5 rounded bg-red-100 text-red-700">{t('windowsCentral.rebootRequired')}</span>
                        )}
                      </td>
                      <td className="text-xs text-slate-500">{host.last_check_at ? new Date(host.last_check_at).toLocaleString() : '—'}</td>
                      <td className="text-xs text-slate-500">{host.last_upgrade_at ? new Date(host.last_upgrade_at).toLocaleString() : '—'}</td>
                      <td className="text-right space-x-2">
                        {updateQueued ? (
                          <span className="text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-700">{t('windowsCentral.queued')}</span>
                        ) : (
                          <button onClick={() => updateNow(tenant, host.id)} disabled={busyAction === key}
                            className="text-xs text-indigo-600 hover:underline">
                            {t('windowsCentral.updateNow')}
                          </button>
                        )}
                        {restartQueued ? (
                          <span className="text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-700">{t('windowsCentral.queued')}</span>
                        ) : (
                          <button onClick={() => restartNow(tenant, host.id)} disabled={busyAction === key}
                            className="text-xs text-indigo-600 hover:underline">
                            {t('windowsCentral.restartNow')}
                          </button>
                        )}
                      </td>
                    </tr>
                    <tr className="border-b border-slate-100">
                      <td colSpan={6} className="pb-2">
                        <HostUtilizationRow
                          cpuPct={host.cpu_used_pct} memPct={host.mem_used_pct} memTotalBytes={host.mem_total_bytes}
                          disks={(host.disks ?? []).map(d => ({ label: d.drive_letter || '?', pct: d.pct, totalBytes: d.total_bytes }))}
                          cpuLabel={t('dell.component.cpu') as string} memLabel={t('dell.component.memory') as string}
                          diskLabel={t('dell.component.storage') as string}
                          CpuIcon={Cpu} MemIcon={MemoryStick} DiskIcon={HardDrive}
                        />
                      </td>
                    </tr>
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}


function TunnelCentralPanel() {
  const { t } = useTranslation()
  const [rows, setRows] = useState<Array<{ tenant: string; tunnel: CentralTunnelStatus }>>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)

  const reload = async () => {
    try {
      const s = await centralApi.tunnelStatusAll()
      const flat: Array<{ tenant: string; tunnel: CentralTunnelStatus }> = []
      for (const tRow of s.tenants) {
        for (const tun of tRow.tunnels) flat.push({ tenant: tRow.tenant, tunnel: tun })
      }
      setRows(flat)
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
    const iv = setInterval(reload, 30000)
    return () => clearInterval(iv)
  }, [])

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">{t('tunnelCentral.title')}</h3>
        <button onClick={reload} className="text-xs text-indigo-600 hover:underline">{t('common.refresh')}</button>
      </div>
      <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded p-2">
        {t('tunnelCentral.intro')}
      </div>
      {err && <div className="text-sm text-red-600">{err}</div>}

      {loading ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : rows.length === 0 ? (
        <div className="text-sm text-slate-500">{t('tunnelCentral.noTunnels')}</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500 border-b">
                <th className="py-1">Tenant</th>
                <th>{t('tunnelCentral.device')}</th>
                <th>{t('tunnelCentral.type')}</th>
                <th>{t('tunnelCentral.name')}</th>
                <th>{t('tunnelCentral.status')}</th>
                <th>{t('ipsecWatch.column')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ tenant, tunnel }, i) => (
                <tr key={`${tenant}:${tunnel.tunnel_type}:${tunnel.tunnel_name}:${i}`} className="border-b border-slate-100">
                  <td className="py-2">{tenant}</td>
                  <td className="font-mono text-xs">{tunnel.device_name}</td>
                  <td className="text-xs text-slate-500 uppercase">{tunnel.tunnel_type}</td>
                  <td className="font-mono text-xs">{tunnel.status === 'error' ? '—' : tunnel.tunnel_name}</td>
                  <td>
                    <span
                      title={tunnel.detail ?? undefined}
                      className={`text-xs px-1.5 py-0.5 rounded ${
                        tunnel.status === 'up' ? 'bg-green-100 text-green-700'
                        : tunnel.status === 'error' ? 'bg-amber-100 text-amber-700'
                        : 'bg-red-100 text-red-700'
                      }`}
                    >
                      {tunnel.status === 'error' ? t('tunnelCentral.queryError') : tunnel.status}
                    </span>
                    {tunnel.status === 'error' && tunnel.detail && (
                      <span className="ml-1 text-xs text-slate-400">{tunnel.detail}</span>
                    )}
                  </td>
                  <td className="py-1"><IpsecTunnelWatch tenant={tenant} tunnel={tunnel} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}


function HypervCentralPanel() {
  const { t } = useTranslation()
  const [rows, setRows] = useState<Array<{ tenant: string; host: CentralHypervHostStatus }>>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)

  const reload = async () => {
    try {
      const s = await centralApi.hypervHostsStatusAll()
      const flat: Array<{ tenant: string; host: CentralHypervHostStatus }> = []
      for (const tRow of s.tenants) {
        for (const h of tRow.hosts) flat.push({ tenant: tRow.tenant, host: h })
      }
      setRows(flat)
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
    const iv = setInterval(reload, 30000)
    return () => clearInterval(iv)
  }, [])

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">{t('hypervCentral.title')}</h3>
        <button onClick={reload} className="text-xs text-indigo-600 hover:underline">{t('common.refresh')}</button>
      </div>
      {err && <div className="text-sm text-red-600">{err}</div>}

      {loading ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : rows.length === 0 ? (
        <div className="text-sm text-slate-500">{t('hypervCentral.noHosts')}</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500 border-b">
                <th className="py-1">Tenant</th>
                <th>{t('hypervCentral.host')}</th>
                <th>{t('hypervCentral.vms')}</th>
                <th>{t('hypervCentral.notRunning')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ tenant, host }) => (
                <tr key={`${tenant}:${host.id}`} className="border-b border-slate-100 align-top">
                  <td className="py-2">{tenant}</td>
                  <td className="font-mono text-xs">{host.hostname || host.ip}</td>
                  <td>
                    <span className={`text-xs px-1.5 py-0.5 rounded ${
                      (host.vm_count_running ?? 0) === (host.vm_count_total ?? 0)
                        ? 'bg-green-100 text-green-700' : 'bg-amber-100 text-amber-700'
                    }`}>
                      {host.vm_count_running ?? 0}/{host.vm_count_total ?? 0}
                    </span>
                  </td>
                  <td className="text-xs text-slate-600">
                    {host.vms_not_running.length === 0 ? '—' : host.vms_not_running.join(', ')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}


function WanLinksCentralPanel() {
  const { t } = useTranslation()
  const [rows, setRows] = useState<Array<{ tenant: string; link: CentralWanLinkStatus }>>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)

  const reload = async () => {
    try {
      const s = await centralApi.wanLinksStatusAll()
      const flat: Array<{ tenant: string; link: CentralWanLinkStatus }> = []
      for (const tRow of s.tenants) {
        for (const link of tRow.links) flat.push({ tenant: tRow.tenant, link })
      }
      setRows(flat)
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
    const iv = setInterval(reload, 30000)
    return () => clearInterval(iv)
  }, [])

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">{t('wanLinksCentral.title')}</h3>
        <button onClick={reload} className="text-xs text-indigo-600 hover:underline">{t('common.refresh')}</button>
      </div>
      <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded p-2">
        {t('wanLinksCentral.intro')}
      </div>
      {err && <div className="text-sm text-red-600">{err}</div>}

      {loading ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : rows.length === 0 ? (
        <div className="text-sm text-slate-500">{t('wanLinksCentral.noLinks')}</div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500 border-b">
                <th className="py-1">Tenant</th>
                <th>{t('wanLinksCentral.device')}</th>
                <th>{t('wanLinksCentral.iface')}</th>
                <th>{t('wanLinksCentral.status')}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ tenant, link }, i) => (
                <tr key={`${tenant}:${link.device_name}:${link.iface}:${i}`} className="border-b border-slate-100">
                  <td className="py-2">{tenant}</td>
                  <td className="font-mono text-xs">{link.device_name}</td>
                  <td className="font-mono text-xs">{link.iface}</td>
                  <td>
                    <span
                      className={`text-xs px-1.5 py-0.5 rounded ${
                        link.status === 'up' ? 'bg-green-100 text-green-700'
                          : link.status === 'disabled' ? 'bg-slate-100 text-slate-600' : 'bg-red-100 text-red-700'
                      }`}
                    >
                      {link.status}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}




function dellHealthClass(h: string | null): string {
  if (h === 'Critical') return 'bg-red-100 text-red-700'
  if (h === 'Warning') return 'bg-amber-100 text-amber-700'
  if (h === 'OK') return 'bg-green-100 text-green-700'
  return 'bg-slate-100 text-slate-500'
}

// Own top-level Central tab ("Serwery fizyczne") rather than a panel
// tucked inside Monitoring — the user asked for the same graphical tile
// view built for the agent's own Dell/BMC page to also be available in
// Central, promoted to its own clearly-findable position rather than
// duplicating the data in two different visual styles in two places.
export function PhysicalServersPanel() {
  const { t } = useTranslation()
  const [rows, setRows] = useState<Array<{ tenant: string; server: CentralDellServerStatus }>>([])
  const [pendingChecks, setPendingChecks] = useState<Array<{ tenant: string; server_id: number; queued_at: string }>>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)
  const [busyCheck, setBusyCheck] = useState<string | null>(null)
  const [detail, setDetail] = useState<{ tenant: string; server: CentralDellServerStatus } | null>(null)

  const reload = async () => {
    try {
      const [s, pc] = await Promise.all([
        centralApi.dellServersStatusAll(),
        centralApi.pendingDellChecks(),
      ])
      const flat: Array<{ tenant: string; server: CentralDellServerStatus }> = []
      for (const tRow of s.tenants) {
        for (const srv of tRow.dell_servers) flat.push({ tenant: tRow.tenant, server: srv })
      }
      setRows(flat)
      setPendingChecks(pc.pending ?? [])
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
    // Underlying data only refreshes every MIKROTIK_DELL_CHECK_MIN
    // (default 30 min) on the agent itself — polling this panel more
    // often than that just re-reads the same snapshot, so a longer
    // interval than the other Central panels is deliberate here.
    const iv = setInterval(reload, 5 * 60_000)
    return () => clearInterval(iv)
  }, [])

  const checkPendingSet = new Set(pendingChecks.map(p => `${p.tenant}:${p.server_id}`))

  const checkNow = async (tenant: string, serverId: number) => {
    const key = `${tenant}:${serverId}`
    setBusyCheck(key)
    try { await centralApi.requestDellCheck(tenant, serverId); await reload() }
    catch (e) { showMessage((e as Error).message) }
    finally { setBusyCheck(null) }
  }

  const checkAll = async () => {
    const targets = rows.filter(({ tenant, server }) => !checkPendingSet.has(`${tenant}:${server.id}`))
    if (targets.length === 0) return
    setBusyCheck('__all__')
    try {
      // Read-only health re-check (Redfish GET / local iSM query) queued
      // per server, same fan-out reasoning as the Linux/Windows/supply-
      // chain "scan all" buttons — each just writes its own marker file.
      await Promise.all(targets.map(({ tenant, server }) => centralApi.requestDellCheck(tenant, server.id)))
      await reload()
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setBusyCheck(null)
    }
  }

  const byTenant: Record<string, CentralDellServerStatus[]> = {}
  for (const { tenant, server } of rows) {
    (byTenant[tenant] ??= []).push(server)
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">{t('dellCentral.title')}</h2>
          <p className="text-sm text-slate-500">{t('dellCentral.intro')}</p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {rows.length > 0 && (
            <button onClick={checkAll} disabled={busyCheck !== null}
              className="text-xs px-2.5 py-1 rounded bg-indigo-600 text-white hover:bg-indigo-700 disabled:opacity-50">
              {t('dellCentral.checkAll', { count: rows.length })}
            </button>
          )}
          <button onClick={reload} className="text-xs text-indigo-600 hover:underline">{t('common.refresh')}</button>
        </div>
      </div>
      {err && <div className="text-sm text-red-600 bg-red-50 border border-red-200 rounded p-3">{err}</div>}

      {loading ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : rows.length === 0 ? (
        <div className="text-sm text-slate-500">{t('dellCentral.noServers')}</div>
      ) : (
        Object.entries(byTenant).map(([tenant, servers]) => (
          <div key={tenant} className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
            <h3 className="text-sm font-semibold text-slate-700">{tenant}</h3>
            {servers.map(server => {
              const key = `${tenant}:${server.id}`
              const queued = checkPendingSet.has(key)
              const components = server.components || {}
              return (
                <div key={server.id} className="border border-slate-200 rounded-lg p-3 space-y-2">
                  <div className="flex items-center justify-between flex-wrap gap-2">
                    <div>
                      <button onClick={() => setDetail({ tenant, server })} className="font-mono text-sm text-slate-800 hover:text-indigo-600 hover:underline">
                        {server.name || '—'}
                      </button>
                      {server.model && <span className="text-xs text-slate-500 ml-2">{server.model}</span>}
                      <span className="text-[10px] ml-2 inline-block px-1.5 py-0.5 rounded bg-slate-100 text-slate-600">
                        {VENDOR_LABELS[server.vendor ?? 'dell'] ?? server.vendor}
                      </span>
                    </div>
                    {server.health_rollup && (
                      <span className={`text-xs px-2 py-1 rounded ${dellHealthClass(server.health_rollup)}`}>
                        {t('dellCentral.health')}: {server.health_rollup}
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap gap-2 bg-slate-50 border border-slate-200 rounded-xl p-2">
                    {DELL_COMPONENT_KEYS.map(k => (
                      <ComponentTile key={k} label={t(`dell.component.${k}`) as string}
                        value={(components as Record<string, string | null | undefined>)[k] ?? null}
                        Icon={COMPONENT_ICONS[k]} />
                    ))}
                  </div>

                  <DellSummaryStats details={server.details} />

                  <div className="flex items-center justify-between flex-wrap gap-2 text-xs text-slate-500">
                    <span>
                      {server.last_check_at ? new Date(server.last_check_at).toLocaleString() : '—'}
                      {server.details && (
                        <button onClick={() => setDetail({ tenant, server })} className="ml-3 text-indigo-600 hover:underline">{t('dellDetail.open')}</button>
                      )}
                    </span>
                    {queued ? (
                      <span className="text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-700">{t('dellCentral.queued')}</span>
                    ) : (
                      <button onClick={() => checkNow(tenant, server.id)} disabled={busyCheck === key}
                        className="text-xs text-indigo-600 hover:underline">
                        {t('dellCentral.checkNow')}
                      </button>
                    )}
                  </div>
                </div>
              )
            })}
          </div>
        ))
      )}

      <Modal open={detail !== null} onClose={() => setDetail(null)} className="max-w-6xl"
        title={detail ? `${detail.tenant} · ${detail.server.name || '—'}${detail.server.model ? ` — ${detail.server.model}` : ''}` : ''}>
        <div className="max-h-[78vh] overflow-y-auto pr-1">
          {detail && <DellServerDetail details={detail.server.details} history={detail.server.history ?? {}} />}
        </div>
      </Modal>
    </div>
  )
}


// Same "general resource health view in Central" concept as
// PhysicalServersPanel (Dell), extended to Mikrotik routers — CPU/RAM/disk
// as colorful percentage tiles (HostUtilizationRow, shared with Linux/
// Windows) rather than Dell's discrete health-enum tiles, since RouterOS
// resource data is numeric, not a health rollup. Read-only: no remote
// "check now" command, unlike Dell — the underlying data already refreshes
// on the agent's own hourly poll (services/resource_monitor.py), same
// cadence reasoning as Dell's own comment above.
function RouterDeviceCard({ tenant, device, pending, onOverride }: {
  tenant: string; device: CentralRouterStatus; pending: boolean
  onOverride: (tenant: string, deviceId: number, isRouter: boolean | null) => void
}) {
  const { t } = useTranslation()
  return (
    <div className="border border-slate-200 rounded-lg p-3 space-y-2">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div>
          <span className="font-mono text-sm text-slate-800">{device.name || '—'}</span>
          {device.board_name && <span className="text-xs text-slate-500 ml-2">{device.board_name}</span>}
        </div>
        <span className="text-xs text-slate-500">
          {device.last_check_at ? new Date(device.last_check_at).toLocaleString() : '—'}
        </span>
      </div>
      <HostUtilizationRow
        cpuPct={device.cpu_used_pct} memPct={device.mem_used_pct} memTotalBytes={device.mem_total_bytes}
        disks={[{ label: t('dell.component.storage') as string, pct: device.disk_used_pct, totalBytes: device.disk_total_bytes }]}
        cpuLabel={t('dell.component.cpu') as string} memLabel={t('dell.component.memory') as string}
        diskLabel={t('dell.component.storage') as string}
        CpuIcon={Cpu} MemIcon={MemoryStick} DiskIcon={HardDrive}
      />
      {device.temperature_c !== null && (
        <div className="flex">
          <UtilizationTile
            label={t('dell.component.temperature') as string} pct={device.temperature_c}
            formatValue={v => `${Math.round(v)}°C`} colorFn={temperatureColor} Icon={Thermometer}
          />
        </div>
      )}
      <div className="flex items-center gap-2 pt-1">
        <span className="text-xs text-slate-500">{t('routersCentral.classification')}:</span>
        {pending ? (
          <span className="text-xs px-2 py-0.5 rounded bg-amber-100 text-amber-700">{t('routersCentral.queued')}</span>
        ) : (
          <select
            value={device.is_override ? String(device.is_router) : 'auto'}
            onChange={e => {
              const v = e.target.value
              onOverride(tenant, device.id, v === 'auto' ? null : v === 'true')
            }}
            className="text-xs border border-slate-300 rounded px-1.5 py-1"
          >
            <option value="auto">{t('routersCentral.auto', { detected: device.is_router ? t('routersCentral.router') : t('routersCentral.other') })}</option>
            <option value="true">{t('routersCentral.forceRouter')}</option>
            <option value="false">{t('routersCentral.forceOther')}</option>
          </select>
        )}
      </div>
    </div>
  )
}

export function RoutersCentralPanel() {
  const { t } = useTranslation()
  const [rows, setRows] = useState<Array<{ tenant: string; router: CentralRouterStatus }>>([])
  const [pending, setPending] = useState<Array<{ tenant: string; device_id: number }>>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)
  const [showOthers, setShowOthers] = useState<Record<string, boolean>>({})

  const reload = async () => {
    try {
      const [s, p] = await Promise.all([centralApi.routersStatusAll(), centralApi.pendingDeviceRouterOverrides()])
      const flat: Array<{ tenant: string; router: CentralRouterStatus }> = []
      for (const tRow of s.tenants) {
        for (const router of tRow.routers) flat.push({ tenant: tRow.tenant, router })
      }
      setRows(flat)
      setPending(p.pending ?? [])
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setLoading(false)
    }
  }

  const handleOverride = async (tenant: string, deviceId: number, isRouter: boolean | null) => {
    try {
      await centralApi.requestDeviceRouterOverride(tenant, deviceId, isRouter)
      await reload()
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  useEffect(() => {
    reload()
    const iv = setInterval(reload, 5 * 60_000)
    return () => clearInterval(iv)
  }, [])

  const pendingSet = new Set(pending.map(p => `${p.tenant}:${p.device_id}`))
  const byTenant: Record<string, { routers: CentralRouterStatus[]; others: CentralRouterStatus[] }> = {}
  for (const { tenant, router } of rows) {
    const bucket = (byTenant[tenant] ??= { routers: [], others: [] })
    ;(router.is_router ? bucket.routers : bucket.others).push(router)
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">{t('routersCentral.title')}</h2>
          <p className="text-sm text-slate-500">{t('routersCentral.intro')}</p>
        </div>
        <button onClick={reload} className="text-xs text-indigo-600 hover:underline shrink-0">{t('common.refresh')}</button>
      </div>
      {err && <div className="text-sm text-red-600 bg-red-50 border border-red-200 rounded p-3">{err}</div>}

      {loading ? (
        <div className="text-sm text-slate-500">{t('common.loading')}</div>
      ) : rows.length === 0 ? (
        <div className="text-sm text-slate-500">{t('routersCentral.noRouters')}</div>
      ) : (
        Object.entries(byTenant).map(([tenant, { routers, others }]) => (
          <div key={tenant} className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
            <h3 className="text-sm font-semibold text-slate-700">{tenant}</h3>
            {routers.map(device => (
              <RouterDeviceCard key={device.id} tenant={tenant} device={device}
                pending={pendingSet.has(`${tenant}:${device.id}`)} onOverride={handleOverride} />
            ))}
            {others.length > 0 && (
              <div className="pt-1">
                <button onClick={() => setShowOthers(s => ({ ...s, [tenant]: !s[tenant] }))}
                  className="text-xs text-indigo-600 hover:underline">
                  {showOthers[tenant] ? t('routersCentral.hideOthers') : t('routersCentral.showOthers', { count: others.length })}
                </button>
                {showOthers[tenant] && (
                  <div className="space-y-3 pt-2">
                    {others.map(device => (
                      <RouterDeviceCard key={device.id} tenant={tenant} device={device}
                        pending={pendingSet.has(`${tenant}:${device.id}`)} onOverride={handleOverride} />
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        ))
      )}
    </div>
  )
}


export function AlertsPanel() {
  const { t } = useTranslation()
  const [channels, setChannels] = useState<AlertChannel[]>([])
  const [tenants, setTenants] = useState<string[]>([])
  const [err, setErr] = useState<string | null>(null)
  const cfg = centralConfig.load()

  const loadShared = async () => {
    try {
      const [chRes, tRes] = await Promise.all([
        centralApi.alertChannels(),
        centralApi.tenants(),
      ])
      setChannels(chRes.channels ?? [])
      setTenants((tRes.tenants ?? []).map(x => x.id))
      setErr(null)
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  useEffect(() => {
    if (cfg) loadShared()
  }, [])

  if (!cfg) {
    return (
      <div className="bg-amber-50 border border-amber-200 rounded p-4 text-sm text-amber-800">
        {t('alerts.needsCentral')}
      </div>
    )
  }

  return (
    <div className="space-y-4">
      {err && (
        <div className="bg-red-50 border border-red-200 rounded p-3 text-sm text-red-700">{err}</div>
      )}
      <div className="text-sm text-slate-600 bg-slate-50 border border-slate-200 rounded p-3">
        {t('alerts.intro')}
      </div>
      <ChannelsPanel onChange={loadShared} />
      <RulesPanel channels={channels} tenants={tenants} />
      <HistoryPanel />
    </div>
  )
}


// Status/monitoring views — WAN reachability, supply-chain scan, Linux
// patch status — split out from AlertsPanel (which is now just channel/
// rule configuration + history): these are live status boards you check,
// not alert setup, so they don't belong mixed in with it.
export function MonitoringPanel() {
  const { t } = useTranslation()
  const [channels, setChannels] = useState<AlertChannel[]>([])
  const [tenants, setTenants] = useState<string[]>([])
  const [err, setErr] = useState<string | null>(null)
  const cfg = centralConfig.load()

  useEffect(() => {
    if (!cfg) return
    (async () => {
      try {
        const [chRes, tRes] = await Promise.all([
          centralApi.alertChannels(),
          centralApi.tenants(),
        ])
        setChannels(chRes.channels ?? [])
        setTenants((tRes.tenants ?? []).map(x => x.id))
        setErr(null)
      } catch (e) {
        setErr((e as Error).message)
      }
    })()
  }, [])

  if (!cfg) {
    return (
      <div className="bg-amber-50 border border-amber-200 rounded p-4 text-sm text-amber-800">
        {t('alerts.needsCentral')}
      </div>
    )
  }

  return (
    <div className="space-y-4">
      {err && (
        <div className="bg-red-50 border border-red-200 rounded p-3 text-sm text-red-700">{err}</div>
      )}
      <div className="text-sm text-slate-600 bg-slate-50 border border-slate-200 rounded p-3">
        {t('monitoring.intro')}
      </div>
      <EdgeMonitoringPanel channels={channels} tenants={tenants} />
      <WanLinksCentralPanel />
      <TunnelCentralPanel />
      <HypervCentralPanel />
      <SupplyChainCentralPanel />
    </div>
  )
}
