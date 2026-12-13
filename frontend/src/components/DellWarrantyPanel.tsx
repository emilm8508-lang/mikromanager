import { useEffect, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { CheckCircle2, RefreshCw, Settings, ShieldCheck, XCircle } from 'lucide-react'
import { systemApi } from '../lib/api'
import { Card, CardHeader, CardContent } from './ui/Card'
import { Button } from './ui/Button'
import { Input } from './ui/Input'
import { Badge } from './ui/Badge'

function errorMessage(e: unknown): string {
  const err = e as { response?: { data?: { detail?: string } }; message?: string }
  return err?.response?.data?.detail || err?.message || String(e)
}

// 3.95: Dell TechDirect - the warranty end and ship date of Dell assets by service tag (services/dell_warranty.py). The client secret is
// kept encrypted by the agent and never shown again; an empty field keeps it.
export function DellWarrantyPanel() {
  const { t } = useTranslation()
  const { data: status, refetch } = useQuery({ queryKey: ['dell-warranty'], queryFn: systemApi.dellWarrantyStatus })
  const [form, setForm] = useState({ client_id: '', client_secret: '' })
  const [editing, setEditing] = useState(false)
  const [testResult, setTestResult] = useState<{ ok: boolean; error?: string } | null>(null)

  useEffect(() => {
    if (status && !editing) setForm({ client_id: status.client_id || '', client_secret: '' })
  }, [status, editing])

  const save = useMutation({
    mutationFn: () => systemApi.dellWarrantyConfigure(form),
    onSuccess: () => { setEditing(false); setTestResult(null); void refetch() },
  })
  const test = useMutation({
    mutationFn: systemApi.dellWarrantyTest,
    onSuccess: r => setTestResult(r),
    onError: e => setTestResult({ ok: false, error: errorMessage(e) }),
  })
  const run = useMutation({ mutationFn: systemApi.dellWarrantyRun, onSettled: () => { void refetch() } })

  const last = status?.last_run
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck size={15} className="text-indigo-600" />
            <h2 className="text-sm font-semibold text-slate-700">{t('central.dellHeader')}</h2>
            {status?.enabled ? <Badge variant="green">{t('central.enabled')}</Badge> : <Badge variant="gray">{t('central.disabled')}</Badge>}
          </div>
          {!editing && (
            <Button size="sm" variant="ghost" onClick={() => setEditing(true)}>
              <Settings size={13} /> {t('common.edit')}
            </Button>
          )}
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-xs text-slate-500">{t('central.dellIntro')}</p>
        {editing ? (
          <form onSubmit={e => { e.preventDefault(); save.mutate() }} className="space-y-3">
            <Input label={t('central.dellClientId')} value={form.client_id}
              onChange={e => setForm(f => ({ ...f, client_id: e.target.value }))} />
            <Input label={t('central.dellClientSecret')} type="password"
              placeholder={status?.has_secret ? t('central.apiKeyKeep') as string : ''}
              value={form.client_secret} onChange={e => setForm(f => ({ ...f, client_secret: e.target.value }))} />
            {save.isError && <p className="text-xs text-red-700 flex items-center gap-1"><XCircle size={13} /> {errorMessage(save.error)}</p>}
            <div className="flex gap-2 justify-end pt-1">
              <Button type="button" variant="ghost" onClick={() => { setEditing(false); setTestResult(null); save.reset() }}>{t('common.cancel')}</Button>
              <Button type="submit" variant="primary" disabled={save.isPending}>{t('common.save')}</Button>
            </div>
          </form>
        ) : (
          <div className="space-y-2 text-sm">
            <div className="grid grid-cols-[140px_1fr] gap-y-1.5">
              <span className="text-slate-500">{t('central.dellClientId')}:</span>
              <span className="font-mono text-xs text-slate-800 break-all">{status?.client_id || '—'}</span>
              <span className="text-slate-500">{t('central.dellClientSecret')}:</span>
              <span className="text-slate-800">{status?.has_secret ? '••••••••' : '—'}</span>
              <span className="text-slate-500">{t('central.dellLastRun')}:</span>
              <span className="text-xs text-slate-800">
                {last ? (
                  <>
                    {last.finished_at?.slice(0, 16).replace('T', ' ') ?? last.started_at.slice(0, 16).replace('T', ' ')} UTC ·{' '}
                    {t('central.dellSummary', { candidates: last.candidates, answered: last.answered, updated: last.assets_updated })}
                    {last.error && <span className="block text-red-700">{last.error}</span>}
                  </>
                ) : t('central.dellNoRun')}
              </span>
            </div>
            <div className="pt-2 flex items-center gap-2 flex-wrap">
              <Button size="sm" variant="secondary" onClick={() => test.mutate()} disabled={!status?.enabled || test.isPending}>
                <RefreshCw size={13} /> {t('central.testConnection')}
              </Button>
              <Button size="sm" variant="secondary" onClick={() => run.mutate()} disabled={!status?.enabled || run.isPending || status?.running}>
                <RefreshCw size={13} className={run.isPending ? 'animate-spin' : ''} /> {t('central.dellRun')}
              </Button>
              {testResult && (testResult.ok
                ? <span className="text-xs text-green-700 flex items-center gap-1"><CheckCircle2 size={13} /> {t('central.connectionOk')}</span>
                : <span className="text-xs text-red-700 flex items-center gap-1"><XCircle size={13} /> {testResult.error || t('central.connectionFailed')}</span>)}
              {run.isError && <span className="text-xs text-red-700">{errorMessage(run.error)}</span>}
            </div>
            {!!status?.items.length && (
              <div className="overflow-x-auto pt-2">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="text-left text-slate-500 border-b border-slate-200">
                      <th className="py-1 pr-3 font-medium">{t('central.dellColTag')}</th>
                      <th className="py-1 pr-3 font-medium">{t('central.dellColProduct')}</th>
                      <th className="py-1 pr-3 font-medium">{t('central.dellColLevel')}</th>
                      <th className="py-1 pr-3 font-medium">{t('central.dellColShip')}</th>
                      <th className="py-1 font-medium">{t('central.dellColEnd')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {status.items.map(it => (
                      <tr key={it.tag} className="border-b border-slate-100">
                        <td className="py-1 pr-3 font-mono">{it.tag}</td>
                        {it.invalid ? (
                          <td colSpan={4} className="py-1 text-slate-400">{t('central.dellInvalid')}</td>
                        ) : (
                          <>
                            <td className="py-1 pr-3">{it.product || '—'}</td>
                            <td className="py-1 pr-3">{it.level || '—'}</td>
                            <td className="py-1 pr-3">{it.ship_date || '—'}</td>
                            <td className={`py-1 ${it.warranty_end && it.warranty_end < new Date().toISOString().slice(0, 10) ? 'text-red-700' : ''}`}>{it.warranty_end || '—'}</td>
                          </>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  )
}
