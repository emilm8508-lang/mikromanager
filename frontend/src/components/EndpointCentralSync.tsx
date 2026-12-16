import { Link } from 'react-router-dom'
import { useMutation, useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { RefreshCw } from 'lucide-react'
import { systemApi } from '../lib/api'
import { Button } from './ui/Button'
import { Badge } from './ui/Badge'

// 3.96: the hourly read-only sync of Endpoint Central (services/endpointcentral_sync.py) - the last pass, what each source answered
// (with the field names it had, to check the real shape), and the computers read with the asset each was joined to.
export function EndpointCentralSync() {
  const { t } = useTranslation()
  const { data, refetch } = useQuery({ queryKey: ['endpointcentral-sync'], queryFn: systemApi.endpointcentralSync, refetchInterval: 60_000 })
  const run = useMutation({ mutationFn: systemApi.endpointcentralSyncRun, onSettled: () => { void refetch() } })
  const last = data?.last_run
  const tone = last?.outcome === 'ok' ? 'green' as const : last?.outcome === 'partial' ? 'yellow' as const : 'red' as const
  return (
    <div className="pt-3 border-t border-slate-100 space-y-2">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <p className="text-xs text-slate-500">{t('central.ecSyncIntro', { minutes: data?.interval_min ?? 60 })}</p>
        <Button size="sm" variant="secondary" onClick={() => run.mutate()} disabled={run.isPending || data?.running}>
          <RefreshCw size={13} className={run.isPending ? 'animate-spin' : ''} /> {t('central.ecSyncRun')}
        </Button>
      </div>
      {!last ? <p className="text-xs text-slate-500">{t('central.ecSyncNone')}</p> : (
        <div className="text-xs space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <Badge variant={tone}>{last.outcome}</Badge>
            <span className="text-slate-600">{new Date(last.started_at + 'Z').toLocaleString()}</span>
            <span className="text-slate-700">{t('central.ecSyncSummary', { computers: last.computers, matched: last.matched, filled: last.fields_filled })}</span>
          </div>
          {last.error && <p className="text-red-700 break-all">{last.error}</p>}
          <ul className="space-y-0.5">
            {Object.entries(last.sources ?? {}).map(([k, v]) => (
              <li key={k} className={v.ok ? 'text-slate-600' : 'text-red-700'}>
                <span className="font-mono">{k}</span>: {v.ok ? `${v.rows ?? 0}` : v.error}
                {v.ok && v.fields && v.fields.length > 0 && <span className="text-slate-400"> · {v.fields.join(', ')}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {(data?.items.length ?? 0) > 0 && (
        <div className="max-h-72 overflow-auto border border-slate-200 rounded">
          <table className="w-full text-xs">
            <thead className="bg-slate-50 text-slate-500 sticky top-0">
              <tr>
                <th className="text-left px-2 py-1">{t('central.ecColName')}</th>
                <th className="text-left px-2 py-1">{t('central.ecColOs')}</th>
                <th className="text-left px-2 py-1">{t('central.ecColContact')}</th>
                <th className="text-right px-2 py-1">{t('central.ecColMissing')}</th>
                <th className="text-left px-2 py-1">{t('central.ecColAsset')}</th>
              </tr>
            </thead>
            <tbody>
              {data!.items.map(c => (
                <tr key={c.key} className="border-t border-slate-100">
                  <td className="px-2 py-1 font-mono">{c.name ?? '—'}{c.ip ? <span className="text-slate-400"> {c.ip}</span> : null}</td>
                  <td className="px-2 py-1">{c.os ?? '—'}</td>
                  <td className="px-2 py-1">{c.last_contact ? new Date(c.last_contact + 'Z').toLocaleString() : '—'}</td>
                  <td className="px-2 py-1 text-right tabular-nums">
                    {c.missing ?? '—'}{c.critical ? <span className="text-red-700"> ({c.critical})</span> : null}
                  </td>
                  <td className="px-2 py-1">
                    {c.asset_id ? <Link to={`/inventory/${c.asset_id}`} className="text-indigo-600 hover:underline">#{c.asset_id}</Link>
                      : <span className="text-slate-400">{t('central.ecNoAsset')}</span>}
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
