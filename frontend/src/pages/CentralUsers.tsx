import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  centralAuthApi, centralUsersApi, centralApi, centralSession, centralConfig,
  type CentralUser, type AuthRole,
} from '../lib/api'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { Badge } from '../components/ui/Badge'
import { LogIn, Trash2, KeyRound, ShieldCheck, ShieldOff, UserPlus } from 'lucide-react'
import { askConfirm, askText, showMessage } from '../lib/dialogs'

function formatDate(iso: string | null): string {
  if (!iso) return '—'
  try { return new Date(iso).toLocaleString() } catch { return iso }
}

// ── Users panel — per-user OVH account login, then admin-only CRUD ──────────
// A DIFFERENT login than the legacy shared viewer password configured on the
// "Widok" tab: this is the new, recommended per-user account system, used
// here for account management and — once you switch the "Widok" tab over
// too — for viewing/acting on the dashboard itself.

export function UsersPanel() {
  const { t } = useTranslation()
  const [session, setSessionState] = useState(centralSession.load())

  // Best-effort SERVER-side revocation before dropping the local token —
  // previously this just did centralSession.clear(), which only forgot the
  // token in this browser tab; the token itself stayed valid on the server
  // until its natural TTL (default 7 days), so "logging out" didn't
  // actually revoke access if the token had leaked. Never blocks on
  // failure (an already-dead/expired token 401s here, which is fine —
  // the goal, "this token no longer works", is already true either way).
  const doLogout = async () => {
    try { await centralAuthApi.logout() } catch { /* token already invalid server-side — fine */ }
    centralSession.clear()
    setSessionState(null)
  }

  if (!session) {
    return <UsersLoginForm onLoggedIn={s => setSessionState(s)} />
  }

  // Shown for EVERY logged-in account regardless of role/scope — TOTP
  // confirmation and logout are "my own account" actions, not admin-only
  // user management, so they must not be hidden behind the global-admin
  // gate below.
  const accountBar = (
    <MyAccountBar session={session} onLogout={doLogout}
      onSessionInvalid={() => { centralSession.clear(); setSessionState(null) }} />
  )

  if (session.role !== 'admin' || (session.allowedTenants !== null && session.allowedTenants !== undefined)) {
    // Only a GLOBAL admin manages accounts — a tenant-scoped admin manages
    // their own tenant's devices/rules, not the server's user directory.
    return (
      <div className="space-y-3">
        {accountBar}
        <div className="bg-white rounded-lg border border-slate-200 p-4 text-sm text-slate-600">
          <p>{t('centralUsers.notGlobalAdmin')}</p>
        </div>
      </div>
    )
  }
  return (
    <div className="space-y-3">
      {accountBar}
      <UsersManagePanel />
    </div>
  )
}

// "My account" — the one piece of Central per-user auth reachable by every
// logged-in account, not just global admins: logout, and confirming a TOTP
// secret an admin just (re)generated for you via UsersManagePanel's "Reset
// TOTP" (which sets totp_secret but deliberately leaves totp_enabled=0
// until the account owner proves they can compute a code from it — see
// ovh/api.php's user_totp_reset/me_totp_confirm). Without this, an account
// could get a secret reset but could never actually finish turning 2FA on.
function MyAccountBar({ session, onLogout, onSessionInvalid }: {
  session: SessionValue
  onLogout: () => void
  onSessionInvalid: () => void
}) {
  const { t } = useTranslation()
  const [me, setMe] = useState<{ totp_enabled: boolean; totp_secret_set: boolean } | null>(null)
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null)

  useEffect(() => {
    centralAuthApi.me()
      .then(m => setMe({ totp_enabled: m.totp_enabled, totp_secret_set: m.totp_secret_set }))
      .catch(() => onSessionInvalid()) // token died server-side (expired/revoked elsewhere) — drop it here too
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const confirmTotp = async () => {
    setBusy(true)
    setMsg(null)
    try {
      await centralAuthApi.totpConfirm(code.trim())
      setMe(m => m ? { ...m, totp_enabled: true } : m)
      setCode('')
      setMsg({ text: t('centralUsers.totpConfirmOk') as string, ok: true })
    } catch (e) {
      setMsg({ text: (e as Error).message || (t('centralUsers.totpConfirmFailed') as string), ok: false })
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 space-y-1.5">
      <div className="flex items-center justify-between flex-wrap gap-2 text-sm">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="font-medium text-slate-800">{session.username}</span>
          <Badge variant="gray" className="text-[10px]">
            {session.role === 'admin' ? t('auth.roleAdmin') : t('auth.roleViewer')}
          </Badge>
          {session.allowedTenants == null ? (
            <Badge variant="blue" className="text-[10px]">{t('centralUsers.allTenants')}</Badge>
          ) : (
            <span className="text-xs text-slate-500">{session.allowedTenants.join(', ') || '—'}</span>
          )}
          {me?.totp_enabled && (
            <Badge variant="green" className="text-[10px] inline-flex items-center gap-1">
              <ShieldCheck size={9} /> {t('centralUsers.totpOn')}
            </Badge>
          )}
        </div>
        <button onClick={onLogout} className="text-xs text-slate-500 hover:text-red-600">{t('auth.logout')}</button>
      </div>
      {me?.totp_secret_set && !me.totp_enabled && (
        <div className="flex items-center gap-1.5 flex-wrap pt-1 border-t border-slate-200">
          <span className="text-xs text-amber-700">{t('centralUsers.totpPendingConfirm')}</span>
          <input value={code} onChange={e => setCode(e.target.value.replace(/\D/g, ''))}
            maxLength={6} inputMode="numeric" autoComplete="one-time-code" placeholder="000000"
            className="w-20 text-xs border border-slate-300 rounded px-1.5 py-1 font-mono" />
          <Button size="sm" variant="secondary" onClick={confirmTotp} disabled={busy || code.length !== 6}>
            {t('centralUsers.totpConfirmButton')}
          </Button>
        </div>
      )}
      {msg && <p className={`text-xs ${msg.ok ? 'text-green-700' : 'text-red-600'}`}>{msg.text}</p>}
    </div>
  )
}

export type SessionValue = NonNullable<ReturnType<typeof centralSession.load>>

export function UsersLoginForm({ onLoggedIn }: { onLoggedIn: (s: SessionValue) => void }) {
  const { t } = useTranslation()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [bootstrap, setBootstrap] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    if (!centralConfig.load()) { setError(t('centralUsers.notConfigured') as string); return }
    setBusy(true)
    try {
      const r = await centralAuthApi.login(username.trim(), password, totpCode || undefined)
      const session = {
        token: r.token, username: r.username, role: r.role,
        allowedTenants: r.allowed_tenants, expiresAt: r.expires_at,
      }
      centralSession.save(session)
      onLoggedIn(session)
    } catch (e) {
      const msg = (e as Error).message || ''
      if (msg.includes('not_provisioned')) {
        // No OVH accounts exist yet at all — offer to create the first
        // (global admin) one instead of just showing "login failed".
        setBootstrap(true)
      } else {
        setError(msg || (t('centralUsers.loginFailed') as string))
      }
    } finally {
      setBusy(false)
    }
  }

  if (bootstrap) {
    return <BootstrapAdminForm onDone={onLoggedIn} onBack={() => setBootstrap(false)} />
  }

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3 max-w-sm">
      <div className="flex items-center gap-2">
        <LogIn size={15} className="text-indigo-600" />
        <h3 className="font-semibold text-slate-900 text-sm">{t('centralUsers.loginTitle')}</h3>
      </div>
      <p className="text-xs text-slate-500">{t('centralUsers.loginSubtitle')}</p>
      <form onSubmit={submit} className="space-y-3">
        <Input label={t('auth.username') as string} value={username}
          onChange={e => setUsername(e.target.value)} required autoFocus />
        <Input label={t('auth.password') as string} type="password" value={password}
          onChange={e => setPassword(e.target.value)} required />
        <Input label={`${t('auth.totpCode')} (${t('common.optional')})`} value={totpCode}
          onChange={e => setTotpCode(e.target.value)} inputMode="numeric" maxLength={6}
          autoComplete="one-time-code" />
        {error && <p className="text-xs text-red-600">{error}</p>}
        <Button type="submit" variant="primary" disabled={busy}>{t('auth.loginButton')}</Button>
      </form>
      <button type="button" onClick={() => setBootstrap(true)}
        className="text-xs text-indigo-600 hover:text-indigo-500">
        {t('centralUsers.bootstrapLink')}
      </button>
    </div>
  )
}

// First-ever OVH account — only succeeds server-side while the `users`
// table is genuinely empty (see ovh/api.php's user_add bootstrap branch).
// Always created as a global admin, regardless of anything else, so
// there's no ambiguity about whether it can manage the rest.
function BootstrapAdminForm({ onDone, onBack }: { onDone: (s: SessionValue) => void; onBack: () => void }) {
  const { t } = useTranslation()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    if (password.length < 8) { setError(t('auth.passwordTooShort') as string); return }
    if (password !== confirm) { setError(t('auth.passwordMismatch') as string); return }
    setBusy(true)
    try {
      await centralUsersApi.add({ username: username.trim(), password, role: 'admin', allowed_tenants: null })
      const r = await centralAuthApi.login(username.trim(), password)
      const session = {
        token: r.token, username: r.username, role: r.role,
        allowedTenants: r.allowed_tenants, expiresAt: r.expires_at,
      }
      centralSession.save(session)
      onDone(session)
    } catch (e) {
      setError((e as Error).message || (t('centralUsers.loginFailed') as string))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3 max-w-sm">
      <div className="flex items-center gap-2">
        <UserPlus size={15} className="text-indigo-600" />
        <h3 className="font-semibold text-slate-900 text-sm">{t('centralUsers.bootstrapTitle')}</h3>
      </div>
      <p className="text-xs text-slate-500">{t('centralUsers.bootstrapSubtitle')}</p>
      <form onSubmit={submit} className="space-y-3">
        <Input label={t('auth.username') as string} value={username}
          onChange={e => setUsername(e.target.value)} required autoFocus />
        <Input label={t('auth.password') as string} type="password" value={password}
          onChange={e => setPassword(e.target.value)} required minLength={8} />
        <Input label={t('auth.confirmPassword') as string} type="password" value={confirm}
          onChange={e => setConfirm(e.target.value)} required />
        {error && <p className="text-xs text-red-600">{error}</p>}
        <Button type="submit" variant="primary" disabled={busy}>{t('centralUsers.bootstrapButton')}</Button>
      </form>
      <button type="button" onClick={onBack} className="text-xs text-slate-500 hover:text-indigo-600">
        {t('auth.loginLocalBack')}
      </button>
    </div>
  )
}

function UsersManagePanel() {
  const { t } = useTranslation()
  const [users, setUsers] = useState<CentralUser[]>([])
  const [tenants, setTenants] = useState<string[]>([])
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)
  const [showForm, setShowForm] = useState(false)
  const [totpResult, setTotpResult] = useState<{ id: number; secret: string; otpauth_uri: string } | null>(null)

  // Add-user form state
  const [newUsername, setNewUsername] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [newRole, setNewRole] = useState<AuthRole>('viewer')
  const [newGlobal, setNewGlobal] = useState(true)
  const [newTenants, setNewTenants] = useState<string[]>([])
  const [submitting, setSubmitting] = useState(false)

  const reload = async () => {
    setLoading(true)
    try {
      const [u, t] = await Promise.all([centralUsersApi.list(), centralApi.tenants()])
      setUsers(u.users ?? [])
      setTenants((t.tenants ?? []).map(x => x.id))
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
      await centralUsersApi.add({
        username: newUsername.trim(), password: newPassword, role: newRole,
        allowed_tenants: newGlobal ? null : newTenants,
      })
      setShowForm(false)
      setNewUsername(''); setNewPassword(''); setNewRole('viewer'); setNewGlobal(true); setNewTenants([])
      await reload()
    } catch (e) {
      showMessage((e as Error).message)
    } finally {
      setSubmitting(false)
    }
  }

  const toggleActive = async (u: CentralUser) => {
    try { await centralUsersApi.update({ id: u.id, is_active: !u.is_active }); await reload() }
    catch (e) { showMessage((e as Error).message) }
  }

  const changeRole = async (u: CentralUser, role: AuthRole) => {
    try { await centralUsersApi.update({ id: u.id, role }); await reload() }
    catch (e) { showMessage((e as Error).message) }
  }

  const del = async (u: CentralUser) => {
    if (!await askConfirm(t('centralUsers.confirmDelete', { username: u.username }) as string)) return
    try { await centralUsersApi.delete(u.id); await reload() }
    catch (e) { showMessage((e as Error).message) }
  }

  const resetPassword = async (u: CentralUser) => {
    const pw = await askText(t('centralUsers.newPasswordPrompt') as string, '', { password: true })
    if (!pw) return
    try { await centralUsersApi.update({ id: u.id, password: pw }); showMessage(t('centralUsers.passwordResetOk') as string) }
    catch (e) { showMessage((e as Error).message) }
  }

  const resetTotp = async (u: CentralUser) => {
    if (!await askConfirm(t('centralUsers.confirmTotpReset', { username: u.username }) as string)) return
    try {
      const r = await centralUsersApi.totpReset(u.id)
      setTotpResult({ id: u.id, secret: r.secret, otpauth_uri: r.otpauth_uri })
      await reload()
    } catch (e) { showMessage((e as Error).message) }
  }

  // Disables the login-time TOTP check WITHOUT touching the stored secret
  // (unlike resetTotp, which always generates a brand new one) — for
  // quickly unblocking an account (e.g. OVH was too slow to answer within
  // the old 6s login timeout — see services/ovh_auth.py — and the operator
  // just needs password-only access right now) without forcing everyone
  // who already has the current secret in their authenticator app to
  // re-scan a new one afterward.
  const disableTotp = async (u: CentralUser) => {
    if (!await askConfirm(t('centralUsers.confirmTotpDisable', { username: u.username }) as string)) return
    try { await centralUsersApi.update({ id: u.id, totp_enabled: false }); await reload() }
    catch (e) { showMessage((e as Error).message) }
  }

  return (
    <div className="bg-white rounded-lg border border-slate-200 p-4 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="font-semibold text-slate-900">{t('centralUsers.title')}</h3>
        <button onClick={() => setShowForm(v => !v)}
          className="px-3 py-1.5 text-sm bg-indigo-600 text-white rounded hover:bg-indigo-700">
          {showForm ? t('common.cancel') : `+ ${t('centralUsers.addUser')}`}
        </button>
      </div>

      {showForm && (
        <div className="border border-slate-200 rounded p-3 space-y-2 bg-slate-50">
          <div className="grid grid-cols-2 gap-2">
            <Input label={t('auth.username') as string} value={newUsername} onChange={e => setNewUsername(e.target.value)} />
            <Input label={t('auth.password') as string} type="password" value={newPassword} onChange={e => setNewPassword(e.target.value)} />
          </div>
          <label className="text-sm block">
            <span className="text-slate-600">{t('centralUsers.role')}</span>
            <select value={newRole} onChange={e => setNewRole(e.target.value as AuthRole)}
              className="w-full mt-1 border border-slate-300 rounded px-2 py-1">
              <option value="viewer">{t('auth.roleViewer')}</option>
              <option value="admin">{t('auth.roleAdmin')}</option>
            </select>
          </label>
          <label className="text-sm flex items-center gap-2">
            <input type="checkbox" checked={newGlobal} onChange={e => setNewGlobal(e.target.checked)} />
            <span className="text-slate-600">{t('centralUsers.allTenants')}</span>
          </label>
          {!newGlobal && (
            <div className="flex flex-wrap gap-2">
              {tenants.map(tn => (
                <label key={tn} className="text-xs flex items-center gap-1 border border-slate-300 rounded px-2 py-1">
                  <input type="checkbox" checked={newTenants.includes(tn)}
                    onChange={e => setNewTenants(prev => e.target.checked ? [...prev, tn] : prev.filter(x => x !== tn))} />
                  {tn}
                </label>
              ))}
            </div>
          )}
          <div className="flex justify-end">
            <Button onClick={submit} variant="primary" disabled={submitting || !newUsername || !newPassword}>
              {t('common.save')}
            </Button>
          </div>
        </div>
      )}

      {err && <p className="text-sm text-red-600">{err}</p>}
      {loading ? (
        <p className="text-sm text-slate-500">{t('common.loading')}</p>
      ) : (
        <div className="divide-y divide-slate-100">
          {users.map(u => (
            <div key={u.id} className="py-2.5 flex items-center gap-3">
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-sm font-medium text-slate-800">{u.username}</span>
                  <select value={u.role} onChange={e => changeRole(u, e.target.value as AuthRole)}
                    className="text-xs border border-slate-300 rounded px-1 py-0.5">
                    <option value="viewer">{t('auth.roleViewer')}</option>
                    <option value="admin">{t('auth.roleAdmin')}</option>
                  </select>
                  {!u.is_active && <Badge variant="gray" className="text-[10px]">{t('centralUsers.inactive')}</Badge>}
                  {u.totp_enabled ? (
                    <Badge variant="green" className="text-[10px] inline-flex items-center gap-1"><ShieldCheck size={9} /> {t('centralUsers.totpOn')}</Badge>
                  ) : (
                    <Badge variant="yellow" className="text-[10px]">{t('centralUsers.totpOff')}</Badge>
                  )}
                </div>
                <p className="text-[11px] text-slate-500 mt-0.5">
                  {t('centralUsers.lastLogin')}: {formatDate(u.last_login_at)}
                </p>
                {totpResult?.id === u.id && (
                  <div className="mt-1 text-[11px] bg-amber-50 border border-amber-200 rounded p-2">
                    <p className="text-amber-800">{t('centralUsers.totpResetHint')}</p>
                    <p className="font-mono break-all mt-1">{totpResult.secret}</p>
                  </div>
                )}
              </div>
              <div className="flex items-center gap-1 shrink-0">
                <button onClick={() => resetPassword(u)} title={t('centralUsers.resetPassword') as string}
                  className="text-slate-500 hover:text-indigo-600 p-1"><KeyRound size={14} /></button>
                <button onClick={() => resetTotp(u)} title={t('centralUsers.resetTotp') as string}
                  className="text-slate-500 hover:text-indigo-600 p-1"><ShieldCheck size={14} /></button>
                {u.totp_enabled && (
                  <button onClick={() => disableTotp(u)} title={t('centralUsers.disableTotp') as string}
                    className="text-slate-500 hover:text-amber-600 p-1"><ShieldOff size={14} /></button>
                )}
                <button onClick={() => toggleActive(u)} className="text-xs text-slate-500 hover:text-indigo-600 px-1">
                  {u.is_active ? t('centralUsers.deactivate') : t('centralUsers.activate')}
                </button>
                <button onClick={() => del(u)} title={t('common.delete') as string}
                  className="text-slate-500 hover:text-red-600 p-1"><Trash2 size={14} /></button>
              </div>
            </div>
          ))}
          {users.length === 0 && <p className="text-sm text-slate-500 py-2">{t('centralUsers.empty')}</p>}
        </div>
      )}
    </div>
  )
}
