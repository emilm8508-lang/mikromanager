<?php
/**
 * MikroManager central — viewer API.
 *
 * Auth (two paths, tried in this order on every request except
 * `login`/`logout` which are unauthenticated/self-authenticated):
 *   1. Authorization: Bearer <per-user session token> — issued by
 *      ?action=login (see `users`/`sessions` tables); the identity carries
 *      a role (admin/viewer) and an allowed_tenants scope (null = all).
 *   2. Authorization: Bearer <viewer_password> (+ optional X-Totp) — the
 *      original single shared secret, kept working as a full-access
 *      legacy fallback so existing deployments don't break.
 *
 * Endpoints (selected by ?action=):
 *   ?action=login              → POST {username,password,totp_code?,tenant?}, returns a session token
 *   ?action=tenants            → list tenants the caller may see + online status
 *   ?action=snapshot&tenant=X  → latest snapshot for tenant X
 *   ?action=history&tenant=X   → list of recent received_at timestamps (last 50)
 */

declare(strict_types=1);
$config = require __DIR__ . '/config.php';
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
// Which pages may call this API from a browser: the origins listed in config.php as 'cors_origins' (e.g. ['https://viewer.example.com']). Without that key any
// origin is allowed, as before, so nothing breaks until it is set; with it, an origin that is not listed gets no CORS headers at all.
$cors_origins = $config['cors_origins'] ?? null;
if (is_array($cors_origins) && !empty($cors_origins)) {
    $req_origin = (string)($_SERVER['HTTP_ORIGIN'] ?? '');
    header('Vary: Origin');
    if ($req_origin !== '' && in_array($req_origin, $cors_origins, true)) {
        header('Access-Control-Allow-Origin: ' . $req_origin);
    }
} else {
    header('Access-Control-Allow-Origin: *');
}
header('Access-Control-Allow-Headers: Authorization, Content-Type, X-Totp');
header('Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS');

if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

require_once __DIR__ . '/notifications.php';
require_once __DIR__ . '/totp.php';
require_once __DIR__ . '/anydesk.php';

// ── Auth ─────────────────────────────────────────────────────────────────────
// Apache + PHP-FPM on shared hosting often strips Authorization. Check fallbacks.
function get_auth_header(): string {
    foreach (['HTTP_AUTHORIZATION', 'REDIRECT_HTTP_AUTHORIZATION'] as $k) {
        if (!empty($_SERVER[$k])) return $_SERVER[$k];
    }
    if (function_exists('apache_request_headers')) {
        foreach (apache_request_headers() as $k => $v) {
            if (strcasecmp($k, 'Authorization') === 0) return $v;
        }
    }
    if (function_exists('getallheaders')) {
        foreach (getallheaders() as $k => $v) {
            if (strcasecmp($k, 'Authorization') === 0) return $v;
        }
    }
    return '';
}

function get_totp_header(): string {
    if (!empty($_SERVER['HTTP_X_TOTP'])) return $_SERVER['HTTP_X_TOTP'];
    if (function_exists('getallheaders')) {
        foreach (getallheaders() as $k => $v) {
            if (strcasecmp($k, 'X-Totp') === 0) return $v;
        }
    }
    return '';
}

// Login lockout — file-based (one JSON file per client IP in state_dir,
// same convention as the ingest.php rate limiter), since PHP has no
// persistent process to hold this in memory like the local agent's login
// throttle (backend/services/auth.py) does. Escalating: 5 fails → 60s,
// 10 → 5 min, 15+ → 30 min. Applies regardless of whether TOTP is
// configured — it's the universal protection for the shared password.
function _login_lockout_path(array $config, string $ip): string {
    $dir = $config['state_dir'];
    if (!is_dir($dir)) @mkdir($dir, 0700, true);
    return $dir . '/login_fail_' . preg_replace('/[^a-zA-Z0-9_.:]/', '_', $ip) . '.json';
}

function login_lockout_check(array $config, string $ip): void {
    $path = _login_lockout_path($config, $ip);
    if (!is_file($path)) return;
    $data = json_decode((string)file_get_contents($path), true);
    $locked_until = is_array($data) ? (int)($data['locked_until'] ?? 0) : 0;
    if ($locked_until > time()) {
        http_response_code(429);
        echo json_encode(['error' => 'too many failed attempts', 'retry_after_sec' => $locked_until - time()]);
        exit;
    }
}

function login_lockout_record(array $config, string $ip, bool $success): void {
    $path = _login_lockout_path($config, $ip);
    if ($success) {
        @unlink($path);
        return;
    }
    $data = is_file($path) ? json_decode((string)file_get_contents($path), true) : null;
    $count = (is_array($data) ? (int)($data['count'] ?? 0) : 0) + 1;
    $lockout_sec = $count >= 15 ? 1800 : ($count >= 10 ? 300 : ($count >= 5 ? 60 : 0));
    $next = ['count' => $count, 'locked_until' => $lockout_sec ? time() + $lockout_sec : 0];
    file_put_contents($path, json_encode($next), LOCK_EX);
}

// ── Per-user accounts (multi-user, OVH-primary auth) ───────────────────────
// Same file-based lockout convention as above, keyed by username instead of
// IP (this is now a real login form, not just "do you know the shared
// password") — PHP-FPM has no persistent process, hence files not memory,
// same reasoning as the local agent's in-memory throttle can't be reused here.
function _user_login_lockout_path(array $config, string $username): string {
    $dir = $config['state_dir'];
    if (!is_dir($dir)) @mkdir($dir, 0700, true);
    return $dir . '/user_login_fail_' . preg_replace('/[^a-zA-Z0-9_.-]/', '_', strtolower($username)) . '.json';
}

function user_login_lockout_check(array $config, string $username): void {
    $path = _user_login_lockout_path($config, $username);
    if (!is_file($path)) return;
    $data = json_decode((string)file_get_contents($path), true);
    $locked_until = is_array($data) ? (int)($data['locked_until'] ?? 0) : 0;
    if ($locked_until > time()) {
        http_response_code(429);
        echo json_encode(['error' => 'too_many_attempts', 'retry_after_sec' => $locked_until - time()]);
        exit;
    }
}

function user_login_lockout_record(array $config, string $username, bool $success): void {
    $path = _user_login_lockout_path($config, $username);
    if ($success) {
        @unlink($path);
        return;
    }
    $data = is_file($path) ? json_decode((string)file_get_contents($path), true) : null;
    $count = (is_array($data) ? (int)($data['count'] ?? 0) : 0) + 1;
    $lockout_sec = $count >= 15 ? 1800 : ($count >= 10 ? 300 : ($count >= 5 ? 60 : 0));
    $next = ['count' => $count, 'locked_until' => $lockout_sec ? time() + $lockout_sec : 0];
    file_put_contents($path, json_encode($next), LOCK_EX);
}

/** Occasionally sweep expired sessions — same 1% probabilistic pattern as
 * ingest.php's rate-limit file pruning, avoids a cron dependency. Named
 * mm_ (not session_gc) — session_gc() collides with PHP's OWN built-in
 * function of that name (session extension) and causes a fatal
 * "Cannot redeclare" error that kills the entire script. */
function mm_session_gc(PDO $pdo): void {
    if (mt_rand(1, 100) === 1) {
        try { $pdo->exec('DELETE FROM sessions WHERE expires_at < NOW()'); } catch (Throwable $e) {}
    }
}

function bearer_token(): string {
    return trim((string)preg_replace('/Bearer\s+/i', '', get_auth_header(), 1));
}

/** Resolve a bearer token as a live per-user session. Returns
 * {id, username, role, allowed_tenants} (allowed_tenants: array or null =
 * all tenants) or null if the token doesn't match any live, active-user
 * session — NOT an error by itself, callers decide (session vs legacy path). */
function resolve_user_session(PDO $pdo, string $token): ?array {
    if ($token === '') return null;
    $hash = hash('sha256', $token);
    $stmt = $pdo->prepare(
        'SELECT u.id, u.username, u.role, u.allowed_tenants, u.is_active, u.totp_enabled, u.totp_secret, s.id AS session_id
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ? AND s.expires_at > NOW()'
    );
    $stmt->execute([$hash]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$row || !(int)$row['is_active']) return null;
    $pdo->prepare('UPDATE sessions SET last_seen_at = NOW() WHERE id = ?')->execute([$row['session_id']]);
    $allowed = $row['allowed_tenants'] !== null ? (json_decode($row['allowed_tenants'], true) ?: []) : null;
    return [
        'id' => (int)$row['id'], 'username' => $row['username'], 'role' => $row['role'], 'allowed_tenants' => $allowed,
        // Booleans only, never the raw secret, here — this is the login/
        // session identity endpoint, not the (admin-only) totp_reset one
        // that hands out an actual secret to relay to the user out-of-band.
        // "secret_set but not enabled" is exactly the state a fresh
        // user_totp_reset leaves an account in, and me_totp_confirm is the
        // only thing that can move it to enabled=1 — the frontend needs to
        // tell those two apart to know whether to show a confirm-code box.
        'totp_enabled' => (bool)$row['totp_enabled'],
        'totp_secret_set' => $row['totp_secret'] !== null && $row['totp_secret'] !== '',
    ];
}

function require_user_session(PDO $pdo, string $token): array {
    $u = resolve_user_session($pdo, $token);
    if (!$u) {
        http_response_code(401);
        echo json_encode(['error' => 'invalid_or_expired_session']);
        exit;
    }
    return $u;
}

/** Only a GLOBAL admin (role=admin AND allowed_tenants=NULL) may manage
 * accounts — a tenant-scoped admin can run their own tenant's devices/
 * rules, but must not be able to create/escalate other users. */
function require_admin_session(PDO $pdo, string $token): array {
    $u = require_user_session($pdo, $token);
    if ($u['role'] !== 'admin' || $u['allowed_tenants'] !== null) {
        http_response_code(403);
        echo json_encode(['error' => 'global_admin_required']);
        exit;
    }
    return $u;
}

/** True if $identity may see/act on $tenant. allowed_tenants=NULL (legacy
 * shared-password identity, or a global per-user account) means "all". */
function tenant_allowed(array $identity, string $tenant): bool {
    if ($identity['allowed_tenants'] === null) return true;
    return in_array($tenant, $identity['allowed_tenants'], true);
}

function require_tenant(array $identity, string $tenant): void {
    if (!tenant_allowed($identity, $tenant)) {
        http_response_code(403);
        echo json_encode(['error' => 'tenant_not_allowed']);
        exit;
    }
}

/** For actions that are inherently cross-tenant (global config, storage
 * usage, account management) — only a global-scoped identity may use them;
 * a tenant-scoped admin manages their own tenant's data, not the server. */
function require_global(array $identity): void {
    if ($identity['allowed_tenants'] !== null) {
        http_response_code(403);
        echo json_encode(['error' => 'global_scope_required']);
        exit;
    }
}

function require_write(array $identity): void {
    if ($identity['role'] !== 'admin') {
        http_response_code(403);
        echo json_encode(['error' => 'admin_role_required']);
        exit;
    }
}

/** Validates + normalises a Mikrotik upgrade-group definition coming from the
 * UI. Returns the cleaned array, or a string with the error. Mirrors the agent's
 * own validation (services/fleet_schedule.py _validated) - the agent re-checks
 * everything itself, this is only for fast, readable errors in the UI. */
function fleet_group_clean($d) {
    if (!is_array($d)) return 'definition required';
    $ids = [];
    foreach (($d['device_ids'] ?? []) as $i) { $ids[] = (int)$i; }
    if (!$ids) return 'pick at least one device';
    foreach ($ids as $i) { if ($i <= 0) return 'invalid device id'; }
    if (count($ids) !== count(array_unique($ids))) return 'a device can appear only once';
    if (count($ids) > 50) return 'at most 50 devices per group';
    $channel = $d['channel'] ?? null;
    if ($channel === '') $channel = null;
    if ($channel !== null && !in_array($channel, ['stable', 'long-term', 'testing', 'development'], true)) return 'unknown update channel';
    $kind = (string)($d['schedule_kind'] ?? 'manual');
    if (!in_array($kind, ['manual', 'weekly', 'once'], true)) return 'unknown schedule kind';
    $out = ['device_ids' => $ids, 'channel' => $channel, 'schedule_kind' => $kind, 'weekday' => null, 'hour' => null,
            'minute' => 0, 'once_at' => null, 'enabled' => !empty($d['enabled']),
            'stop_on_failure' => !empty($d['stop_on_failure']), 'backup' => !empty($d['backup'])];
    if ($kind === 'weekly') {
        $wd = $d['weekday'] ?? null; $h = $d['hour'] ?? null; $m = $d['minute'] ?? 0;
        if (!is_numeric($wd) || (int)$wd < 0 || (int)$wd > 6 || !is_numeric($h) || (int)$h < 0 || (int)$h > 23
            || !is_numeric($m) || (int)$m < 0 || (int)$m > 59) return 'weekly schedule needs weekday 0-6, hour 0-23, minute 0-59';
        $out['weekday'] = (int)$wd; $out['hour'] = (int)$h; $out['minute'] = (int)$m;
    } elseif ($kind === 'once') {
        $ts = strtotime((string)($d['once_at'] ?? ''));
        if ($ts === false) return 'one-off schedule needs a valid date and time';
        $out['once_at'] = date('Y-m-d\TH:i', $ts);
    }
    return $out;
}

$client_ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';

// ── Routing ──────────────────────────────────────────────────────────────────
$action = $_GET['action'] ?? 'tenants';
$threshold = (int)($config['offline_threshold_sec'] ?? 300);
$user_auth_actions = [
    'login', 'logout', 'me', 'me_totp_confirm', 'users_list', 'user_add', 'user_update', 'user_delete', 'user_totp_reset',
    'anydesk_client_map_list', 'anydesk_sessions',
];

try {
    $dsn = sprintf(
        'mysql:host=%s;dbname=%s;charset=utf8mb4',
        $config['db']['host'],
        $config['db']['name']
    );
    $pdo = new PDO($dsn, $config['db']['user'], $config['db']['password'], [
        PDO::ATTR_ERRMODE          => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
    mm_session_gc($pdo);

    if (in_array($action, $user_auth_actions, true)) {
        // ── New: per-user login/account-management actions. Own auth
        // (a session token, or none at all for `login` itself) — these
        // deliberately bypass the legacy viewer_password gate below.
        switch ($action) {

            case 'login':
                $data = json_decode((string)file_get_contents('php://input'), true);
                if (!is_array($data)) $data = [];
                $username = trim((string)($data['username'] ?? ''));
                $password = (string)($data['password'] ?? '');
                $totp_code = (string)($data['totp_code'] ?? '');
                $req_tenant = trim((string)($data['tenant'] ?? ''));
                if ($username === '' || $password === '') {
                    http_response_code(400);
                    echo json_encode(['error' => 'username and password required']);
                    break;
                }
                user_login_lockout_check($config, $username);
                $stmt = $pdo->prepare('SELECT * FROM users WHERE username = ? AND is_active = 1');
                $stmt->execute([$username]);
                $row = $stmt->fetch(PDO::FETCH_ASSOC);
                if (!$row) {
                    // Distinguish "nobody has been provisioned yet" (agent
                    // may auto-fallback to its local emergency account) from
                    // a genuine bad username (must NOT auto-fallback).
                    $total = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
                    if ($total === 0) {
                        http_response_code(404);
                        echo json_encode(['error' => 'not_provisioned']);
                        break;
                    }
                    user_login_lockout_record($config, $username, false);
                    http_response_code(401);
                    echo json_encode(['error' => 'invalid_credentials']);
                    break;
                }
                $ok = password_verify($password, (string)$row['password_hash']);
                if ($ok && (int)$row['totp_enabled'] === 1) {
                    $ok = totp_verify((string)$row['totp_secret'], $totp_code);
                }
                if (!$ok) {
                    user_login_lockout_record($config, $username, false);
                    http_response_code(401);
                    echo json_encode(['error' => 'invalid_credentials']);
                    break;
                }
                $allowed = $row['allowed_tenants'] !== null ? (json_decode($row['allowed_tenants'], true) ?: []) : null;
                if ($req_tenant !== '' && $allowed !== null && !in_array($req_tenant, $allowed, true)) {
                    // Valid credentials, but this account isn't scoped to the
                    // agent that's asking — reject distinctly, no fallback
                    // (the operator can still deliberately use the local
                    // emergency account, which needs its own credentials anyway).
                    // Not a lockout-counted failure: the password/TOTP were
                    // correct, this is a scope mismatch, not a guessing attempt.
                    http_response_code(403);
                    echo json_encode(['error' => 'tenant_not_allowed']);
                    break;
                }
                user_login_lockout_record($config, $username, true);
                $token = bin2hex(random_bytes(32));
                $ttl = (int)($config['user_session_ttl_sec'] ?? 7 * 24 * 3600);
                $pdo->prepare('INSERT INTO sessions (user_id, token_hash, expires_at, ip) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL ? SECOND), ?)')
                    ->execute([(int)$row['id'], hash('sha256', $token), $ttl, $client_ip]);
                $pdo->prepare('UPDATE users SET last_login_at = NOW() WHERE id = ?')->execute([(int)$row['id']]);
                echo json_encode([
                    'token' => $token, 'username' => $row['username'], 'role' => $row['role'],
                    'allowed_tenants' => $allowed, 'expires_at' => date('c', time() + $ttl),
                ]);
                break;

            case 'logout':
                $tok = bearer_token();
                if ($tok !== '') {
                    $pdo->prepare('DELETE FROM sessions WHERE token_hash = ?')->execute([hash('sha256', $tok)]);
                }
                echo json_encode(['ok' => true]);
                break;

            case 'me':
                $u = require_user_session($pdo, bearer_token());
                echo json_encode($u);
                break;

            case 'me_totp_confirm':
                $u = require_user_session($pdo, bearer_token());
                $data = json_decode((string)file_get_contents('php://input'), true);
                if (!is_array($data)) $data = [];
                $code = (string)($data['code'] ?? '');
                $stmt = $pdo->prepare('SELECT totp_secret FROM users WHERE id = ?');
                $stmt->execute([$u['id']]);
                $secret = (string)$stmt->fetchColumn();
                if ($secret === '' || !totp_verify($secret, $code)) {
                    http_response_code(400);
                    echo json_encode(['error' => 'invalid_code']);
                    break;
                }
                $pdo->prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?')->execute([$u['id']]);
                echo json_encode(['ok' => true]);
                break;

            case 'users_list':
                require_admin_session($pdo, bearer_token());
                $rows = $pdo->query('SELECT id, username, role, allowed_tenants, totp_enabled, is_active, created_at, last_login_at FROM users ORDER BY username')->fetchAll(PDO::FETCH_ASSOC);
                foreach ($rows as &$r) {
                    $r['allowed_tenants'] = $r['allowed_tenants'] !== null ? (json_decode($r['allowed_tenants'], true) ?: []) : null;
                    $r['totp_enabled'] = (int)$r['totp_enabled'];
                    $r['is_active'] = (int)$r['is_active'];
                }
                echo json_encode(['users' => $rows]);
                break;

            case 'user_add':
                // Bootstrap: while the users table is completely empty, allow
                // creating the FIRST account without an existing session —
                // otherwise this is unreachable (user_add needs an admin
                // session, but no session can exist until a user exists).
                // Mirrors the local agent's own POST /auth/setup, which is
                // likewise open exactly until the first (and only) local
                // account is created. The bootstrap account is always forced
                // to global admin, regardless of what role/allowed_tenants
                // were submitted — no ambiguity about whether the very first
                // account can manage the rest.
                $is_bootstrap = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn() === 0;
                if (!$is_bootstrap) {
                    require_admin_session($pdo, bearer_token());
                }
                $data = json_decode((string)file_get_contents('php://input'), true);
                if (!is_array($data)) $data = [];
                $username = trim((string)($data['username'] ?? ''));
                $password = (string)($data['password'] ?? '');
                $role = $is_bootstrap ? 'admin' : (string)($data['role'] ?? 'viewer');
                $allowed = $is_bootstrap ? null : (array_key_exists('allowed_tenants', $data) ? $data['allowed_tenants'] : null);
                if ($username === '' || strlen($password) < 8 || !in_array($role, ['admin', 'viewer'], true)) {
                    http_response_code(400);
                    echo json_encode(['error' => 'username, password (>=8 chars) and a valid role are required']);
                    break;
                }
                if ($allowed !== null && !is_array($allowed)) {
                    http_response_code(400);
                    echo json_encode(['error' => 'allowed_tenants must be an array or null']);
                    break;
                }
                try {
                    $stmt = $pdo->prepare('INSERT INTO users (username, password_hash, role, allowed_tenants, totp_enabled) VALUES (?, ?, ?, ?, 0)');
                    $stmt->execute([
                        $username,
                        password_hash($password, PASSWORD_DEFAULT),
                        $role,
                        $allowed !== null ? json_encode(array_values(array_map('strval', $allowed))) : null,
                    ]);
                } catch (PDOException $e) {
                    http_response_code(409);
                    echo json_encode(['error' => 'username already exists']);
                    break;
                }
                echo json_encode(['ok' => true, 'id' => (int)$pdo->lastInsertId()]);
                break;

            case 'user_update':
                require_admin_session($pdo, bearer_token());
                $data = json_decode((string)file_get_contents('php://input'), true);
                if (!is_array($data)) $data = [];
                $id = (int)($data['id'] ?? 0);
                if ($id <= 0) {
                    http_response_code(400);
                    echo json_encode(['error' => 'id required']);
                    break;
                }
                $demoting = array_key_exists('role', $data) && $data['role'] !== 'admin';
                $deactivating = array_key_exists('is_active', $data) && !$data['is_active'];
                $rescoping = array_key_exists('allowed_tenants', $data) && $data['allowed_tenants'] !== null;
                if ($demoting || $deactivating || $rescoping) {
                    $stmt2 = $pdo->prepare('SELECT role, allowed_tenants, is_active FROM users WHERE id = ?');
                    $stmt2->execute([$id]);
                    $target = $stmt2->fetch(PDO::FETCH_ASSOC);
                    $target_is_last_admin = $target && $target['role'] === 'admin' && $target['allowed_tenants'] === null && (int)$target['is_active'] === 1;
                    if ($target_is_last_admin) {
                        $stmt3 = $pdo->prepare("SELECT COUNT(*) FROM users WHERE role='admin' AND allowed_tenants IS NULL AND is_active=1 AND id<>?");
                        $stmt3->execute([$id]);
                        if ((int)$stmt3->fetchColumn() === 0) {
                            http_response_code(400);
                            echo json_encode(['error' => 'cannot demote, rescope, or deactivate the last global admin']);
                            break;
                        }
                    }
                }
                $sets = []; $vals = [];
                if (array_key_exists('role', $data)) {
                    if (!in_array($data['role'], ['admin', 'viewer'], true)) {
                        http_response_code(400);
                        echo json_encode(['error' => 'invalid role']);
                        break;
                    }
                    $sets[] = 'role=?'; $vals[] = $data['role'];
                }
                if (array_key_exists('allowed_tenants', $data)) {
                    $a = $data['allowed_tenants'];
                    if ($a !== null && !is_array($a)) {
                        http_response_code(400);
                        echo json_encode(['error' => 'allowed_tenants must be an array or null']);
                        break;
                    }
                    $sets[] = 'allowed_tenants=?'; $vals[] = $a !== null ? json_encode(array_values(array_map('strval', $a))) : null;
                }
                if (array_key_exists('is_active', $data)) { $sets[] = 'is_active=?'; $vals[] = $data['is_active'] ? 1 : 0; }
                if (array_key_exists('totp_enabled', $data)) {
                    if (!empty($data['totp_enabled'])) {
                        // Only allow turning it back ON if a secret already
                        // exists — otherwise there's nothing for totp_verify()
                        // in the login action to check the entered code
                        // against, and the account would be locked out at its
                        // next login instead of just skipping the check (which
                        // is exactly what totp_enabled=0 already does safely).
                        // Re-establishing MFA from scratch still goes through
                        // user_totp_reset (new secret) + me_totp_confirm.
                        $stmt4 = $pdo->prepare('SELECT totp_secret FROM users WHERE id = ?');
                        $stmt4->execute([$id]);
                        $existing_secret = $stmt4->fetchColumn();
                        if (empty($existing_secret)) {
                            http_response_code(400);
                            echo json_encode(['error' => 'cannot enable MFA without an existing secret — use user_totp_reset first']);
                            break;
                        }
                    }
                    $sets[] = 'totp_enabled=?'; $vals[] = !empty($data['totp_enabled']) ? 1 : 0;
                }
                if (array_key_exists('password', $data) && $data['password'] !== '') {
                    if (strlen((string)$data['password']) < 8) {
                        http_response_code(400);
                        echo json_encode(['error' => 'password too short']);
                        break;
                    }
                    $sets[] = 'password_hash=?'; $vals[] = password_hash((string)$data['password'], PASSWORD_DEFAULT);
                }
                if (empty($sets)) { echo json_encode(['ok' => true, 'no_changes' => true]); break; }
                $vals[] = $id;
                $pdo->prepare('UPDATE users SET ' . implode(',', $sets) . ' WHERE id=?')->execute($vals);
                if ($deactivating) {
                    $pdo->prepare('DELETE FROM sessions WHERE user_id = ?')->execute([$id]);
                }
                echo json_encode(['ok' => true]);
                break;

            case 'user_delete':
                require_admin_session($pdo, bearer_token());
                $id = (int)($_GET['id'] ?? 0);
                if ($id <= 0) {
                    http_response_code(400);
                    echo json_encode(['error' => 'id required']);
                    break;
                }
                $stmt2 = $pdo->prepare('SELECT role, allowed_tenants FROM users WHERE id = ? AND is_active = 1');
                $stmt2->execute([$id]);
                $target = $stmt2->fetch(PDO::FETCH_ASSOC);
                if ($target && $target['role'] === 'admin' && $target['allowed_tenants'] === null) {
                    $stmt3 = $pdo->prepare("SELECT COUNT(*) FROM users WHERE role='admin' AND allowed_tenants IS NULL AND is_active=1 AND id<>?");
                    $stmt3->execute([$id]);
                    if ((int)$stmt3->fetchColumn() === 0) {
                        http_response_code(400);
                        echo json_encode(['error' => 'cannot delete the last global admin']);
                        break;
                    }
                }
                $pdo->prepare('DELETE FROM sessions WHERE user_id = ?')->execute([$id]);
                $stmt = $pdo->prepare('DELETE FROM users WHERE id = ?');
                $stmt->execute([$id]);
                echo json_encode(['ok' => true, 'deleted' => $stmt->rowCount()]);
                break;

            case 'user_totp_reset':
                require_admin_session($pdo, bearer_token());
                $id = (int)($_GET['id'] ?? 0);
                if ($id <= 0) {
                    http_response_code(400);
                    echo json_encode(['error' => 'id required']);
                    break;
                }
                $stmt = $pdo->prepare('SELECT username FROM users WHERE id = ?');
                $stmt->execute([$id]);
                $username = $stmt->fetchColumn();
                if (!$username) {
                    http_response_code(404);
                    echo json_encode(['error' => 'not found']);
                    break;
                }
                $secret = totp_generate_secret();
                $pdo->prepare('UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ?')->execute([$secret, $id]);
                echo json_encode(['secret' => $secret, 'otpauth_uri' => totp_provisioning_uri($secret, (string)$username)]);
                break;

            // ── AnyDesk time tracking — global-admin only, entirely separate
            // from tenant-scoped accounts (this is the consultant's own
            // billing data, never exposed to a client's own login). ────────
            //
            // This used to be a full OVH-side admin panel (status, manual
            // sync, CSV import, client-mapping add/delete, per-session
            // classification, monthly billing summary) — superseded by a
            // local-agent trace-file-based equivalent that needs no paid
            // AnyDesk business API (see frontend/src/pages/AnydeskSessions.tsx,
            // CHANGELOG 1.59-1.62: "Merge AnyDesk time tracking into the
            // local trace-based history"). The two actions below survive
            // only because AnydeskSessions.tsx's "Importuj z Centrali" bar
            // still reads them, as a one-time (repeatable) bridge that pulls
            // whatever a user had already set up here before that switch —
            // the rest of the old panel was never wired to any UI after the
            // move and has been removed.

            case 'anydesk_client_map_list':
                require_admin_session($pdo, bearer_token());
                $rows = $pdo->query('SELECT id, tenant, anydesk_cid, label, created_at FROM anydesk_client_map ORDER BY tenant, anydesk_cid')->fetchAll(PDO::FETCH_ASSOC);
                echo json_encode(['mappings' => $rows]);
                break;

            case 'anydesk_sessions':
                require_admin_session($pdo, bearer_token());
                anydesk_maybe_sync($pdo, $config);
                $where = [];
                $params = [];
                if (($t = trim((string)($_GET['tenant'] ?? ''))) !== '') {
                    $where[] = 'tenant = ?';
                    $params[] = $t;
                }
                if (($c = trim((string)($_GET['category'] ?? ''))) !== '') {
                    if ($c === 'unclassified') {
                        $where[] = 'category IS NULL';
                    } else {
                        $where[] = 'category = ?';
                        $params[] = $c;
                    }
                }
                if (($from = trim((string)($_GET['from'] ?? ''))) !== '') {
                    $where[] = 'start_time >= ?';
                    $params[] = $from;
                }
                if (($to = trim((string)($_GET['to'] ?? ''))) !== '') {
                    $where[] = 'start_time <= ?';
                    $params[] = $to;
                }
                // limit/offset let a caller page through a history longer
                // than one batch (e.g. a full-history import) instead of
                // being silently capped at the newest 500 rows forever —
                // same int-clamp-then-concatenate pattern as alert_history
                // below (LIMIT/OFFSET can't be bound as PDO placeholders).
                $limit = min(2000, max(1, (int)($_GET['limit'] ?? 500)));
                $offset = max(0, (int)($_GET['offset'] ?? 0));
                $sql = 'SELECT * FROM anydesk_sessions';
                if (!empty($where)) $sql .= ' WHERE ' . implode(' AND ', $where);
                $sql .= ' ORDER BY start_time DESC LIMIT ' . $limit . ' OFFSET ' . $offset;
                $stmt = $pdo->prepare($sql);
                $stmt->execute($params);
                echo json_encode(['sessions' => $stmt->fetchAll(PDO::FETCH_ASSOC)]);
                break;

        }
    } else {
    // ── Legacy actions — session token OR the shared viewer_password ───────
    $identity = null;
    $auth_header = get_auth_header();
    if (preg_match('/Bearer\s+(.+)/i', $auth_header, $m)) {
        $identity = resolve_user_session($pdo, trim($m[1]));
    }
    if ($identity === null) {
        login_lockout_check($config, $client_ip);
        if (!preg_match('/Bearer\s+(.+)/i', $auth_header, $m)) {
            login_lockout_record($config, $client_ip, false);
            http_response_code(401);
            echo json_encode(['error' => 'unauthorized']);
            exit;
        }
        $provided = trim($m[1]);
        $password_ok = hash_equals($config['viewer_password'], $provided);
        $totp_ok = true;
        if ($password_ok && !empty($config['viewer_totp_secret'])) {
            $totp_ok = totp_verify($config['viewer_totp_secret'], get_totp_header());
        }
        if (!$password_ok || !$totp_ok) {
            login_lockout_record($config, $client_ip, false);
            http_response_code(401);
            echo json_encode(['error' => $password_ok ? 'invalid or missing TOTP code' : 'invalid password']);
            exit;
        }
        login_lockout_record($config, $client_ip, true);
        // Legacy shared password = full, global admin — unchanged behavior
        // for every deployment that hasn't migrated to per-user accounts yet.
        $identity = ['id' => null, 'username' => null, 'role' => 'admin', 'allowed_tenants' => null];
    }

    switch ($action) {

        case 'tenants':
            // Join with latest snapshot per tenant to expose agent commit info
            // (comes from unencrypted envelope metadata — no key needed).
            $stmt = $pdo->query(
                'SELECT t.id, t.first_seen, t.last_seen,
                        TIMESTAMPDIFF(SECOND, t.last_seen, NOW()) AS age_sec,
                        t.last_payload_bytes, t.notes,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) {
                $r['age_sec'] = $r['age_sec'] !== null ? (int)$r['age_sec'] : null;
                $r['online']  = $r['age_sec'] !== null && $r['age_sec'] < $threshold;
                // Parse public metadata from latest snapshot
                $r['agent_commit'] = null;
                $r['agent_commit_time'] = null;
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) {
                        $r['agent_commit'] = $meta['agent_commit'] ?? null;
                        $r['agent_commit_time'] = $meta['agent_commit_time'] ?? null;
                    }
                }
                unset($r['_latest_payload']);
            }
            unset($r);
            $rows = array_values(array_filter($rows, function ($r) use ($identity) { return tenant_allowed($identity, $r['id']); }));
            echo json_encode([
                'tenants'              => $rows,
                'offline_threshold_sec' => $threshold,
                'server_time'          => date('c'),
            ]);
            break;

        case 'snapshot':
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant === '') {
                http_response_code(400);
                echo json_encode(['error' => 'tenant query param required']);
                break;
            }
            require_tenant($identity, $tenant);
            $stmt = $pdo->prepare(
                'SELECT payload, received_at,
                        TIMESTAMPDIFF(SECOND, received_at, NOW()) AS age_sec
                 FROM snapshots
                 WHERE tenant = ?
                 ORDER BY received_at DESC
                 LIMIT 1'
            );
            $stmt->execute([$tenant]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$row) {
                echo json_encode(null);
                break;
            }
            $payload = json_decode($row['payload'], true);
            if (!is_array($payload)) $payload = ['_raw' => $row['payload']];
            $payload['received_at'] = $row['received_at'];
            $payload['age_sec']     = (int)$row['age_sec'];
            $payload['online']      = (int)$row['age_sec'] < $threshold;
            echo json_encode($payload);
            break;

        case 'history':
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant === '') {
                http_response_code(400);
                echo json_encode(['error' => 'tenant query param required']);
                break;
            }
            require_tenant($identity, $tenant);
            $stmt = $pdo->prepare(
                'SELECT id, received_at, LENGTH(payload) AS bytes
                 FROM snapshots
                 WHERE tenant = ?
                 ORDER BY received_at DESC
                 LIMIT 50'
            );
            $stmt->execute([$tenant]);
            echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC));
            break;

        // Agent self-backup (BCP) — metadata-only listing and full
        // download. Admin-only even for a tenant-scoped identity: this is
        // the one thing on this server closest to "everything an attacker
        // would want" (encrypted, but still every credential/key the agent
        // has), so it gets a stricter check than the usual read actions.
        case 'backup_list':
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant === '') {
                http_response_code(400);
                echo json_encode(['error' => 'tenant query param required']);
                break;
            }
            require_tenant($identity, $tenant);
            if ($identity['role'] !== 'admin') {
                http_response_code(403);
                echo json_encode(['error' => 'admin_role_required']);
                break;
            }
            $stmt = $pdo->prepare(
                'SELECT id, created_at, size_bytes FROM agent_backups WHERE tenant = ? ORDER BY created_at DESC LIMIT 20'
            );
            $stmt->execute([$tenant]);
            echo json_encode(['backups' => $stmt->fetchAll(PDO::FETCH_ASSOC)]);
            break;

        case 'backup_download':
            $tenant = $_GET['tenant'] ?? '';
            $backup_id = (int)($_GET['id'] ?? 0);
            if ($tenant === '' || $backup_id <= 0) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant and id required']);
                break;
            }
            require_tenant($identity, $tenant);
            if ($identity['role'] !== 'admin') {
                http_response_code(403);
                echo json_encode(['error' => 'admin_role_required']);
                break;
            }
            $stmt = $pdo->prepare(
                'SELECT payload, created_at, size_bytes FROM agent_backups WHERE id = ? AND tenant = ?'
            );
            $stmt->execute([$backup_id, $tenant]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$row) {
                http_response_code(404);
                echo json_encode(['error' => 'not found']);
                break;
            }
            $envelope = json_decode($row['payload'], true);
            if (!is_array($envelope)) {
                http_response_code(500);
                echo json_encode(['error' => 'stored backup is not valid JSON']);
                break;
            }
            echo json_encode([
                'created_at' => $row['created_at'],
                'size_bytes' => (int)$row['size_bytes'],
                'envelope' => $envelope,
            ]);
            break;

        // ── Mikrotik DRP documents — same sensitivity/gating as the backup
        // actions just above (full device configuration, encrypted, but
        // still admin-only to list/download). Uploaded by ovh/drp.php,
        // generated by services/drp_docs.py. ─────────────────────────────

        case 'drp_doc_list':
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant === '') {
                http_response_code(400);
                echo json_encode(['error' => 'tenant query param required']);
                break;
            }
            require_tenant($identity, $tenant);
            if ($identity['role'] !== 'admin') {
                http_response_code(403);
                echo json_encode(['error' => 'admin_role_required']);
                break;
            }
            $stmt = $pdo->prepare(
                'SELECT id, created_at, size_bytes FROM drp_documents WHERE tenant = ? ORDER BY created_at DESC LIMIT 20'
            );
            $stmt->execute([$tenant]);
            echo json_encode(['documents' => $stmt->fetchAll(PDO::FETCH_ASSOC)]);
            break;

        case 'drp_doc_download':
            $tenant = $_GET['tenant'] ?? '';
            $doc_id = (int)($_GET['id'] ?? 0);
            if ($tenant === '' || $doc_id <= 0) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant and id required']);
                break;
            }
            require_tenant($identity, $tenant);
            if ($identity['role'] !== 'admin') {
                http_response_code(403);
                echo json_encode(['error' => 'admin_role_required']);
                break;
            }
            $stmt = $pdo->prepare(
                'SELECT payload, created_at, size_bytes FROM drp_documents WHERE id = ? AND tenant = ?'
            );
            $stmt->execute([$doc_id, $tenant]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$row) {
                http_response_code(404);
                echo json_encode(['error' => 'not found']);
                break;
            }
            $envelope = json_decode($row['payload'], true);
            if (!is_array($envelope)) {
                http_response_code(500);
                echo json_encode(['error' => 'stored document is not valid JSON']);
                break;
            }
            echo json_encode([
                'created_at' => $row['created_at'],
                'size_bytes' => (int)$row['size_bytes'],
                'envelope' => $envelope,
            ]);
            break;

        case 'request_drp_doc_generate':
            // Queue a DRP-document generation pass for a specific tenant —
            // mirrors request_linux_scan/request_supply_chain_scan exactly
            // (bare tenant-scoped marker, no host id needed).
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant === '') { http_response_code(400); echo json_encode(['error'=>'tenant required']); break; }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . '/drp_doc_generate_pending_' . $safe, date('c'));
            echo json_encode(['ok'=>true,'tenant'=>$tenant,'queued_at'=>date('c'),'note'=>'Delivered on next heartbeat (max 2 min); document upload follows once generation finishes']);
            break;

        case 'pending_drp_doc_generates':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/drp_doc_generate_pending_*') as $f) {
                    $tenant = substr(basename($f), strlen('drp_doc_generate_pending_'));
                    $pending[] = ['tenant' => $tenant, 'queued_at' => date('c', filemtime($f))];
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'usage':
            require_global($identity);
            // Total + per-tenant payload size, plus configured cap.
            $stmt = $pdo->query(
                'SELECT
                   COALESCE(SUM(LENGTH(payload)), 0) AS total_bytes,
                   COUNT(*) AS total_count
                 FROM snapshots'
            );
            $tot = $stmt->fetch(PDO::FETCH_ASSOC);

            $stmt = $pdo->query(
                'SELECT tenant,
                        SUM(LENGTH(payload)) AS bytes,
                        COUNT(*) AS count,
                        MIN(received_at) AS oldest,
                        MAX(received_at) AS newest
                 FROM snapshots
                 GROUP BY tenant
                 ORDER BY bytes DESC'
            );
            $per_tenant = $stmt->fetchAll(PDO::FETCH_ASSOC);
            foreach ($per_tenant as &$t) {
                $t['bytes'] = (int)$t['bytes'];
                $t['count'] = (int)$t['count'];
            }

            $cap_mb = (float)($config['max_total_snapshot_mb'] ?? 800);
            $total_bytes = (int)$tot['total_bytes'];
            echo json_encode([
                'total_bytes'      => $total_bytes,
                'total_mb'         => round($total_bytes / 1024 / 1024, 2),
                'total_count'      => (int)$tot['total_count'],
                'cap_mb'           => $cap_mb,
                'percent_of_cap'   => $cap_mb > 0 ? round($total_bytes / 1024 / 1024 / $cap_mb * 100, 1) : null,
                'per_tenant_limit' => (int)($config['max_snapshots_per_tenant'] ?? 50),
                'per_tenant'       => $per_tenant,
            ]);
            break;

        case 'cleanup':
            require_global($identity);
            require_write($identity);
            // Manual: keep only N latest per tenant. Optional ?keep=20
            $keep = max(1, (int)($_GET['keep'] ?? 20));
            $deleted = 0;
            $tenants = $pdo->query('SELECT DISTINCT tenant FROM snapshots')->fetchAll(PDO::FETCH_COLUMN);
            foreach ($tenants as $tn) {
                $stmt = $pdo->prepare(
                    'DELETE FROM snapshots
                     WHERE tenant = ?
                       AND id NOT IN (
                         SELECT id FROM (
                           SELECT id FROM snapshots WHERE tenant = ? ORDER BY received_at DESC LIMIT ' . $keep . '
                         ) t
                       )'
                );
                $stmt->execute([$tn, $tn]);
                $deleted += $stmt->rowCount();
            }
            echo json_encode(['deleted' => $deleted, 'kept_per_tenant' => $keep]);
            break;

        case 'request_update':
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant === '') { http_response_code(400); echo json_encode(['error'=>'tenant required']); break; }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . '/update_pending_' . $safe, date('c'));
            // Log to activity timeline
            $pdo->prepare('INSERT INTO activity_log (tenant, event_type, message, details) VALUES (?, "update_queued", ?, ?)')
                ->execute([$tenant, "Aktualizacja zakolejkowana dla {$tenant}", json_encode(['queued_at'=>date('c')])]);
            echo json_encode(['ok'=>true,'tenant'=>$tenant,'queued_at'=>date('c'),'note'=>'Delivered on next heartbeat (max 2 min)']);
            break;

        case 'request_restart':
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant === '') { http_response_code(400); echo json_encode(['error'=>'tenant required']); break; }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . '/restart_pending_' . $safe, date('c'));
            $pdo->prepare('INSERT INTO activity_log (tenant, event_type, message, details) VALUES (?, "restart_queued", ?, ?)')
                ->execute([$tenant, "Restart zakolejkowany dla {$tenant}", json_encode(['queued_at'=>date('c')])]);
            echo json_encode(['ok'=>true,'tenant'=>$tenant,'queued_at'=>date('c'),'note'=>'Delivered on next heartbeat (max 2 min)']);
            break;

        case 'pending_restarts':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/restart_pending_*') as $f) {
                    $tn = substr(basename($f), strlen('restart_pending_'));
                    $pending[] = ['tenant' => $tn, 'queued_at' => date('c', filemtime($f))];
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'request_supply_chain_scan':
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant === '') { http_response_code(400); echo json_encode(['error'=>'tenant required']); break; }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . '/supplychain_pending_' . $safe, date('c'));
            $pdo->prepare('INSERT INTO activity_log (tenant, event_type, message, details) VALUES (?, "supply_chain_scan_queued", ?, ?)')
                ->execute([$tenant, "Skan lancucha dostaw zakolejkowany dla {$tenant}", json_encode(['queued_at'=>date('c')])]);
            echo json_encode(['ok'=>true,'tenant'=>$tenant,'queued_at'=>date('c'),'note'=>'Delivered on next heartbeat (max 2 min)']);
            break;

        case 'pending_supply_chain_scans':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/supplychain_pending_*') as $f) {
                    $tenant = substr(basename($f), strlen('supplychain_pending_'));
                    $pending[] = ['tenant' => $tenant, 'queued_at' => date('c', filemtime($f))];
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'supply_chain_status_all':
            // Aggregate view across every tenant this identity can see, for
            // Central's "run the supply-chain scan on all agents from here"
            // panel — same subquery pattern as the 'tenants' action below
            // (latest snapshot payload per tenant, no E2E key needed since
            // supply_chain_status travels as plaintext envelope metadata,
            // same treatment as firmware_status).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        TIMESTAMPDIFF(SECOND, t.last_seen, NOW()) AS age_sec,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $sc = null;
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $sc = $meta['supply_chain_status'] ?? null; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'age_sec' => $r['age_sec'] !== null ? (int)$r['age_sec'] : null,
                    'supply_chain_status' => $sc,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'request_firmware_upgrade':
            // Queue a firmware upgrade on a specific device of a specific tenant.
            // The agent picks it up on next heartbeat and runs firmware.upgrade_device.
            $tenant = $_GET['tenant'] ?? '';
            $device_id = (int)($_GET['device_id'] ?? 0);
            $backup = ($_GET['backup'] ?? 'false') === 'true';
            if ($tenant === '' || $device_id <= 0) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant and device_id required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            $b = $backup ? 'b' : 'n';
            $marker = $state_dir . "/fw_upgrade_{$safe}_{$device_id}_{$b}.pending";
            file_put_contents($marker, date('c'));
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'device_id' => $device_id,
                'backup' => $backup, 'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min)',
            ]);
            break;

        case 'pending_firmware_upgrades':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/fw_upgrade_*.pending') as $f) {
                    $base = basename($f, '.pending');
                    // fw_upgrade_TENANT_DEVICEID_[b|n]
                    if (preg_match('/^fw_upgrade_(.+)_(\d+)_([bn])$/', $base, $m)) {
                        $pending[] = [
                            'tenant' => $m[1],
                            'device_id' => (int)$m[2],
                            'backup' => $m[3] === 'b',
                            'queued_at' => date('c', filemtime($f)),
                        ];
                    }
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'request_linux_scan':
            // Queue a pending-update refresh pass for a specific tenant's
            // ALREADY-MANAGED Linux hosts (services/linux_manage.py's
            // refresh_managed_hosts_updates()) — never probes/tries
            // credentials against unknown IPs. New-host discovery is
            // deliberately agent-local only (the weekly automatic scan, or
            // that agent's own "Skanuj sieć teraz" button) — Central
            // triggering credential attempts against arbitrary network
            // devices it can't see was flagged as an operational/security
            // concern (SSH auth failures logged against unrelated
            // Mikrotik/other devices that happen to share port 22). Mirrors
            // request_supply_chain_scan exactly (bare tenant-scoped marker,
            // no host id needed).
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant === '') { http_response_code(400); echo json_encode(['error'=>'tenant required']); break; }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . '/linux_scan_pending_' . $safe, date('c'));
            echo json_encode(['ok'=>true,'tenant'=>$tenant,'queued_at'=>date('c'),'note'=>'Delivered on next heartbeat (max 2 min)']);
            break;

        case 'pending_linux_scans':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/linux_scan_pending_*') as $f) {
                    $tenant = substr(basename($f), strlen('linux_scan_pending_'));
                    $pending[] = ['tenant' => $tenant, 'queued_at' => date('c', filemtime($f))];
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'request_windows_scan':
            // Windows mirror of request_linux_scan above — refreshes
            // already-managed Windows hosts' pending-update counts
            // (services/windows_manage.py's refresh_managed_hosts_updates()),
            // never discovers/probes new hosts. Previously the Windows
            // Central panel mistakenly reused request_linux_scan, which
            // meant its "Skanuj" button silently did nothing for Windows.
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant === '') { http_response_code(400); echo json_encode(['error'=>'tenant required']); break; }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . '/windows_scan_pending_' . $safe, date('c'));
            echo json_encode(['ok'=>true,'tenant'=>$tenant,'queued_at'=>date('c'),'note'=>'Delivered on next heartbeat (max 2 min)']);
            break;

        case 'pending_windows_scans':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/windows_scan_pending_*') as $f) {
                    $tenant = substr(basename($f), strlen('windows_scan_pending_'));
                    $pending[] = ['tenant' => $tenant, 'queued_at' => date('c', filemtime($f))];
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'request_linux_apt_upgrade':
            // Queue an apt update+upgrade on a specific Linux host of a
            // specific tenant. The agent picks it up on next heartbeat and
            // runs linux_manage.upgrade_host — but only if that agent has
            // MIKROTIK_LINUX_MANAGE_ENABLED set locally (see uplink.py's
            // _handle_commands): this marker alone is not enough to force
            // the action on an agent whose operator never opted in.
            $tenant = $_GET['tenant'] ?? '';
            $host_id = (int)($_GET['host_id'] ?? 0);
            if ($tenant === '' || $host_id <= 0) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant and host_id required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            $marker = $state_dir . "/linux_upgrade_{$safe}_{$host_id}.pending";
            file_put_contents($marker, date('c'));
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'host_id' => $host_id,
                'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min)',
            ]);
            break;

        case 'pending_linux_apt_upgrades':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/linux_upgrade_*.pending') as $f) {
                    $base = basename($f, '.pending');
                    // linux_upgrade_TENANT_HOSTID
                    if (preg_match('/^linux_upgrade_(.+)_(\d+)$/', $base, $m)) {
                        $pending[] = [
                            'tenant' => $m[1],
                            'host_id' => (int)$m[2],
                            'queued_at' => date('c', filemtime($f)),
                        ];
                    }
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'request_linux_restart':
            // Same marker-with-content pattern as request_windows_restart —
            // separate command type from request_linux_apt_upgrade so the
            // agent can distinguish "upgrade packages" from "just restart"
            // (e.g. after an upgrade that reported reboot_required).
            $tenant = $_GET['tenant'] ?? '';
            $host_id = (int)($_GET['host_id'] ?? 0);
            $reason = trim($_GET['reason'] ?? '');
            if ($tenant === '' || $host_id <= 0 || $reason === '') {
                http_response_code(400);
                echo json_encode(['error' => 'tenant, host_id and reason required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            $marker = $state_dir . "/linux_restart_{$safe}_{$host_id}.pending";
            file_put_contents($marker, $reason);
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'host_id' => $host_id,
                'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min)',
            ]);
            break;

        case 'request_hyperv_vm_action':
            // A Hyper-V virtual machine action asked for in Central. Marker-with-content like the Linux / Windows restarts: the
            // file name carries tenant, VM id and action (whitelisted), the content the reason. The agent still applies its own
            // checks (Windows management switched on, host managed, reason present) before it does anything.
            $tenant = $_GET['tenant'] ?? '';
            $vm_id = (int)($_GET['vm_id'] ?? 0);
            $vm_action = $_GET['vm_action'] ?? '';
            $reason = trim($_GET['reason'] ?? '');
            if ($tenant === '' || $vm_id <= 0 || $reason === '' || !in_array($vm_action, ['start', 'shutdown', 'poweroff', 'restart', 'checkpoint'], true)) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant, vm_id, vm_action (start|shutdown|poweroff|restart|checkpoint) and reason required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . "/hv_action_{$safe}_{$vm_id}_{$vm_action}.pending", $reason);
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'vm_id' => $vm_id, 'vm_action' => $vm_action,
                'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min)',
            ]);
            break;

        case 'request_asset_op':
            // 3.70: an inventory edit made in Central - change the type / role / criticality of assets, delete a wrong entry, join
            // duplicates into one, or mark a candidate group "not the same device". The agent applies it after checking the signature
            // of the command list and the operation itself (services/assets.apply_central_op). Unique marker per request: in order.
            $tenant = $_GET['tenant'] ?? '';
            $op_json = (string)($_GET['op'] ?? '');
            $op = json_decode($op_json, true);
            $ops_ok = ['set', 'delete', 'merge', 'not_duplicate', 'tunnel_watch'];
            $ids_ok = function ($v, $max) { return is_array($v) && count($v) > 0 && count($v) <= $max && count(array_filter($v, function ($i) { return is_int($i) && $i > 0; })) === count($v); };
            $valid = is_array($op) && in_array($op['op'] ?? '', $ops_ok, true) && strlen($op_json) <= 4000
                && ($op['op'] === 'tunnel_watch'
                    // 3.97: how a site-to-site IPsec tunnel is watched; the agent takes it only for a tunnel it knows
                    ? (is_string($op['device'] ?? null) && $op['device'] !== '' && is_string($op['tunnel'] ?? null) && $op['tunnel'] !== ''
                       && is_bool($op['watch'] ?? null) && is_bool($op['always'] ?? null)
                       && is_int($op['idle_min'] ?? null) && $op['idle_min'] >= 0 && $op['idle_min'] <= 10080)
                    : ($op['op'] === 'merge' ? (is_int($op['keep_id'] ?? null) && $op['keep_id'] > 0 && $ids_ok($op['drop_ids'] ?? null, 20))
                                          : $ids_ok($op['ids'] ?? null, 500)));
            if ($tenant === '' || !$valid) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant and op (JSON: set | delete | merge | not_duplicate with asset ids, or tunnel_watch, up to 4000 bytes) required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $op['by'] = substr((string)($identity['username'] ?? ''), 0, 64);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . "/asset_op_{$safe}_" . sprintf('%010x', (int)(microtime(true) * 1000) & 0xFFFFFFFFFF) . bin2hex(random_bytes(1)) . ".pending", json_encode($op));
            try {
                $pdo->prepare('INSERT INTO activity_log (tenant, event_type, message, details) VALUES (?, "asset_op_requested", ?, ?)')
                    ->execute([$tenant, "Zmiana w inwentarzu ({$op['op']}) zlecona przez " . ($identity['username'] ?? '?'), json_encode(['op' => $op['op'], 'ids' => $op['ids'] ?? $op['drop_ids'] ?? [], 'keep_id' => $op['keep_id'] ?? null])]);
            } catch (Throwable $e) {}
            echo json_encode(['ok' => true, 'tenant' => $tenant, 'queued_at' => date('c'), 'note' => 'Delivered on next agent heartbeat (max 2 min)']);
            break;

        case 'request_rack_op':
            // An edit of a server rack made in Central (place / move / remove a device, cable it, create a rack ...). The operation is
            // a JSON string the agent applies as is - after checking the signature of the command list it arrives in. Whitelisted
            // operation names, size-limited; unique marker per request so several edits in a row all arrive, in order.
            $tenant = $_GET['tenant'] ?? '';
            $op_json = (string)($_GET['op'] ?? '');
            $op = json_decode($op_json, true);
            $ops_ok = ['rack_create', 'rack_update', 'rack_delete', 'rack_suggested', 'item_add', 'item_update', 'item_delete', 'link_add', 'link_delete'];
            if ($tenant === '' || strlen($op_json) > 4000 || !is_array($op) || !in_array($op['op'] ?? '', $ops_ok, true)) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant and op (JSON, whitelisted operation, up to 4000 bytes) required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . "/rack_op_{$safe}_" . sprintf('%010x', (int)(microtime(true) * 1000) & 0xFFFFFFFFFF) . bin2hex(random_bytes(1)) . ".pending", $op_json);
            echo json_encode(['ok' => true, 'tenant' => $tenant, 'queued_at' => date('c'), 'note' => 'Delivered on next agent heartbeat (max 2 min)']);
            break;

        case 'request_device_reboot':
            // Restart of a Mikrotik router asked for in Central (the agent runs it as a one-device fleet "reboot" action).
            $tenant = $_GET['tenant'] ?? '';
            $device_id = (int)($_GET['device_id'] ?? 0);
            $reason = trim($_GET['reason'] ?? '');
            if ($tenant === '' || $device_id <= 0 || $reason === '') {
                http_response_code(400);
                echo json_encode(['error' => 'tenant, device_id and reason required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . "/device_reboot_{$safe}_{$device_id}.pending", $reason);
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'device_id' => $device_id,
                'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min)',
            ]);
            break;

        case 'request_soar_decision':
            // Approval (or rejection) of a response action the agent proposed (block an address on its routers); the agent acts on it only if it allows approval from Central.
            $tenant = $_GET['tenant'] ?? '';
            $action_id = (int)($_GET['action_id'] ?? 0);
            $decision = $_GET['decision'] ?? '';
            if ($tenant === '' || $action_id <= 0 || !in_array($decision, ['approve', 'reject'], true)) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant, action_id and decision (approve|reject) required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . "/soar_decision_{$safe}_{$action_id}_{$decision}.pending", (string)($identity['username'] ?? ''));
            echo json_encode(['ok' => true, 'tenant' => $tenant, 'action_id' => $action_id, 'decision' => $decision, 'queued_at' => date('c'), 'note' => 'Delivered on next agent heartbeat (max 2 min)']);
            break;

        case 'request_soc_update':
            // The status of an alert of the agent's SOC queue changed in Central (acknowledge, in progress, close, false positive).
            $tenant = $_GET['tenant'] ?? '';
            $alert_id = (int)($_GET['alert_id'] ?? 0);
            $status = $_GET['status'] ?? '';
            if ($tenant === '' || $alert_id <= 0 || !in_array($status, ['ack', 'in_progress', 'closed', 'false_positive'], true)) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant, alert_id and status (ack|in_progress|closed|false_positive) required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            file_put_contents($state_dir . "/soc_update_{$safe}_{$alert_id}_{$status}.pending", (string)($identity['username'] ?? ''));
            echo json_encode(['ok' => true, 'tenant' => $tenant, 'alert_id' => $alert_id, 'status' => $status, 'queued_at' => date('c'), 'note' => 'Delivered on next agent heartbeat (max 2 min)']);
            break;

        case 'request_anomaly_verdict':
            // The label of an anomaly event set in Central: true (a real problem), false (a false alarm) or clear. The agent keeps the label
            // (services/anomaly.py) and "false" also marks its open SOC alert a false positive.
            $tenant = $_GET['tenant'] ?? '';
            $event_id = (int)($_GET['event_id'] ?? 0);
            $verdict = $_GET['verdict'] ?? '';
            if ($tenant === '' || $event_id <= 0 || !in_array($verdict, ['true', 'false', 'clear'], true)) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant, event_id and verdict (true|false|clear) required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            foreach (glob($state_dir . "/anomaly_verdict_{$safe}_{$event_id}_*.pending") as $old) { @unlink($old); }      // the last click wins
            file_put_contents($state_dir . "/anomaly_verdict_{$safe}_{$event_id}_{$verdict}.pending", (string)($identity['username'] ?? ''));
            echo json_encode(['ok' => true, 'tenant' => $tenant, 'event_id' => $event_id, 'verdict' => $verdict, 'queued_at' => date('c'), 'note' => 'Delivered on next agent heartbeat (max 2 min)']);
            break;

        case 'pending_linux_restarts':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/linux_restart_*.pending') as $f) {
                    $base = basename($f, '.pending');
                    // linux_restart_TENANT_HOSTID
                    if (preg_match('/^linux_restart_(.+)_(\d+)$/', $base, $m)) {
                        $pending[] = [
                            'tenant' => $m[1],
                            'host_id' => (int)$m[2],
                            'queued_at' => date('c', filemtime($f)),
                        ];
                    }
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'request_vuln_remediation':
            // Set a vulnerability finding's remediation status from Central,
            // without needing to log into that tenant's own agent UI — same
            // marker-with-content pattern as request_linux_restart, but the
            // identity here is (product, version, cve_id), arbitrary text
            // that can't safely go straight into a filename like an integer
            // host_id can. The marker name instead carries a stable hash of
            // that identity - a repeat submission before the previous one is
            // drained overwrites the same file instead of piling up
            // duplicates, the same idempotency host_id gives restart markers.
            // The full identity + status + note travel as JSON file content.
            $tenant = $_GET['tenant'] ?? '';
            $product = $_GET['product'] ?? '';
            $version = $_GET['version'] ?? '';
            $cve_id = $_GET['cve_id'] ?? '';
            $status = $_GET['status'] ?? '';
            $note = $_GET['note'] ?? '';
            $valid_statuses = ['open', 'in_progress', 'accepted_risk', 'resolved'];
            if ($tenant === '' || $product === '' || $version === '' || $cve_id === '' || !in_array($status, $valid_statuses, true)) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant, product, version, cve_id and a valid status are required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            $hash = sha1($product . '|' . $version . '|' . $cve_id);
            $marker = $state_dir . "/vuln_remediation_{$safe}_{$hash}.pending";
            file_put_contents($marker, json_encode([
                'product' => $product, 'version' => $version, 'cve_id' => $cve_id,
                'status' => $status, 'note' => $note,
            ]));
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'product' => $product,
                'version' => $version, 'cve_id' => $cve_id,
                'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min)',
            ]);
            break;

        case 'pending_vuln_remediations':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/vuln_remediation_*.pending') as $f) {
                    $base = basename($f, '.pending');
                    // vuln_remediation_TENANT_HASH
                    if (preg_match('/^vuln_remediation_(.+)_[0-9a-f]{40}$/', $base, $m)) {
                        $data = json_decode(@file_get_contents($f), true);
                        if (!is_array($data)) continue;
                        $pending[] = [
                            'tenant' => $m[1],
                            'product' => $data['product'] ?? '',
                            'version' => $data['version'] ?? '',
                            'cve_id' => $data['cve_id'] ?? '',
                            'queued_at' => date('c', filemtime($f)),
                        ];
                    }
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'request_device_router_override':
            // Manually confirm/correct whether a device counts as a
            // "router" for Central's resource-tile view, when the
            // automatic WAN-interface-list detection gets it wrong either
            // way. Marker filename carries device_id directly (a safe
            // integer, like request_linux_restart) - no hash needed here.
            // is_router is a tri-state ("true"/"false"/"null" as literal
            // strings) - "null" clears the override back to auto-detection.
            $tenant = $_GET['tenant'] ?? '';
            $device_id = (int)($_GET['device_id'] ?? 0);
            $is_router_raw = $_GET['is_router'] ?? '';
            if ($tenant === '' || $device_id <= 0 || !in_array($is_router_raw, ['true', 'false', 'null'], true)) {
                http_response_code(400);
                echo json_encode(['error' => "tenant, device_id and is_router ('true'/'false'/'null') are required"]);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            $marker = $state_dir . "/device_router_override_{$safe}_{$device_id}.pending";
            file_put_contents($marker, $is_router_raw);
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'device_id' => $device_id,
                'is_router' => $is_router_raw, 'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min)',
            ]);
            break;

        case 'pending_device_router_overrides':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/device_router_override_*.pending') as $f) {
                    $base = basename($f, '.pending');
                    // device_router_override_TENANT_DEVICEID
                    if (preg_match('/^device_router_override_(.+)_(\d+)$/', $base, $m)) {
                        $pending[] = [
                            'tenant' => $m[1],
                            'device_id' => (int)$m[2],
                            'queued_at' => date('c', filemtime($f)),
                        ];
                    }
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'linux_hosts_status_all':
            // Aggregate view across every tenant this identity can see —
            // same subquery pattern as supply_chain_status_all: latest
            // snapshot payload per tenant, no E2E key needed since
            // linux_hosts_status travels as plaintext envelope metadata
            // (and only ever contains hosts the local operator has already
            // opted into management — see linux_manage.public_summary()).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $hosts = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $hosts = $meta['linux_hosts_status'] ?? []; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'linux_hosts' => $hosts,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'request_windows_update':
            // Queue a Windows Update install on a specific Windows host of
            // a specific tenant. The agent picks it up on next heartbeat
            // and runs windows_manage.upgrade_host — but only if that
            // agent has MIKROTIK_WINDOWS_MANAGE_ENABLED set locally (see
            // uplink.py's _handle_commands): this marker alone is not
            // enough to force the action on an agent whose operator never
            // opted in. Mirrors request_linux_apt_upgrade, with one
            // addition: reason is required and travels as the marker
            // file's own content (not just its filename/mtime), since
            // ingest.php needs to hand it to the agent as command data.
            $tenant = $_GET['tenant'] ?? '';
            $host_id = (int)($_GET['host_id'] ?? 0);
            $reason = trim($_GET['reason'] ?? '');
            if ($tenant === '' || $host_id <= 0 || $reason === '') {
                http_response_code(400);
                echo json_encode(['error' => 'tenant, host_id and reason required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            $marker = $state_dir . "/win_update_{$safe}_{$host_id}.pending";
            file_put_contents($marker, $reason);
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'host_id' => $host_id,
                'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min)',
            ]);
            break;

        case 'pending_windows_updates':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/win_update_*.pending') as $f) {
                    $base = basename($f, '.pending');
                    // win_update_TENANT_HOSTID
                    if (preg_match('/^win_update_(.+)_(\d+)$/', $base, $m)) {
                        $pending[] = [
                            'tenant' => $m[1],
                            'host_id' => (int)$m[2],
                            'queued_at' => date('c', filemtime($f)),
                        ];
                    }
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'request_windows_restart':
            // Same marker-with-content pattern as request_windows_update
            // above, separate command type so the agent can distinguish
            // "install updates" from "just restart" (e.g. after an update
            // that reported reboot_required).
            $tenant = $_GET['tenant'] ?? '';
            $host_id = (int)($_GET['host_id'] ?? 0);
            $reason = trim($_GET['reason'] ?? '');
            if ($tenant === '' || $host_id <= 0 || $reason === '') {
                http_response_code(400);
                echo json_encode(['error' => 'tenant, host_id and reason required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            $marker = $state_dir . "/win_restart_{$safe}_{$host_id}.pending";
            file_put_contents($marker, $reason);
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'host_id' => $host_id,
                'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min)',
            ]);
            break;

        case 'pending_windows_restarts':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/win_restart_*.pending') as $f) {
                    $base = basename($f, '.pending');
                    // win_restart_TENANT_HOSTID
                    if (preg_match('/^win_restart_(.+)_(\d+)$/', $base, $m)) {
                        $pending[] = [
                            'tenant' => $m[1],
                            'host_id' => (int)$m[2],
                            'queued_at' => date('c', filemtime($f)),
                        ];
                    }
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'windows_hosts_status_all':
            // Mirrors linux_hosts_status_all exactly — plaintext envelope
            // metadata, only ever managed=True hosts (windows_manage.
            // public_summary()), no E2E key needed. Also surfaces
            // windows_manage_enabled so the Central panel can show/toggle
            // the per-tenant state without a separate round trip.
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $hosts = [];
                $manage_enabled = false;
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) {
                        $hosts = $meta['windows_hosts_status'] ?? [];
                        $manage_enabled = !empty($meta['windows_manage_enabled']);
                    }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'windows_hosts' => $hosts,
                    'manage_enabled' => $manage_enabled,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'dell_servers_status_all':
            // Mirrors linux_hosts_status_all/windows_hosts_status_all
            // exactly — plaintext envelope metadata (services/dell_monitor.
            // py's public_summary(): name, overall + per-component health,
            // power state, last check time — never the iDRAC IP or
            // credential), no E2E key needed. Per the user's explicit ask:
            // a general view of client server health (CPU/power/disk load,
            // alerts) in Central, refreshed on whatever cadence the agent
            // itself already checks at (here: every 2-min snapshot, but the
            // underlying data only actually changes every
            // MIKROTIK_DELL_CHECK_MIN, default 30 min — comfortably within
            // the "even hourly is fine" they allowed for).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $servers = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) {
                        $servers = $meta['dell_servers_status'] ?? [];
                    }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'dell_servers' => $servers,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'routers_status_all':
            // Mirrors dell_servers_status_all exactly — plaintext envelope
            // metadata (services/resource_monitor.py's routers_public_summary():
            // name, CPU/RAM/disk load, last check time — never the router's
            // credential), no E2E key needed. Same "general resource health
            // view in Central" ask as Dell/Linux/Windows, extended to Mikrotik
            // routers (switch-family boards excluded, see routers_public_summary()).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $routers = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) {
                        $routers = $meta['routers_status'] ?? [];
                    }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'routers' => $routers,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'request_dell_check':
            // Queue an on-demand iDRAC health re-check for one server of one
            // tenant — mirrors request_linux_apt_upgrade's marker shape
            // exactly (tenant+id in the filename, no content needed).
            // Unlike apt-upgrade/windows-update this is READ-ONLY (Redfish
            // GETs or a local WinRM iSM/RACADM query, never a write to the
            // server) so there is no MIKROTIK_*_MANAGE_ENABLED gate on the
            // agent side — same reasoning as linux_scan being ungated.
            $tenant = $_GET['tenant'] ?? '';
            $server_id = (int)($_GET['server_id'] ?? 0);
            if ($tenant === '' || $server_id <= 0) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant and server_id required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            $marker = $state_dir . "/dell_check_{$safe}_{$server_id}.pending";
            file_put_contents($marker, date('c'));
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'server_id' => $server_id,
                'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min)',
            ]);
            break;

        case 'pending_dell_checks':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/dell_check_*.pending') as $f) {
                    $base = basename($f, '.pending');
                    // dell_check_TENANT_SERVERID
                    if (preg_match('/^dell_check_(.+)_(\d+)$/', $base, $m)) {
                        $pending[] = [
                            'tenant' => $m[1],
                            'server_id' => (int)$m[2],
                            'queued_at' => date('c', filemtime($f)),
                        ];
                    }
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'request_windows_manage_toggle':
            // Flip windows_manage.py's DB-backed MANAGE_ENABLED override
            // for a whole tenant's agent — bare tenant-scoped marker like
            // request_linux_scan, `enabled` encoded in the filename (0/1)
            // rather than file content, same trick as request_firmware_
            // upgrade's backup flag suffix.
            $tenant = $_GET['tenant'] ?? '';
            $enabled = ($_GET['enabled'] ?? 'false') === 'true';
            if ($tenant === '') { http_response_code(400); echo json_encode(['error'=>'tenant required']); break; }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            $e = $enabled ? '1' : '0';
            // Only one pending toggle per tenant makes sense — clear any
            // opposite-value marker left over from a quick double-click.
            @unlink($state_dir . "/win_manage_toggle_{$safe}_0.pending");
            @unlink($state_dir . "/win_manage_toggle_{$safe}_1.pending");
            file_put_contents($state_dir . "/win_manage_toggle_{$safe}_{$e}.pending", date('c'));
            echo json_encode(['ok'=>true,'tenant'=>$tenant,'enabled'=>$enabled,'queued_at'=>date('c'),'note'=>'Delivered on next heartbeat (max 2 min)']);
            break;

        case 'pending_windows_manage_toggles':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/win_manage_toggle_*.pending') as $f) {
                    $base = basename($f, '.pending');
                    if (preg_match('/^win_manage_toggle_(.+)_([01])$/', $base, $m)) {
                        $pending[] = ['tenant' => $m[1], 'enabled' => $m[2] === '1', 'queued_at' => date('c', filemtime($f))];
                    }
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'tunnel_status_all':
            // Aggregate view across every tenant this identity can see —
            // same subquery pattern as linux_hosts_status_all: latest
            // snapshot payload per tenant, no E2E key needed since
            // tunnel_status travels as plaintext envelope metadata (see
            // services/tunnel_monitor.py's public_summary()).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $tunnels = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $tunnels = $meta['tunnel_status'] ?? []; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'tunnels' => $tunnels,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'hyperv_hosts_status_all':
            // Aggregate view across every tenant this identity can see —
            // same subquery pattern as tunnel_status_all: latest snapshot
            // payload per tenant, no E2E key needed since hyperv_status
            // travels as plaintext envelope metadata (see
            // services/hyperv_manage.py's public_summary()).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $hosts = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $hosts = $meta['hyperv_status'] ?? []; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'hosts' => $hosts,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'security_status_all':
            // Everything the Security Summary dashboard needs, for every tenant this identity can see, in ONE
            // call (instead of a dozen *_status_all calls): the latest snapshot's plaintext sections, plus
            // security_stats (all-severity vulnerability counts, compliance totals, event series). Nothing
            // here needs an E2E key. The Mikrotik fleet is cut down to totals/alerts/updates - the device
            // list is not needed on this page.
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $sec_keys = ['security_stats', 'vuln_findings_status', 'compliance_status', 'firewall_status', 'wazuh_status',
                         'linux_hosts_status', 'windows_hosts_status', 'hyperv_status', 'tunnel_status', 'wan_link_status',
                         'prtg_status', 'checkmk_status', 'dell_servers_status', 'hostmon_status', 'supply_chain_status',
                         'firmware_status', 'routers_status', 'devices_count', 'devices_online'];
            $result = [];
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $data = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) {
                        foreach ($sec_keys as $k) { if (array_key_exists($k, $meta)) $data[$k] = $meta[$k]; }
                        $fl = $meta['mikrotik_fleet'] ?? null;
                        if (is_array($fl)) {
                            $data['mikrotik_fleet'] = ['totals' => $fl['totals'] ?? null, 'alerts' => $fl['alerts'] ?? [], 'updates' => $fl['updates'] ?? []];
                        }
                    }
                }
                $result[] = ['tenant' => $r['tenant'], 'last_seen' => $r['last_seen'], 'data' => $data];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'assets_status_all':
            // The asset inventory of every tenant this identity can see: the dashboard numbers and the compact device rows
            // the agent put into its snapshot (no serial numbers / MAC addresses ever leave the agent). Plaintext envelope
            // metadata, so no E2E key is needed - same pattern as hyperv_hosts_status_all.
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $result = [];
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $assets = null;
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta) && isset($meta['assets_status']) && is_array($meta['assets_status'])) { $assets = $meta['assets_status']; }
                }
                $result[] = ['tenant' => $r['tenant'], 'last_seen' => $r['last_seen'], 'assets' => $assets];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'racks_status_all':
            // The server racks of every tenant this identity can see (placement, ports, what is plugged into what), as the agent
            // put them into its snapshot - sanitised on the agent (no credentials, no MAC tables). Plaintext envelope metadata,
            // same pattern as assets_status_all.
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $result = [];
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $racks = null;
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta) && isset($meta['racks_status']) && is_array($meta['racks_status'])) { $racks = $meta['racks_status']; }
                }
                $result[] = ['tenant' => $r['tenant'], 'last_seen' => $r['last_seen'], 'racks' => $racks];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'topology_status_all':
            // The network map (nodes, edges) of every tenant this identity can see, as the agent put it into its snapshot - plaintext
            // envelope metadata like assets_status_all / racks_status_all.
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $result = [];
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $map = null;
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta) && isset($meta['topology_status']) && is_array($meta['topology_status'])) { $map = $meta['topology_status']; }
                }
                $result[] = ['tenant' => $r['tenant'], 'last_seen' => $r['last_seen'], 'map' => $map];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'soc_status_all':
            // The SOC view of every tenant this identity can see: the numbers and the open alerts as the agent put them into its snapshot
            // (plaintext envelope metadata like topology_status_all). The agents detect and triage; Central only shows the results.
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $result = [];
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $soc = null;
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta) && isset($meta['soc_status']) && is_array($meta['soc_status'])) { $soc = $meta['soc_status']; }
                }
                $result[] = ['tenant' => $r['tenant'], 'last_seen' => $r['last_seen'], 'soc' => $soc];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'firewall_status_all':
            // Aggregate view across every tenant this identity can see —
            // same subquery pattern as hyperv_hosts_status_all: latest
            // snapshot payload per tenant, no E2E key needed since
            // firewall_status travels as plaintext envelope metadata (see
            // services/firewall_analysis.py's public_summary()).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $devices = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $devices = $meta['firewall_status'] ?? []; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'devices' => $devices,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'hostmon_status_all':
            // Aggregate view across every tenant this identity can see —
            // same subquery pattern as firewall_status_all: latest snapshot
            // payload per tenant, no E2E key needed since hostmon_status
            // travels as plaintext envelope metadata (names, state, outage
            // counts and causes only — IP/MAC and log lines stay in the
            // encrypted snapshot, see services/host_monitor.py).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $hosts = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $hosts = $meta['hostmon_status'] ?? []; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'hosts' => $hosts,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'fleet_groups_list':
            // Mikrotik upgrade groups defined in Central; pushed to each tenant's
            // agent by ingest.php as "fleet_groups_sync". Optional ?tenant= filter.
            $want = trim((string)($_GET['tenant'] ?? ''));
            try {
                $rows = $pdo->query('SELECT id, tenant, name, definition, rev, updated_at FROM fleet_groups ORDER BY tenant, name')
                            ->fetchAll(PDO::FETCH_ASSOC);
            } catch (Throwable $e) {
                $rows = [];   // table not created yet
            }
            $out = [];
            foreach ($rows as $r) {
                if (!tenant_allowed($identity, $r['tenant'])) continue;
                if ($want !== '' && $r['tenant'] !== $want) continue;
                $out[] = ['id' => (int)$r['id'], 'tenant' => $r['tenant'], 'name' => $r['name'],
                          'definition' => json_decode((string)$r['definition'], true) ?: [],
                          'rev' => (int)$r['rev'], 'updated_at' => $r['updated_at']];
            }
            echo json_encode(['groups' => $out]);
            break;

        case 'fleet_group_save':
            require_write($identity);
            $data = json_decode(file_get_contents('php://input'), true);
            if (!is_array($data)) { http_response_code(400); echo json_encode(['error' => 'invalid body']); break; }
            $g_tenant = trim((string)($data['tenant'] ?? ''));
            if ($g_tenant === '' || !isset($config['tenants'][$g_tenant])) { http_response_code(400); echo json_encode(['error' => 'unknown tenant']); break; }
            require_tenant($identity, $g_tenant);
            $g_name = trim((string)($data['name'] ?? ''));
            if ($g_name === '' || (function_exists('mb_strlen') ? mb_strlen($g_name) : strlen($g_name)) > 128) { http_response_code(400); echo json_encode(['error' => 'name required (max 128 characters)']); break; }
            $g_def = fleet_group_clean($data['definition'] ?? null);
            if (is_string($g_def)) { http_response_code(400); echo json_encode(['error' => $g_def]); break; }
            $g_id = (int)($data['id'] ?? 0);
            try {
                if ($g_id > 0) {
                    $chk = $pdo->prepare('SELECT tenant FROM fleet_groups WHERE id=?'); $chk->execute([$g_id]);
                    $g_cur = $chk->fetchColumn();
                    if ($g_cur === false) { http_response_code(404); echo json_encode(['error' => 'not found']); break; }
                    if ($g_cur !== $g_tenant) { http_response_code(400); echo json_encode(['error' => 'tenant cannot be changed']); break; }
                    $pdo->prepare('UPDATE fleet_groups SET name=?, definition=?, rev=rev+1 WHERE id=?')
                        ->execute([$g_name, json_encode($g_def), $g_id]);
                } else {
                    $pdo->prepare('INSERT INTO fleet_groups (tenant, name, definition, rev) VALUES (?,?,?,1)')
                        ->execute([$g_tenant, $g_name, json_encode($g_def)]);
                    $g_id = (int)$pdo->lastInsertId();
                }
            } catch (PDOException $e) {
                if ($e->getCode() === '23000') { http_response_code(409); echo json_encode(['error' => 'a group with this name already exists for this tenant']); break; }
                throw $e;
            }
            echo json_encode(['ok' => true, 'id' => $g_id]);
            break;

        case 'fleet_group_delete':
            require_write($identity);
            $g_id = (int)($_GET['id'] ?? 0);
            if ($g_id <= 0) { http_response_code(400); echo json_encode(['error' => 'id required']); break; }
            $chk = $pdo->prepare('SELECT tenant FROM fleet_groups WHERE id=?'); $chk->execute([$g_id]);
            $g_tenant = $chk->fetchColumn();
            if ($g_tenant === false) { http_response_code(404); echo json_encode(['error' => 'not found']); break; }
            require_tenant($identity, $g_tenant);
            $pdo->prepare('DELETE FROM fleet_groups WHERE id=?')->execute([$g_id]);
            // When the last group of a tenant goes, its agent must still be told once
            // (ingest.php sends an empty fleet_groups_sync for a tombstone file).
            $left = $pdo->prepare('SELECT COUNT(*) FROM fleet_groups WHERE tenant=?'); $left->execute([$g_tenant]);
            if ((int)$left->fetchColumn() === 0) {
                $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
                if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
                file_put_contents($state_dir . '/fleet_groups_empty_' . preg_replace('/[^a-zA-Z0-9_-]/', '_', $g_tenant) . '.pending', date('c'));
            }
            echo json_encode(['ok' => true]);
            break;

        case 'fleet_group_run':
            // Queue "run this group now" for the tenant's agent (delivered on its next heartbeat).
            require_write($identity);
            $g_id = (int)($_GET['id'] ?? 0);
            if ($g_id <= 0) { http_response_code(400); echo json_encode(['error' => 'id required']); break; }
            $chk = $pdo->prepare('SELECT tenant FROM fleet_groups WHERE id=?'); $chk->execute([$g_id]);
            $g_tenant = $chk->fetchColumn();
            if ($g_tenant === false) { http_response_code(404); echo json_encode(['error' => 'not found']); break; }
            require_tenant($identity, $g_tenant);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            file_put_contents($state_dir . '/fleet_group_run_' . preg_replace('/[^a-zA-Z0-9_-]/', '_', $g_tenant) . '_' . $g_id . '.pending', date('c'));
            echo json_encode(['ok' => true, 'queued_at' => date('c'), 'note' => 'Delivered on next agent heartbeat (max 2 min)']);
            break;

        case 'fleet_status_all':
            // Aggregate Mikrotik fleet view across every tenant this identity
            // can see - same subquery pattern as hostmon_status_all: latest
            // snapshot payload per tenant, no E2E key needed since
            // mikrotik_fleet travels as plaintext envelope metadata (device
            // names, models, versions and resource figures - no IP addresses
            // or package lists, see services/fleet.py's public_summary()).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $fleet = null;
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $fleet = $meta['mikrotik_fleet'] ?? null; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'fleet' => $fleet,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'wan_links_status_all':
            // Aggregate view across every tenant this identity can see —
            // same subquery pattern as tunnel_status_all: latest snapshot
            // payload per tenant, no E2E key needed since wan_link_status
            // travels as plaintext envelope metadata (see
            // services/edge_discovery.py's public_summary()).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $links = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $links = $meta['wan_link_status'] ?? []; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'links' => $links,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'compliance_status_all':
            // Aggregate view across every tenant this identity can see —
            // same subquery pattern as wan_links_status_all/tunnel_status_all:
            // latest snapshot payload per tenant, no E2E key needed since
            // compliance_status travels as plaintext envelope metadata (see
            // services/compliance.py's public_summary() — FAILED checks
            // only, i.e. actual recommendations to act on).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $findings = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $findings = $meta['compliance_status'] ?? []; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'findings' => $findings,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'vuln_findings_status_all':
            // Aggregate view across every tenant this identity can see —
            // same subquery pattern as compliance_status_all. Unlike the
            // full vuln_findings_summary (which stays E2E-encrypted-only,
            // CRITICAL/HIGH/MEDIUM), vuln_findings_status is a deliberately
            // narrower CRITICAL/HIGH-only cut the user explicitly approved
            // placing in the plaintext envelope (see services/vuln_scan.py's
            // public_summary()) — an informed tradeoff, not a default for
            // every kind of agent data.
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $hosts = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $hosts = $meta['vuln_findings_status'] ?? []; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'hosts' => $hosts,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'prtg_status_all':
            // Aggregate view across every tenant this identity can see —
            // same subquery pattern as compliance_status_all. See
            // services/prtg_monitor.py's public_summary() — only sensors
            // currently in a problem state, no E2E key needed.
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $sensors = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $sensors = $meta['prtg_status'] ?? []; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'sensors' => $sensors,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'checkmk_status_all':
            // Same pattern again — see services/checkmk_monitor.py's
            // public_summary() (only services/hosts currently not OK/UP).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $services = [];
                $hosts = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) {
                        $status = $meta['checkmk_status'] ?? [];
                        $services = $status['services'] ?? [];
                        $hosts = $status['hosts'] ?? [];
                    }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'services' => $services,
                    'hosts' => $hosts,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'wazuh_status_all':
            // Same pattern again — see services/wazuh_monitor.py's
            // public_summary() (only the most recent poll's new alerts,
            // above the configured rule.level threshold).
            $stmt = $pdo->query(
                'SELECT t.id AS tenant, t.last_seen,
                        (SELECT payload FROM snapshots
                         WHERE tenant = t.id
                         ORDER BY received_at DESC LIMIT 1) AS _latest_payload
                 FROM tenants t
                 ORDER BY t.id'
            );
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $result = [];
            foreach ($rows as $r) {
                $alerts = [];
                if (!empty($r['_latest_payload'])) {
                    $meta = json_decode($r['_latest_payload'], true);
                    if (is_array($meta)) { $alerts = $meta['wazuh_status'] ?? []; }
                }
                $result[] = [
                    'tenant' => $r['tenant'],
                    'last_seen' => $r['last_seen'],
                    'alerts' => $alerts,
                ];
            }
            $result = array_values(array_filter($result, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['tenants' => $result]);
            break;

        case 'request_device_logs':
            // Ask the agent to fetch the last N raw log lines from one of its
            // devices. Delivered on next heartbeat; result rides along on the
            // agent's NEXT snapshot after that (so ~2 heartbeats of delay —
            // shown to the user explicitly via fetched_at in the snapshot).
            $tenant = $_GET['tenant'] ?? '';
            $device_id = (int)($_GET['device_id'] ?? 0);
            $limit = max(1, min(500, (int)($_GET['limit'] ?? 100)));
            if ($tenant === '' || $device_id <= 0) {
                http_response_code(400);
                echo json_encode(['error' => 'tenant and device_id required']);
                break;
            }
            require_tenant($identity, $tenant);
            require_write($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
            $safe = preg_replace('/[^a-zA-Z0-9_-]/', '_', $tenant);
            $marker = $state_dir . "/logs_request_{$safe}_{$device_id}_{$limit}.pending";
            file_put_contents($marker, date('c'));
            echo json_encode([
                'ok' => true, 'tenant' => $tenant, 'device_id' => $device_id, 'limit' => $limit,
                'queued_at' => date('c'),
                'note' => 'Delivered on next agent heartbeat (max 2 min); result appears in the snapshot after that.',
            ]);
            break;

        case 'pending_device_log_requests':
            require_global($identity);
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/logs_request_*.pending') as $f) {
                    $base = basename($f, '.pending');
                    // logs_request_TENANT_DEVICEID_LIMIT
                    if (preg_match('/^logs_request_(.+)_(\d+)_(\d+)$/', $base, $m)) {
                        $pending[] = [
                            'tenant' => $m[1],
                            'device_id' => (int)$m[2],
                            'limit' => (int)$m[3],
                            'queued_at' => date('c', filemtime($f)),
                        ];
                    }
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        case 'pending_updates':
            require_global($identity);
            // Which tenants have update_pending marker set right now.
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $pending = [];
            if (is_dir($state_dir)) {
                foreach (glob($state_dir . '/update_pending_*') as $f) {
                    $tenant = substr(basename($f), strlen('update_pending_'));
                    $pending[] = [
                        'tenant'     => $tenant,
                        'queued_at'  => date('c', filemtime($f)),
                    ];
                }
            }
            echo json_encode(['pending' => $pending]);
            break;

        // Alerts — channels are cross-tenant infrastructure (a channel isn't
        // owned by one tenant, rules from multiple tenants can share one),
        // so channel management stays global-admin-only.
        case 'alert_channels':
            require_global($identity);
            $rows = $pdo->query('SELECT id, name, type, config, enabled, created_at FROM notification_channels ORDER BY id DESC')->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) {
                $cfg = json_decode($r['config'] ?? '{}', true) ?: [];
                if ($r['type'] === 'telegram') {
                    $bt = (string)($cfg['bot_token'] ?? '');
                    $r['config'] = ['chat_id'=>$cfg['chat_id']??'', 'bot_token_set'=>$bt!=='', 'bot_token_suffix'=>$bt?'...'.substr($bt,-6):''];
                } elseif ($r['type'] === 'webhook') {
                    $url = (string)($cfg['url'] ?? '');
                    $r['config'] = ['url_set'=>$url!=='', 'url_host'=>$url?parse_url($url,PHP_URL_HOST):''];
                }
                $r['enabled'] = (int)$r['enabled'];
            }
            echo json_encode(['channels' => $rows]);
            break;

        case 'alert_channel_add':
            require_global($identity);
            require_write($identity);
            $data = json_decode(file_get_contents('php://input'), true);
            if (!is_array($data)) { http_response_code(400); echo json_encode(['error'=>'invalid body']); break; }
            $name = trim((string)($data['name']??'')); $type = (string)($data['type']??''); $cfg = $data['config'] ?? [];
            if ($name==='' || !in_array($type,['telegram','webhook'],true)) { http_response_code(400); echo json_encode(['error'=>'name and type required']); break; }
            if ($type==='telegram' && (empty($cfg['bot_token'])||empty($cfg['chat_id']))) { http_response_code(400); echo json_encode(['error'=>'bot_token and chat_id required']); break; }
            if ($type==='webhook' && (empty($cfg['url'])||!filter_var($cfg['url'],FILTER_VALIDATE_URL)||!preg_match('#^https?://#i',(string)$cfg['url']))) { http_response_code(400); echo json_encode(['error'=>'valid url required']); break; }
            $stmt = $pdo->prepare('INSERT INTO notification_channels (name,type,config,enabled) VALUES (?,?,?,1)');
            $stmt->execute([$name,$type,json_encode($cfg)]);
            echo json_encode(['ok'=>true,'id'=>(int)$pdo->lastInsertId()]);
            break;

        case 'alert_channel_delete':
            require_global($identity);
            require_write($identity);
            $id = (int)($_GET['id']??0); if ($id<=0) { http_response_code(400); echo json_encode(['error'=>'id required']); break; }
            $stmt = $pdo->prepare('DELETE FROM notification_channels WHERE id=?'); $stmt->execute([$id]);
            echo json_encode(['ok'=>true,'deleted'=>$stmt->rowCount()]);
            break;

        case 'alert_channel_toggle':
            require_global($identity);
            require_write($identity);
            $id = (int)($_GET['id']??0); if ($id<=0) { http_response_code(400); echo json_encode(['error'=>'id required']); break; }
            $pdo->prepare('UPDATE notification_channels SET enabled=1-enabled WHERE id=?')->execute([$id]);
            echo json_encode(['ok'=>true]);
            break;

        case 'alert_channel_test':
            require_global($identity);
            require_write($identity);
            $id = (int)($_GET['id']??0); if ($id<=0) { http_response_code(400); echo json_encode(['error'=>'id required']); break; }
            $stmt = $pdo->prepare('SELECT * FROM notification_channels WHERE id=?'); $stmt->execute([$id]);
            $ch = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$ch) { http_response_code(404); echo json_encode(['error'=>'not found']); break; }
            $res = alerts_dispatch_channel($ch, 'test', ['type'=>'test','device_name'=>'MikroManager','device_ip'=>'127.0.0.1','count'=>0], ['name'=>'Test','id'=>0]);
            echo json_encode(['result'=>$res]);
            break;

        case 'alert_rules':
            $rows = $pdo->query('SELECT id,name,tenant,event_type,min_count,cooldown_sec,channel_ids,enabled,created_at FROM alert_rules ORDER BY id DESC')->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) {
                $r['channel_ids'] = json_decode($r['channel_ids']??'[]',true)?:[];
                $r['enabled']=(int)$r['enabled']; $r['min_count']=(int)$r['min_count']; $r['cooldown_sec']=(int)$r['cooldown_sec'];
            }
            unset($r);
            // Global rules (tenant NULL) apply to everyone and stay visible
            // to tenant-scoped users too — only rule ADD/DELETE/TOGGLE of a
            // global rule needs a global identity.
            $rows = array_values(array_filter($rows, function ($r) use ($identity) { return $r['tenant'] === null || tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['rules'=>$rows]);
            break;

        case 'alert_rule_add':
            require_write($identity);
            $data = json_decode(file_get_contents('php://input'), true);
            if (!is_array($data)) { http_response_code(400); echo json_encode(['error'=>'invalid body']); break; }
            $ev = (string)($data['event_type']??''); $chs = $data['channel_ids'] ?? [];
            if ($ev==='' || !is_array($chs) || empty($chs)) { http_response_code(400); echo json_encode(['error'=>'event_type and channel_ids required']); break; }
            $rule_tenant = trim((string)($data['tenant']??''))?:null;
            if ($rule_tenant === null) {
                require_global($identity); // only a global admin may add a rule that applies to every tenant
            } else {
                require_tenant($identity, $rule_tenant);
            }
            $stmt = $pdo->prepare('INSERT INTO alert_rules (name,tenant,event_type,min_count,cooldown_sec,channel_ids,enabled) VALUES (?,?,?,?,?,?,1)');
            $stmt->execute([
                trim((string)($data['name']??''))?:null,
                $rule_tenant,
                $ev, max(1,(int)($data['min_count']??1)), max(0,(int)($data['cooldown_sec']??3600)),
                json_encode(array_values(array_map('intval',$chs))),
            ]);
            echo json_encode(['ok'=>true,'id'=>(int)$pdo->lastInsertId()]);
            break;

        case 'alert_rule_update':
            require_write($identity);
            $id = (int)($_GET['id']??0); if ($id<=0) { http_response_code(400); echo json_encode(['error'=>'id required']); break; }
            $rt = $pdo->prepare('SELECT tenant FROM alert_rules WHERE id=?'); $rt->execute([$id]);
            $existing_tenant = $rt->fetchColumn();
            if ($existing_tenant === false) { http_response_code(404); echo json_encode(['error'=>'not found']); break; }
            if ($existing_tenant === null) { require_global($identity); } else { require_tenant($identity, $existing_tenant); }
            $data = json_decode(file_get_contents('php://input'), true);
            if (!is_array($data)) { http_response_code(400); echo json_encode(['error'=>'invalid body']); break; }
            $ev = (string)($data['event_type']??''); $chs = $data['channel_ids'] ?? [];
            if ($ev==='' || !is_array($chs) || empty($chs)) { http_response_code(400); echo json_encode(['error'=>'event_type and channel_ids required']); break; }
            $new_tenant = trim((string)($data['tenant']??''))?:null;
            if ($new_tenant === null) {
                require_global($identity); // only a global admin may make a rule apply to every tenant
            } else {
                require_tenant($identity, $new_tenant);
            }
            $stmt = $pdo->prepare('UPDATE alert_rules SET name=?, tenant=?, event_type=?, min_count=?, cooldown_sec=?, channel_ids=? WHERE id=?');
            $stmt->execute([
                trim((string)($data['name']??''))?:null,
                $new_tenant,
                $ev, max(1,(int)($data['min_count']??1)), max(0,(int)($data['cooldown_sec']??3600)),
                json_encode(array_values(array_map('intval',$chs))),
                $id,
            ]);
            echo json_encode(['ok'=>true]);
            break;

        case 'alert_rule_delete':
            require_write($identity);
            $id = (int)($_GET['id']??0); if ($id<=0) { http_response_code(400); echo json_encode(['error'=>'id required']); break; }
            $rt = $pdo->prepare('SELECT tenant FROM alert_rules WHERE id=?'); $rt->execute([$id]);
            $rule_tenant = $rt->fetchColumn();
            if ($rule_tenant === false) { http_response_code(404); echo json_encode(['error'=>'not found']); break; }
            if ($rule_tenant === null) { require_global($identity); } else { require_tenant($identity, $rule_tenant); }
            $stmt = $pdo->prepare('DELETE FROM alert_rules WHERE id=?'); $stmt->execute([$id]);
            echo json_encode(['ok'=>true,'deleted'=>$stmt->rowCount()]);
            break;

        case 'alert_rule_toggle':
            require_write($identity);
            $id = (int)($_GET['id']??0); if ($id<=0) { http_response_code(400); echo json_encode(['error'=>'id required']); break; }
            $rt = $pdo->prepare('SELECT tenant FROM alert_rules WHERE id=?'); $rt->execute([$id]);
            $rule_tenant = $rt->fetchColumn();
            if ($rule_tenant === false) { http_response_code(404); echo json_encode(['error'=>'not found']); break; }
            if ($rule_tenant === null) { require_global($identity); } else { require_tenant($identity, $rule_tenant); }
            $pdo->prepare('UPDATE alert_rules SET enabled=1-enabled WHERE id=?')->execute([$id]);
            echo json_encode(['ok'=>true]);
            break;

        case 'alert_history':
            $limit = min(200, max(1, (int)($_GET['limit']??50)));
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant !== '') {
                require_tenant($identity, $tenant);
                $stmt = $pdo->prepare('SELECT id,triggered_at,tenant,event_type,event_data,matched_rule_id,notifications_result FROM alert_history WHERE tenant=? ORDER BY triggered_at DESC LIMIT '.$limit);
                $stmt->execute([$tenant]);
            } elseif ($identity['allowed_tenants'] === null) {
                $stmt = $pdo->query('SELECT id,triggered_at,tenant,event_type,event_data,matched_rule_id,notifications_result FROM alert_history ORDER BY triggered_at DESC LIMIT '.$limit);
            } elseif (empty($identity['allowed_tenants'])) {
                echo json_encode(['history'=>[]]);
                break;
            } else {
                $ph = implode(',', array_fill(0, count($identity['allowed_tenants']), '?'));
                $stmt = $pdo->prepare("SELECT id,triggered_at,tenant,event_type,event_data,matched_rule_id,notifications_result FROM alert_history WHERE tenant IN ($ph) ORDER BY triggered_at DESC LIMIT ".$limit);
                $stmt->execute($identity['allowed_tenants']);
            }
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) {
                $r['event_data'] = json_decode($r['event_data']??'{}',true);
                $r['notifications_result'] = json_decode($r['notifications_result']??'{}',true);
            }
            echo json_encode(['history'=>$rows]);
            break;

        // Edge monitoring
        case 'edge_devices':
            $rows = $pdo->query('SELECT id,tenant,name,ip,check_port,interval_sec,channel_ids,enabled,source,source_device_id,source_device_name,source_iface,last_seen_from_agent,last_check,last_status,last_state_change,consecutive_fails,last_check_detail,verify_pending,verify_direction,created_at FROM edge_devices ORDER BY tenant,name')->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) {
                $r['channel_ids'] = json_decode($r['channel_ids']??'[]',true)?:[];
                $r['enabled']=(int)$r['enabled']; $r['interval_sec']=(int)$r['interval_sec'];
                $r['check_port'] = $r['check_port']!==null ? (int)$r['check_port'] : null;
                $r['consecutive_fails']=(int)$r['consecutive_fails'];
                $r['verify_pending']=(int)$r['verify_pending'];
            }
            unset($r);
            $rows = array_values(array_filter($rows, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['devices'=>$rows]);
            break;

        case 'edge_device_update':
            require_write($identity);
            $data = json_decode(file_get_contents('php://input'), true);
            if (!is_array($data)) { http_response_code(400); echo json_encode(['error'=>'invalid body']); break; }
            $id = (int)($data['id']??0); if ($id<=0) { http_response_code(400); echo json_encode(['error'=>'id required']); break; }
            $owt = $pdo->prepare('SELECT tenant FROM edge_devices WHERE id=?'); $owt->execute([$id]);
            $owner_tenant = $owt->fetchColumn();
            if ($owner_tenant === false) { http_response_code(404); echo json_encode(['error'=>'not found']); break; }
            require_tenant($identity, $owner_tenant);
            $sets = []; $vals = [];
            if (array_key_exists('name',$data)) { $sets[]='name=?'; $vals[]=trim((string)$data['name']); }
            if (array_key_exists('check_port',$data)) { $sets[]='check_port=?'; $vals[] = ($data['check_port']===null||$data['check_port']==='') ? null : (int)$data['check_port']; }
            if (array_key_exists('interval_sec',$data)) { $sets[]='interval_sec=?'; $vals[]=max(60,(int)$data['interval_sec']); }
            if (array_key_exists('channel_ids',$data)) { $chs = is_array($data['channel_ids'])?$data['channel_ids']:[]; $sets[]='channel_ids=?'; $vals[]=json_encode(array_values(array_map('intval',$chs))); }
            if (empty($sets)) { echo json_encode(['ok'=>true,'no_changes'=>true]); break; }
            $vals[] = $id;
            $pdo->prepare('UPDATE edge_devices SET '.implode(',',$sets).' WHERE id=?')->execute($vals);
            echo json_encode(['ok'=>true]);
            break;

        case 'edge_device_add':
            require_write($identity);
            $data = json_decode(file_get_contents('php://input'), true);
            if (!is_array($data)) { http_response_code(400); echo json_encode(['error'=>'invalid body']); break; }
            $tenant_f = trim((string)($data['tenant']??'')); $name = trim((string)($data['name']??'')); $ip = trim((string)($data['ip']??''));
            if ($tenant_f===''||$name===''||$ip==='') { http_response_code(400); echo json_encode(['error'=>'tenant, name, ip required']); break; }
            require_tenant($identity, $tenant_f);
            $port = isset($data['check_port'])&&$data['check_port']!=='' ? (int)$data['check_port'] : null;
            $chs = is_array($data['channel_ids']??null)?$data['channel_ids']:[];
            $stmt = $pdo->prepare('INSERT INTO edge_devices (tenant,name,ip,check_port,interval_sec,channel_ids,enabled,source) VALUES (?,?,?,?,?,?,1,"manual") ON DUPLICATE KEY UPDATE name=VALUES(name),check_port=VALUES(check_port),interval_sec=VALUES(interval_sec),channel_ids=VALUES(channel_ids),enabled=1');
            $stmt->execute([$tenant_f,$name,$ip,$port,max(60,(int)($data['interval_sec']??900)),json_encode(array_values(array_map('intval',$chs)))]);
            echo json_encode(['ok'=>true,'id'=>(int)$pdo->lastInsertId()]);
            break;

        case 'edge_device_delete':
            require_write($identity);
            $id = (int)($_GET['id']??0); if ($id<=0) { http_response_code(400); echo json_encode(['error'=>'id required']); break; }
            $owt = $pdo->prepare('SELECT tenant FROM edge_devices WHERE id=?'); $owt->execute([$id]);
            $owner_tenant = $owt->fetchColumn();
            if ($owner_tenant === false) { http_response_code(404); echo json_encode(['error'=>'not found']); break; }
            require_tenant($identity, $owner_tenant);
            $pdo->prepare('DELETE FROM edge_events WHERE edge_id=?')->execute([$id]);
            $stmt = $pdo->prepare('DELETE FROM edge_devices WHERE id=?'); $stmt->execute([$id]);
            echo json_encode(['ok'=>true,'deleted'=>$stmt->rowCount()]);
            break;

        case 'edge_device_toggle':
            require_write($identity);
            $id = (int)($_GET['id']??0); if ($id<=0) { http_response_code(400); echo json_encode(['error'=>'id required']); break; }
            $owt = $pdo->prepare('SELECT tenant FROM edge_devices WHERE id=?'); $owt->execute([$id]);
            $owner_tenant = $owt->fetchColumn();
            if ($owner_tenant === false) { http_response_code(404); echo json_encode(['error'=>'not found']); break; }
            require_tenant($identity, $owner_tenant);
            $pdo->prepare('UPDATE edge_devices SET enabled=1-enabled WHERE id=?')->execute([$id]);
            echo json_encode(['ok'=>true]);
            break;

        case 'edge_device_check_now':
            require_write($identity);
            $id = (int)($_GET['id']??0); if ($id<=0) { http_response_code(400); echo json_encode(['error'=>'id required']); break; }
            $stmt = $pdo->prepare('SELECT * FROM edge_devices WHERE id=?'); $stmt->execute([$id]);
            $d = $stmt->fetch(PDO::FETCH_ASSOC);
            if (!$d) { http_response_code(404); echo json_encode(['error'=>'not found']); break; }
            require_tenant($identity, $d['tenant']);
            $res = edge_check_one($pdo,$config,$d);
            echo json_encode(['ok'=>true,'result'=>$res]);
            break;

        case 'edge_events':
            $limit = min(200, max(1, (int)($_GET['limit']??100)));
            $edge_id = (int)($_GET['edge_id']??0);
            if ($edge_id>0) {
                $owt = $pdo->prepare('SELECT tenant FROM edge_devices WHERE id=?'); $owt->execute([$edge_id]);
                $owner_tenant = $owt->fetchColumn();
                if ($owner_tenant !== false) { require_tenant($identity, $owner_tenant); }
                $stmt = $pdo->prepare('SELECT e.id,e.edge_id,e.ts,e.event_type,e.duration_sec,e.notifications_result,d.name AS device_name,d.ip AS device_ip,d.tenant FROM edge_events e JOIN edge_devices d ON d.id=e.edge_id WHERE e.edge_id=? ORDER BY e.ts DESC LIMIT '.$limit);
                $stmt->execute([$edge_id]);
            } else {
                $stmt = $pdo->query('SELECT e.id,e.edge_id,e.ts,e.event_type,e.duration_sec,e.notifications_result,d.name AS device_name,d.ip AS device_ip,d.tenant FROM edge_events e JOIN edge_devices d ON d.id=e.edge_id ORDER BY e.ts DESC LIMIT '.$limit);
            }
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) {
                $r['notifications_result'] = json_decode($r['notifications_result']??'{}',true);
                $r['duration_sec'] = $r['duration_sec']!==null ? (int)$r['duration_sec'] : null;
            }
            unset($r);
            $rows = array_values(array_filter($rows, function ($r) use ($identity) { return tenant_allowed($identity, $r['tenant']); }));
            echo json_encode(['events'=>$rows]);
            break;

        case 'activity_log':
            $limit = min(200, max(1, (int)($_GET['limit']??50)));
            $tenant = $_GET['tenant'] ?? '';
            if ($tenant !== '') {
                require_tenant($identity, $tenant);
                $stmt = $pdo->prepare('SELECT id,ts,tenant,event_type,message,details FROM activity_log WHERE tenant=? ORDER BY ts DESC LIMIT '.$limit);
                $stmt->execute([$tenant]);
            } elseif ($identity['allowed_tenants'] === null) {
                $stmt = $pdo->query('SELECT id,ts,tenant,event_type,message,details FROM activity_log ORDER BY ts DESC LIMIT '.$limit);
            } elseif (empty($identity['allowed_tenants'])) {
                echo json_encode(['activity' => []]);
                break;
            } else {
                $ph = implode(',', array_fill(0, count($identity['allowed_tenants']), '?'));
                $stmt = $pdo->prepare("SELECT id,ts,tenant,event_type,message,details FROM activity_log WHERE tenant IN ($ph) ORDER BY ts DESC LIMIT ".$limit);
                $stmt->execute($identity['allowed_tenants']);
            }
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) {
                $r['details'] = $r['details'] ? json_decode($r['details'], true) : null;
            }
            echo json_encode(['activity' => $rows]);
            break;

        case 'recent_actions':
            // Unified "what have I asked agents to do lately, and did it
            // happen" view — this app has accumulated many separate
            // request_*/pending_* action types (agent update/restart,
            // firmware upgrade, Linux/Windows apt-upgrade/restart, DRP doc
            // generation, Dell checks, vuln remediation, ...) with no
            // single place to see them together. Two halves, merged:
            //   1. Still-queued markers (not yet delivered) — one glob per
            //      known filename pattern, reusing the EXACT patterns each
            //      request_*/pending_* action above already uses (kept in
            //      sync with those, not derived cleverly, so a new action
            //      type must be added here explicitly too — same
            //      explicit-over-generic style as the rest of this file).
            //   2. Delivered/completed/failed — activity_log already has
            //      both halves (ingest.php logs "*_delivered" when a
            //      marker is drained; agent-reported completions arrive
            //      via activity_process() from the snapshot's
            //      activity_events) tenant-scoped the same way as the
            //      activity_log action just above.
            $limit = min(200, max(1, (int)($_GET['limit'] ?? 100)));
            $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
            $queued = [];

            $bare_patterns = [
                'update_pending_'          => 'Aktualizacja agenta',
                'restart_pending_'         => 'Restart agenta',
                'supplychain_pending_'     => 'Skan łańcucha dostaw',
                'linux_scan_pending_'      => 'Odświeżenie hostów Linux',
                'windows_scan_pending_'    => 'Odświeżenie hostów Windows',
                'drp_doc_generate_pending_' => 'Dokumentacja DRP',
            ];
            if (is_dir($state_dir)) {
                foreach ($bare_patterns as $prefix => $label) {
                    foreach (glob($state_dir . '/' . $prefix . '*') as $f) {
                        $tenant = basename($f);
                        if (strpos($tenant, $prefix) !== 0) continue;
                        $tenant = substr($tenant, strlen($prefix));
                        if (!tenant_allowed($identity, $tenant)) continue;
                        $queued[] = ['tenant' => $tenant, 'label' => $label, 'target' => null,
                                     'status' => 'queued', 'at' => date('c', filemtime($f))];
                    }
                }
                $id_patterns = [
                    'fw_upgrade_'             => ['Aktualizacja firmware',        '/^fw_upgrade_(.+)_(\d+)_[bn]$/'],
                    'linux_upgrade_'          => ['Aktualizacja apt',             '/^linux_upgrade_(.+)_(\d+)$/'],
                    'linux_restart_'          => ['Restart hosta Linux',         '/^linux_restart_(.+)_(\d+)$/'],
                    'win_update_'             => ['Aktualizacja Windows',         '/^win_update_(.+)_(\d+)$/'],
                    'win_restart_'            => ['Restart hosta Windows',       '/^win_restart_(.+)_(\d+)$/'],
                    'dell_check_'             => ['Sprawdzenie iDRAC',           '/^dell_check_(.+)_(\d+)$/'],
                    'vuln_remediation_'       => ['Status podatności',           '/^vuln_remediation_(.+)_[0-9a-f]{40}$/'],
                    'device_router_override_' => ['Klasyfikacja urządzenia',     '/^device_router_override_(.+)_(\d+)$/'],
                    'logs_request_'           => ['Pobranie logów',              '/^logs_request_(.+)_(\d+)_(\d+)$/'],
                    'win_manage_toggle_'      => ['Przełącznik zarządzania Windows', '/^win_manage_toggle_(.+)_[01]$/'],
                    'hv_action_'              => ['Akcja na maszynie Hyper-V',   '/^hv_action_(.+)_(\d+)_(?:start|shutdown|poweroff|restart|checkpoint)$/'],
                    'device_reboot_'          => ['Restart routera',             '/^device_reboot_(.+)_(\d+)$/'],
                    'rack_op_'                => ['Zmiana w szafie rack',        '/^rack_op_(.+)_[0-9a-f]{12}$/'],
                    'asset_op_'               => ['Zmiana w inwentarzu',         '/^asset_op_(.+)_[0-9a-f]{12}$/'],
                    'soar_decision_'          => ['Decyzja o akcji reakcji',     '/^soar_decision_(.+)_(\d+)_(?:approve|reject)$/'],
                    'soc_update_'             => ['Zmiana statusu alertu SOC',   '/^soc_update_(.+)_(\d+)_(?:ack|in_progress|closed|false_positive)$/'],
                ];
                foreach ($id_patterns as $prefix => $pat) {
                    [$label, $re] = $pat;
                    foreach (glob($state_dir . '/' . $prefix . '*.pending') as $f) {
                        $base = basename($f, '.pending');
                        if (!preg_match($re, $base, $m)) continue;
                        $tenant = $m[1];
                        if (!tenant_allowed($identity, $tenant)) continue;
                        $queued[] = ['tenant' => $tenant, 'label' => $label, 'target' => $m[2] ?? null,
                                     'status' => 'queued', 'at' => date('c', filemtime($f))];
                    }
                }
            }

            $action_event_types = [
                'update_delivered', 'restart_delivered', 'agent_restart', 'agent_updated',
                'supply_chain_scan_delivered',
                'linux_scan_delivered', 'windows_scan_delivered',
                'drp_doc_generate_delivered', 'drp_doc_generate_done', 'drp_doc_generate_failed',
                'firmware_upgrade_delivered', 'firmware_upgraded', 'firmware_upgrade_failed',
                'linux_apt_upgrade_delivered', 'linux_apt_upgraded', 'linux_apt_upgrade_failed',
                'linux_restart_delivered', 'linux_restarted',
                'windows_update_delivered', 'windows_update_installed', 'windows_update_failed',
                'windows_restart_delivered', 'windows_restarted',
                'windows_manage_toggle_delivered',
                'hyperv_vm_action_delivered', 'device_reboot_delivered', 'soar_decision_delivered', 'soc_update_delivered', 'rack_op_delivered', 'rack_op_done', 'rack_op_failed', 'asset_op_delivered', 'asset_op_done', 'asset_op_failed',
                'dell_check_delivered',
                'vuln_remediation_delivered',
                'device_router_override_delivered',
                'device_logs_delivered',
            ];
            $ph = implode(',', array_fill(0, count($action_event_types), '?'));
            action_acks_ensure($pdo);
            $sql = "SELECT id, tenant, ts, event_type, message, details FROM activity_log WHERE event_type IN ($ph)";
            $params = $action_event_types;
            if ($identity['allowed_tenants'] !== null) {
                if (empty($identity['allowed_tenants'])) {
                    $log_rows = [];
                } else {
                    $ph2 = implode(',', array_fill(0, count($identity['allowed_tenants']), '?'));
                    $sql .= " AND tenant IN ($ph2)";
                    $params = array_merge($params, $identity['allowed_tenants']);
                }
            }
            if (!isset($log_rows)) {
                $stmt = $pdo->prepare($sql . ' ORDER BY ts DESC, id DESC LIMIT ' . ($limit * 3));
                $stmt->execute($params);
                $log_rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

                // A failed command stays on the list until it is accepted or rejected, however old it is: the ones the newest-rows
                // window above no longer reaches are added here (the log is not pruned past them either, see activity_process()).
                $failed_types = action_failed_types();
                $fph = implode(',', array_fill(0, count($failed_types), '?'));
                $fsql = "SELECT id, tenant, ts, event_type, message, details FROM activity_log WHERE event_type IN ($fph)"
                      . ' AND id NOT IN (SELECT event_id FROM action_acks)';
                $fparams = $failed_types;
                if ($identity['allowed_tenants'] !== null) {
                    $fsql .= ' AND tenant IN (' . implode(',', array_fill(0, count($identity['allowed_tenants']), '?')) . ')';
                    $fparams = array_merge($fparams, $identity['allowed_tenants']);
                }
                $stmt = $pdo->prepare($fsql . ' ORDER BY ts DESC, id DESC LIMIT 300');
                $stmt->execute($fparams);
                $have = [];
                foreach ($log_rows as $lr) $have[(int)$lr['id']] = true;
                foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $lr) {
                    if (!isset($have[(int)$lr['id']])) $log_rows[] = $lr;
                }
                usort($log_rows, function ($a, $b) { return [$b['ts'], (int)$b['id']] <=> [$a['ts'], (int)$a['id']]; });
            }

            // One line per command, whose status changes (queued -> delivered -> done / failed): the delivery event and the
            // agent's completion event of the same command are folded into one row. The log rows come newest first;
            // walking them oldest first, every "*_delivered" opens a command and the first matching completion after it
            // (same client, same kind, same target when both name one) closes it. A completion with no delivery before it
            // (an agent that updated itself, say) stays a row of its own.
            $kinds = [
                'update_delivered'                 => ['Aktualizacja agenta', ['agent_updated']],
                'restart_delivered'                => ['Restart agenta', ['agent_restart']],
                'supply_chain_scan_delivered'      => ['Skan łańcucha dostaw', []],
                'linux_scan_delivered'             => ['Odświeżenie hostów Linux', []],
                'windows_scan_delivered'           => ['Odświeżenie hostów Windows', []],
                'drp_doc_generate_delivered'       => ['Dokumentacja DRP', ['drp_doc_generate_done', 'drp_doc_generate_failed']],
                'firmware_upgrade_delivered'       => ['Aktualizacja firmware routera', ['firmware_upgraded', 'firmware_upgrade_failed']],
                'linux_apt_upgrade_delivered'      => ['Aktualizacja hosta Linux', ['linux_apt_upgraded', 'linux_apt_upgrade_failed']],
                'linux_restart_delivered'          => ['Restart hosta Linux', ['linux_restarted']],
                'windows_update_delivered'         => ['Aktualizacja Windows', ['windows_update_installed', 'windows_update_failed']],
                'windows_restart_delivered'        => ['Restart hosta Windows', ['windows_restarted']],
                'windows_manage_toggle_delivered'  => ['Przełącznik zarządzania Windows', []],
                'hyperv_vm_action_delivered'       => ['Akcja na maszynie Hyper-V', []],
                'device_reboot_delivered'          => ['Restart routera', []],
                'rack_op_delivered'                => ['Zmiana w szafie rack', ['rack_op_done', 'rack_op_failed']],
                'asset_op_delivered'               => ['Zmiana w inwentarzu', ['asset_op_done', 'asset_op_failed']],
                'dell_check_delivered'             => ['Sprawdzenie iDRAC', []],
                'vuln_remediation_delivered'       => ['Status podatności', []],
                'device_router_override_delivered' => ['Klasyfikacja urządzenia', []],
                'device_logs_delivered'            => ['Pobranie logów', []],
            ];
            $completion_of = [];                       // completion event type => [delivered type, label]
            foreach ($kinds as $dt => $k) {
                foreach ($k[1] as $ct) $completion_of[$ct] = [$dt, $k[0]];
            }
            $target_of = function ($details) {
                return $details['host_id'] ?? $details['device_id'] ?? $details['server_id'] ?? null;
            };
            $delivered = [];
            foreach (array_reverse($log_rows) as $r) {
                $details = $r['details'] ? (json_decode($r['details'], true) ?: []) : [];
                $type = $r['event_type'];
                $target = $target_of($details);
                if (isset($kinds[$type])) {
                    $delivered[] = ['tenant' => $r['tenant'], 'label' => $kinds[$type][0], 'target' => $target, 'status' => 'delivered',
                                    'at' => $r['ts'], 'detail' => $r['message'], '_kind' => $type, '_open' => true];
                    continue;
                }
                $failed = substr($type, -6) === 'failed';
                $status = $failed ? 'failed' : 'done';
                $matched = false;
                if (isset($completion_of[$type])) {
                    foreach ($delivered as $n => $c) {            // the OLDEST open command of this kind this completion can belong to
                        if (!$c['_open'] || $c['tenant'] !== $r['tenant'] || $c['_kind'] !== $completion_of[$type][0]) continue;
                        if ($c['target'] !== null && $target !== null && (string)$c['target'] !== (string)$target) continue;
                        $delivered[$n]['status'] = $status;
                        $delivered[$n]['at'] = $r['ts'];
                        $delivered[$n]['detail'] = $r['message'];
                        if ($failed) $delivered[$n]['id'] = (int)$r['id'];
                        $delivered[$n]['_open'] = false;
                        $matched = true;
                        break;
                    }
                }
                if (!$matched) {
                    $delivered[] = ['tenant' => $r['tenant'], 'label' => isset($completion_of[$type]) ? $completion_of[$type][1] : $r['message'],
                                    'target' => $target, 'status' => $status, 'at' => $r['ts'], 'detail' => $r['message'], '_kind' => $type, '_open' => false]
                               + ($failed ? ['id' => (int)$r['id']] : []);
                }
            }
            $delivered = array_map(function ($c) { unset($c['_kind'], $c['_open']); return $c; }, $delivered);

            // failures already accepted/rejected leave the list; the others come first and are never cut by the limit
            $acked = [];
            $fail_ids = array_values(array_filter(array_map(function ($c) { return $c['id'] ?? null; }, $delivered)));
            if ($fail_ids) {
                $stmt = $pdo->prepare('SELECT event_id FROM action_acks WHERE event_id IN (' . implode(',', array_fill(0, count($fail_ids), '?')) . ')');
                $stmt->execute($fail_ids);
                $acked = array_flip(array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN)));
            }
            $open_failed = [];
            $rest = $queued;
            foreach ($delivered as $c) {
                if (($c['status'] ?? '') === 'failed' && isset($c['id'])) {
                    if (!isset($acked[$c['id']])) $open_failed[] = $c;
                } else {
                    $rest[] = $c;
                }
            }
            $by_time = function ($a, $b) { return strtotime($b['at']) <=> strtotime($a['at']); };
            usort($open_failed, $by_time);
            usort($rest, $by_time);
            echo json_encode(['actions' => array_merge($open_failed, array_slice($rest, 0, $limit)), 'pending_errors' => count($open_failed)]);
            break;

        case 'action_ack':
            // Accept or reject failed commands (activity_log ids). Only then do they leave the "Ostatnie działania" list.
            require_write($identity);
            $data = json_decode((string)file_get_contents('php://input'), true);
            if (!is_array($data)) $data = [];
            $ids = array_values(array_unique(array_filter(array_map('intval', (array)($data['ids'] ?? [])), function ($i) { return $i > 0; })));
            $decision = (string)($data['decision'] ?? '');
            if (!$ids || count($ids) > 300 || !in_array($decision, ['accepted', 'rejected'], true)) {
                http_response_code(400);
                echo json_encode(['error' => 'ids and decision (accepted|rejected) required']);
                break;
            }
            action_acks_ensure($pdo);
            $stmt = $pdo->prepare('SELECT id, tenant, event_type, message FROM activity_log WHERE id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')');
            $stmt->execute($ids);
            $failed_types = action_failed_types();
            $done = 0;
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $ev) {
                if (!in_array($ev['event_type'], $failed_types, true) || !tenant_allowed($identity, $ev['tenant'])) continue;
                $pdo->prepare('INSERT IGNORE INTO action_acks (event_id, tenant, decision, acked_by) VALUES (?, ?, ?, ?)')
                    ->execute([(int)$ev['id'], $ev['tenant'], $decision, $identity['username'] ?? null]);
                $pdo->prepare('INSERT INTO activity_log (tenant, event_type, message, details) VALUES (?, ?, ?, ?)')
                    ->execute([$ev['tenant'], 'action_error_' . $decision,
                               ($decision === 'accepted' ? 'Błąd przyjęty: ' : 'Błąd odrzucony: ') . mb_substr($ev['message'], 0, 400),
                               json_encode(['event_id' => (int)$ev['id'], 'by' => $identity['username'] ?? null])]);
                $done++;
            }
            echo json_encode(['ok' => true, 'acked' => $done]);
            break;

        case 'mcp_connections':
        case 'mcp_revoke':
            // The AI connector (mcp.php / oauth.php): the apps connected to Central with a person's account, and taking that back.
            // Everyone sees and revokes their own; a global admin (or the shared viewer password) everyone's.
            require_once __DIR__ . '/mcp_lib.php';
            mcp_schema($pdo, $config);
            $all = $identity['allowed_tenants'] === null && $identity['role'] === 'admin';
            if ($action === 'mcp_revoke') {
                $family = (string)($_GET['id'] ?? '');
                $st = $pdo->prepare('SELECT user_id FROM mcp_tokens WHERE family = ? LIMIT 1');
                $st->execute([$family]);
                $owner = $st->fetchColumn();
                if ($owner === false || (!$all && (int)$owner !== (int)($identity['id'] ?? -1))) {
                    http_response_code(404);
                    echo json_encode(['error' => 'not found']);
                    break;
                }
                $pdo->prepare('UPDATE mcp_tokens SET revoked = 1 WHERE family = ?')->execute([$family]);
                echo json_encode(['ok' => true]);
                break;
            }
            $sql = "SELECT t.family, t.client_id, MIN(t.created) AS since, MAX(t.last_used) AS last_used, MAX(t.exp) AS until_ts,
                           c.name AS client_name, c.redirect_uris, u.username
                    FROM mcp_tokens t LEFT JOIN mcp_clients c ON c.client_id = t.client_id LEFT JOIN users u ON u.id = t.user_id
                    WHERE t.revoked = 0 AND t.exp > ?" . ($all ? '' : ' AND t.user_id = ?') . "
                    GROUP BY t.family, t.client_id, c.name, c.redirect_uris, u.username ORDER BY last_used DESC";
            $st = $pdo->prepare($sql);
            $st->execute($all ? [time()] : [time(), (int)($identity['id'] ?? -1)]);
            $rows = [];
            foreach ($st->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $uris = json_decode((string)($r['redirect_uris'] ?? '[]'), true) ?: [];
                $rows[] = ['id' => $r['family'], 'client' => $r['client_name'] ?: null, 'host' => $uris ? parse_url((string)$uris[0], PHP_URL_HOST) : null,
                           'user' => $r['username'], 'since' => date('c', (int)$r['since']),
                           'last_used' => (int)$r['last_used'] ? date('c', (int)$r['last_used']) : null, 'until' => date('c', (int)$r['until_ts'])];
            }
            echo json_encode(['connections' => $rows, 'url' => mcp_resource_url($config), 'enabled' => ($config['mcp_enabled'] ?? true) !== false,
                              'per_user_account' => isset($identity['id']) && $identity['id'] !== null]);
            break;

        default:
            http_response_code(400);
            echo json_encode(['error' => 'unknown action']);
    }
    }
} catch (Throwable $e) {
    error_log('[mm-api] ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['error' => 'server error']);
}
