<?php
/**
 * MikroManager central — notification dispatch.
 *
 * Called from ingest.php after receiving alert_events in the snapshot envelope.
 * Matches events against configured alert_rules and dispatches to channels
 * (Telegram Bot API, generic webhook).
 *
 * No external dependencies — pure PHP with file_get_contents() HTTP client.
 */

declare(strict_types=1);


function alerts_process(PDO $pdo, string $tenant, array $events): void {
    if (empty($events)) return;

    $stmt = $pdo->prepare(
        'SELECT * FROM alert_rules
         WHERE enabled = 1
           AND (tenant = ? OR tenant IS NULL OR tenant = "")'
    );
    $stmt->execute([$tenant]);
    $rules = $stmt->fetchAll(PDO::FETCH_ASSOC);
    if (empty($rules)) return;

    foreach ($events as $event) {
        if (!is_array($event)) continue;
        $ev_type = $event['type'] ?? '';
        if ($ev_type === '') continue;
        $ev_count = (int)($event['count'] ?? 0);

        foreach ($rules as $rule) {
            if ($rule['event_type'] !== $ev_type) continue;
            if ($ev_count < (int)$rule['min_count']) continue;

            // Cooldown check — do not re-fire same rule for same tenant within window.
            // 3.94.8: a SOC alert has its own cooldown (its rule and device), not the whole rule's: with one rule
            // for "soc_alert" and a client opening an alert every few minutes, the rule stayed in cooldown and a
            // new, different alert (a failed login from the internet on a router) never reached anyone.
            // A burst is still capped: at most ALERTS_SOC_HOURLY_CAP notifications per rule and tenant an hour.
            $cooldown = (int)$rule['cooldown_sec'];
            if ($cooldown > 0) {
                $key = alerts_event_key($event);
                if ($key === null) {
                    $stmt = $pdo->prepare(
                        'SELECT COUNT(*) FROM alert_history
                         WHERE tenant = ? AND matched_rule_id = ?
                           AND triggered_at > DATE_SUB(NOW(), INTERVAL ? SECOND)'
                    );
                    $stmt->execute([$tenant, $rule['id'], $cooldown]);
                    if ((int)$stmt->fetchColumn() > 0) continue;
                } else {
                    $stmt = $pdo->prepare(
                        'SELECT COUNT(*) FROM alert_history
                         WHERE tenant = ? AND matched_rule_id = ?
                           AND triggered_at > DATE_SUB(NOW(), INTERVAL ? SECOND)
                           AND event_data LIKE ? AND event_data LIKE ?'
                    );
                    $stmt->execute([$tenant, $rule['id'], $cooldown, $key[0], $key[1]]);
                    if ((int)$stmt->fetchColumn() > 0) continue;
                    $stmt = $pdo->prepare(
                        'SELECT COUNT(*) FROM alert_history
                         WHERE tenant = ? AND matched_rule_id = ?
                           AND triggered_at > DATE_SUB(NOW(), INTERVAL 3600 SECOND)'
                    );
                    $stmt->execute([$tenant, $rule['id']]);
                    if ((int)$stmt->fetchColumn() >= ALERTS_SOC_HOURLY_CAP) continue;
                }
            }

            $channel_ids = json_decode($rule['channel_ids'] ?? '[]', true);
            if (!is_array($channel_ids)) $channel_ids = [];

            $results = [];
            foreach ($channel_ids as $cid) {
                $ch = alerts_get_channel($pdo, (int)$cid);
                if (!$ch) {
                    $results[(string)$cid] = ['ok' => false, 'error' => 'channel not found or disabled'];
                    continue;
                }
                $results[(string)$cid] = alerts_dispatch_channel($ch, $tenant, $event, $rule);
            }

            $stmt = $pdo->prepare(
                'INSERT INTO alert_history
                   (tenant, event_type, event_data, matched_rule_id, notifications_result)
                 VALUES (?, ?, ?, ?, ?)'
            );
            $stmt->execute([
                $tenant, $ev_type, json_encode($event),
                (int)$rule['id'], json_encode($results),
            ]);
        }
    }

    // Cap history size: keep 500 newest per tenant.
    $stmt = $pdo->prepare(
        'DELETE FROM alert_history
         WHERE tenant = ?
           AND id NOT IN (
             SELECT id FROM (
               SELECT id FROM alert_history WHERE tenant = ? ORDER BY triggered_at DESC LIMIT 500
             ) t
           )'
    );
    $stmt->execute([$tenant, $tenant]);
}


const ALERTS_SOC_HOURLY_CAP = 20;


/**
 * 3.94.8: what one notification is about, for its cooldown - two LIKE patterns over alert_history.event_data (the
 * event as json_encode wrote it), or null for the event types whose cooldown stays per rule. A SOC alert: its rule
 * and its device. No schema change: event_data already holds both, written by the same json_encode.
 */
function alerts_event_key(array $event): ?array {
    if (($event['type'] ?? '') !== 'soc_alert') return null;
    $like = static function (string $s): string {
        return '%' . str_replace(['\\', '%', '_'], ['\\\\', '\\%', '\\_'], $s) . '%';
    };
    return [
        $like('"rule":' . json_encode((string)($event['rule'] ?? ''))),
        $like('"device_name":' . json_encode((string)($event['device_name'] ?? ''))),
    ];
}


function alerts_get_channel(PDO $pdo, int $id): ?array {
    $stmt = $pdo->prepare('SELECT * FROM notification_channels WHERE id = ? AND enabled = 1');
    $stmt->execute([$id]);
    $row = $stmt->fetch(PDO::FETCH_ASSOC);
    return $row ?: null;
}


function alerts_dispatch_channel(array $channel, string $tenant, array $event, array $rule): array {
    $cfg = json_decode($channel['config'] ?? '{}', true);
    if (!is_array($cfg)) $cfg = [];
    $message = alerts_format_message($tenant, $event, $rule);

    switch ($channel['type']) {
        case 'telegram':
            return alerts_send_telegram(
                (string)($cfg['bot_token'] ?? ''),
                (string)($cfg['chat_id'] ?? ''),
                $message
            );
        case 'webhook':
            return alerts_send_webhook(
                (string)($cfg['url'] ?? ''),
                [
                    'tenant' => $tenant,
                    'event' => $event,
                    'rule_name' => $rule['name'] ?? null,
                    'message' => $message,
                ]
            );
        default:
            return ['ok' => false, 'error' => 'unknown channel type'];
    }
}


function alerts_format_message(string $tenant, array $event, array $rule): string {
    $type = $event['type'] ?? '?';
    $device = $event['device_name'] ?? $event['hostname'] ?? $event['device_ip'] ?? $event['ip'] ?? '?';
    $ruleName = $rule['name'] ?? '';
    $prefix = $ruleName ? "[$ruleName] " : '';
    // 3.88: an escalation group's events are soc_escalated.<route> (backend/services/escalation.py) - the same message, with the group
    $route = '';
    if (strpos($type, 'soc_escalated.') === 0) {
        $route = ' · ' . ($event['group'] ?? substr($type, 14));
        $type = 'soc_escalated';
    }

    switch ($type) {
        case 'failed_logins':
            $count = (int)($event['count'] ?? 0);
            $window_min = round((int)($event['window_sec'] ?? 900) / 60);
            $sources = is_array($event['sources'] ?? null)
                ? implode(', ', array_slice($event['sources'], 0, 5))
                : '';
            $users = is_array($event['users'] ?? null)
                ? implode(', ', array_slice($event['users'], 0, 5))
                : '';
            $msg = "🚨 {$prefix}MikroManager alert\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}\n"
                 . "Nieudane próby logowania: {$count} (ostatnie {$window_min} min)";
            if ($sources !== '') $msg .= "\nŹródła IP: {$sources}";
            if ($users !== '') $msg .= "\nUżytkownicy: {$users}";
            return $msg;
        case 'device_rebooted':
            $log_time = $event['log_time'] ?? '';
            $log_msg = $event['log_message'] ?? '';
            $msg = "🔄 {$prefix}Urządzenie zostało zrestartowane\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}";
            if ($log_time !== '') $msg .= "\nCzas (wg logu urządzenia): {$log_time}";
            if ($log_msg !== '') $msg .= "\nWpis w logu: {$log_msg}";
            return $msg;
        case 'wan_down':
            $iface = $event['iface'] ?? '?';
            return "🔴 {$prefix}Łącze WAN przestało działać\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device} ({$iface})";
        case 'wan_up':
            $iface = $event['iface'] ?? '?';
            return "✅ {$prefix}Łącze WAN ponownie działa\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device} ({$iface})";
        case 'tunnel_down':
        case 'tunnel_up':
        case 'tunnel_stalled':
        case 'tunnel_flowing':
            $head = ['tunnel_down' => '🔴 %sTunel VPN nie działa', 'tunnel_up' => '✅ %sTunel VPN ponownie działa',
                     'tunnel_stalled' => '🟠 %sTunel VPN jest zestawiony, ale ruch nie przechodzi', 'tunnel_flowing' => '✅ %sRuch w tunelu VPN znowu przechodzi'][$type];
            $why = ['no_reply' => 'wysyłamy, nic nie wraca - sprawdź drugą stronę (zapora, trasa powrotna)',
                    'no_outgoing' => 'odbieramy, nic nie wychodzi - sprawdź NAT i trasy na naszym routerze',
                    'idle' => 'liczniki pakietów stoją', 'phase1' => 'brak połączenia z drugą stroną (faza 1)',
                    'phase2' => 'faza 1 działa, faza 2 nie jest zestawiona'][$event['problem'] ?? ''] ?? '';
            $msg = str_replace('%s', $prefix, $head) . "\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}\n"
                 . 'Tunel: ' . ($event['tunnel_name'] ?? '?') . ' (' . ($event['tunnel_type'] ?? '?') . ')';
            if (!empty($event['remote'])) $msg .= "\nDruga strona: {$event['remote']}";
            if ($why !== '') $msg .= "\nPrzyczyna: {$why}";
            return $msg;
        case 'wan_ip_changed':
            $iface = $event['iface'] ?? '?';
            $old_ip = $event['old_ip'] ?? '?';
            $new_ip = $event['new_ip'] ?? '?';
            return "🌐 {$prefix}Zmiana adresu WAN\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device} ({$iface})\n"
                 . "Stary adres: {$old_ip}\n"
                 . "Nowy adres: {$new_ip}";
        case 'vuln_overdue':
            $count = (int)($event['count'] ?? 0);
            $items = is_array($event['items'] ?? null) ? $event['items'] : [];
            $msg = "⏰ {$prefix}Podatności po terminie SLA\n"
                 . "Tenant: {$tenant}\n"
                 . "Liczba przeterminowanych: {$count}";
            foreach (array_slice($items, 0, 5) as $it) {
                $cve = $it['cve_id'] ?? '?';
                $prod = trim(($it['product'] ?? '?') . ' ' . ($it['version'] ?? ''));
                $sev = $it['severity'] ?? '?';
                $days = $it['days_overdue'] ?? '?';
                $msg .= "\n- {$cve} ({$sev}) {$prod} — {$days} dni po terminie";
            }
            return $msg;
        case 'comm_lost':
            $lv = ['critical' => 'KRYTYCZNY', 'important' => 'ważny', 'normal' => 'zwykły'][$event['criticality'] ?? 'normal'] ?? '';
            $state = ['silent' => 'nie przysyła danych', 'degraded' => 'część źródeł milczy', 'stale' => 'dane nieaktualne (błąd odczytu)'][$event['state'] ?? ''] ?? ($event['state'] ?? '?');
            return "📡 {$prefix}Utrata komunikacji z zasobem ({$lv})
"
                 . "Tenant: {$tenant}
"
                 . "Zasób: " . ($event['device_name'] ?? $event['hostname'] ?? $event['ip'] ?? '?') . "
"
                 . "Stan: {$state}
"
                 . "Brakujące źródła: " . implode(', ', array_map('strval', (array)($event['missing'] ?? [])));
        case 'comm_restored':
            $sec = (int)($event['duration_sec'] ?? 0);
            $dur = $sec >= 3600 ? (intdiv($sec, 3600) . ' h ' . intdiv($sec % 3600, 60) . ' min') : (intdiv($sec, 60) . ' min');
            return "✅ {$prefix}Komunikacja przywrócona
"
                 . "Tenant: {$tenant}
"
                 . "Zasób: " . ($event['device_name'] ?? $event['hostname'] ?? $event['ip'] ?? '?') . "
"
                 . "Przerwa trwała: {$dur}";
        case 'vuln_review_due':
            $items = is_array($event['items'] ?? null) ? $event['items'] : [];
            $msg = "📋 {$prefix}Zaakceptowane ryzyko do przeglądu (KEV, CVSS ≥ 9)
"
                 . "Tenant: {$tenant}
"
                 . "Pozycji: " . (int)($event['count'] ?? 0);
            foreach (array_slice($items, 0, 5) as $it) {
                $cve = $it['cve_id'] ?? '?';
                $prod = trim(($it['product'] ?? '?') . ' ' . ($it['version'] ?? ''));
                $days = $it['days_left'];
                $when = $days === null ? 'bez daty przeglądu' : ($days < 0 ? ('termin minął ' . abs((int)$days) . ' dni temu') : ('za ' . (int)ceil($days) . ' dni'));
                $msg .= "
- {$cve} {$prod} — {$when}";
            }
            return $msg;
        case 'idrac_health_degraded':
            $server = $event['server_name'] ?? '?';
            $previous = $event['previous'] ?? '?';
            $current = $event['current'] ?? '?';
            return "🩺 {$prefix}Pogorszenie stanu serwera (iDRAC/BMC)\n"
                 . "Tenant: {$tenant}\n"
                 . "Serwer: {$server}\n"
                 . "Poprzedni stan: {$previous}\n"
                 . "Obecny stan: {$current}";
        case 'idrac_unreachable':
            $server = $event['server_name'] ?? '?';
            $err = $event['error'] ?? '';
            $msg = "🔴 {$prefix}Serwer niedostępny (iDRAC/BMC)\n"
                 . "Tenant: {$tenant}\n"
                 . "Serwer: {$server}\n"
                 . "Nie udało się pobrać danych z BMC.";
            if ($err !== '') $msg .= "\nBłąd: {$err}";
            return $msg;
        case 'idrac_reachable':
            $server = $event['server_name'] ?? '?';
            return "✅ {$prefix}Serwer ponownie dostępny (iDRAC/BMC)\n"
                 . "Tenant: {$tenant}\n"
                 . "Serwer: {$server}";
        case 'agent_offline':
            $age_min = round((int)($event['age_sec'] ?? 0) / 60);
            return "🔌 {$prefix}Agent przestał wysyłać dane\n"
                 . "Tenant: {$tenant}\n"
                 . "Brak danych od: ok. {$age_min} min";
        case 'agent_online':
            return "✅ {$prefix}Agent ponownie wysyła dane\n"
                 . "Tenant: {$tenant}";
        case 'prtg_sensor_down':
            $sensor = $event['sensor_name'] ?? '?';
            $status_name = $event['status_name'] ?? '?';
            $msg = "🔴 {$prefix}PRTG: sensor przestał działać poprawnie\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}\n"
                 . "Sensor: {$sensor}\n"
                 . "Status: {$status_name}";
            if (!empty($event['message'])) $msg .= "\nWiadomość: {$event['message']}";
            return $msg;
        case 'prtg_sensor_up':
            $sensor = $event['sensor_name'] ?? '?';
            return "✅ {$prefix}PRTG: sensor ponownie działa poprawnie\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}\n"
                 . "Sensor: {$sensor}";
        case 'checkmk_service_problem':
            $desc = $event['description'] ?? '?';
            $status_name = $event['state_name'] ?? '?';
            $msg = "🔴 {$prefix}Check_MK: usługa zgłasza problem\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}\n"
                 . "Usługa: {$desc}\n"
                 . "Stan: {$status_name}";
            if (!empty($event['plugin_output'])) $msg .= "\nSzczegóły: {$event['plugin_output']}";
            return $msg;
        case 'checkmk_service_ok':
            $desc = $event['description'] ?? '?';
            return "✅ {$prefix}Check_MK: usługa wróciła do stanu OK\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}\n"
                 . "Usługa: {$desc}";
        case 'checkmk_host_down':
            $status_name = $event['state_name'] ?? '?';
            return "🔴 {$prefix}Check_MK: host niedostępny\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}\n"
                 . "Stan: {$status_name}";
        case 'checkmk_host_up':
            return "✅ {$prefix}Check_MK: host ponownie dostępny\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}";
        case 'hostmon_host_down':
            return "🔴 {$prefix}Monitoring hostów: host przestał odpowiadać\n"
                 . "Tenant: {$tenant}\n"
                 . "Host: {$device}";
        case 'hostmon_host_up':
            $dur = (int)($event['duration_sec'] ?? 0);
            $msg = "✅ {$prefix}Monitoring hostów: host odpowiada ponownie\n"
                 . "Tenant: {$tenant}\n"
                 . "Host: {$device}";
            if ($dur > 0) $msg .= "\nPrzerwa trwała: " . ($dur >= 60 ? floor($dur / 60) . ' min ' . ($dur % 60) . ' s' : $dur . ' s');
            return $msg;
        case 'host_service_down':
            $svc = $event['service'] ?? '?';
            $st_names = ['running' => 'działa', 'stopped' => 'zatrzymana', 'failed' => 'błąd', 'other' => 'w trakcie zmiany', 'not_found' => 'nie znaleziono'];
            $state = $st_names[$event['state'] ?? ''] ?? ($event['state'] ?? '?');
            $expected = (($event['expected'] ?? 'running') === 'stopped') ? 'zatrzymana' : 'działa';
            return "🔴 {$prefix}Usługa niezgodna z oczekiwanym stanem\n"
                 . "Tenant: {$tenant}\n"
                 . "Host: {$device}\n"
                 . "Usługa: {$svc}\n"
                 . "Oczekiwano: {$expected}\n"
                 . "Stan: {$state}";
        case 'host_service_up':
            $svc = $event['service'] ?? '?';
            $dur = (int)($event['duration_sec'] ?? 0);
            $msg = "✅ {$prefix}Usługa wróciła do oczekiwanego stanu\n"
                 . "Tenant: {$tenant}\n"
                 . "Host: {$device}\n"
                 . "Usługa: {$svc}";
            if ($dur > 0) $msg .= "\nCzas niezgodności: " . ($dur >= 60 ? floor($dur / 60) . ' min ' . ($dur % 60) . ' s' : $dur . ' s');
            return $msg;
        case 'wazuh_alert':
            $level = $event['rule_level'] ?? '?';
            $desc = $event['rule_description'] ?? '?';
            $icon = (is_numeric($level) && (int)$level >= 12) ? '🔴' : '🟠';
            return "{$icon} {$prefix}Wazuh: nowy alert (poziom {$level})\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}\n"
                 . "Reguła: {$desc}";
        case 'device_log_critical':
            $severity = $event['severity'] ?? '?';
            $topics = $event['topics'] ?? '';
            $log_msg = $event['message'] ?? '';
            $log_time = $event['log_time'] ?? '';
            $icon = $severity === 'critical' ? '🔴' : '🟠';
            $msg = "{$icon} {$prefix}Wpis {$severity} w logu urządzenia\n"
                 . "Tenant: {$tenant}\n"
                 . "Urządzenie: {$device}";
            if ($log_time !== '') $msg .= "\nCzas (wg logu urządzenia): {$log_time}";
            if ($topics !== '') $msg .= "\nTopics: {$topics}";
            if ($log_msg !== '') $msg .= "\nWpis: {$log_msg}";
            return $msg;
        case 'hyperv_vm_down':
            return "🔴 {$prefix}Hyper-V: maszyna wirtualna przestała działać\n"
                 . "Tenant: {$tenant}\n"
                 . "Maszyna: {$device}\n"
                 . "Stan: " . ($event['from_state'] ?? '?') . " → " . ($event['to_state'] ?? '?');
        case 'hyperv_vm_up':
            return "✅ {$prefix}Hyper-V: maszyna wirtualna znowu działa\n"
                 . "Tenant: {$tenant}\n"
                 . "Maszyna: {$device}";
        case 'hyperv_host_down':
            $msg = "🔴 {$prefix}Hyper-V: host nie odpowiada\n"
                 . "Tenant: {$tenant}\n"
                 . "Host: {$device}";
            if (($event['detail'] ?? '') !== '') $msg .= "\nBłąd: " . $event['detail'];
            return $msg;
        case 'hyperv_host_up':
            return "✅ {$prefix}Hyper-V: host odpowiada ponownie\n"
                 . "Tenant: {$tenant}\n"
                 . "Host: {$device}";
        case 'hyperv_vm_no_heartbeat':
            return "🔴 {$prefix}Hyper-V: działająca maszyna nie odpowiada (brak heartbeat)\n"
                 . "Tenant: {$tenant}\n"
                 . "Maszyna: {$device}";
        case 'hyperv_snapshot_old':
            return "🟠 {$prefix}Hyper-V: stary checkpoint maszyny wirtualnej\n"
                 . "Tenant: {$tenant}\n"
                 . "Maszyna: {$device}\n"
                 . "Szczegóły: " . ($event['detail'] ?? '');
        case 'hyperv_replication_problem':
            return "🟠 {$prefix}Hyper-V: problem z replikacją maszyny\n"
                 . "Tenant: {$tenant}\n"
                 . "Maszyna: {$device}\n"
                 . "Szczegóły: " . ($event['detail'] ?? '');
        case 'hyperv_host_pressure':
            return "🟠 {$prefix}Hyper-V: host jest przeciążony lub kończy mu się miejsce\n"
                 . "Tenant: {$tenant}\n"
                 . "Host: {$device}\n"
                 . "Szczegóły: " . ($event['detail'] ?? '');
        case 'asset_down':
            $msg = "🔴 {$prefix}Urządzenie nie odpowiada
"
                 . "Tenant: {$tenant}
"
                 . "Urządzenie: {$device}";
            if (is_array($event['affected'] ?? null) && !empty($event['affected'])) {
                $msg .= "
Za nim nieosiągalne: " . implode(', ', array_slice($event['affected'], 0, 8));
            }
            if (($event['detail'] ?? '') !== '') $msg .= "
Szczegóły: " . $event['detail'];
            return $msg;
        case 'asset_up':
            $dur = (int)($event['duration_sec'] ?? 0);
            $msg = "✅ {$prefix}Urządzenie odpowiada ponownie
"
                 . "Tenant: {$tenant}
"
                 . "Urządzenie: {$device}";
            if ($dur > 0) $msg .= "
Przerwa trwała: " . ($dur >= 60 ? floor($dur / 60) . ' min ' . ($dur % 60) . ' s' : $dur . ' s');
            return $msg;
        case 'bizservice_problem':
            $down = (($event['state'] ?? '') === 'down');
            $msg = ($down ? "🔴 {$prefix}Usługa biznesowa nie działa
" : "🟠 {$prefix}Usługa biznesowa działa z ograniczeniami
")
                 . "Tenant: {$tenant}
"
                 . "Usługa: {$device}";
            if (is_array($event['affected'] ?? null) && !empty($event['affected'])) {
                $msg .= "
Brakuje: " . implode(', ', array_slice($event['affected'], 0, 8));
            }
            return $msg;
        case 'bizservice_ok':
            $dur = (int)($event['duration_sec'] ?? 0);
            $msg = "✅ {$prefix}Usługa biznesowa działa ponownie
"
                 . "Tenant: {$tenant}
"
                 . "Usługa: {$device}";
            if ($dur > 0) $msg .= "
Problem trwał: " . ($dur >= 60 ? floor($dur / 60) . ' min' : $dur . ' s');
            return $msg;
        case 'soc_alert':
            $sev = $event['severity'] ?? '?';
            $icon = ($sev === 'critical' || $sev === 'high') ? '🔴' : '🟠';
            $msg = "{$icon} {$prefix}Nowy alert SOC ({$sev})
"
                 . "Tenant: {$tenant}
"
                 . "Urządzenie: {$device}
"
                 . "Alert: " . ($event['title'] ?? '?');
            if (($event['message'] ?? '') !== '') $msg .= "
" . $event['message'];
            return $msg;
        case 'soc_escalated':
            $min = (int)($event['minutes'] ?? 0);
            return "⏫ {$prefix}Alert SOC bez reakcji od {$min} min (poziom eskalacji " . (int)($event['count'] ?? 0) . "{$route})
"
                 . "Tenant: {$tenant}
"
                 . "Urządzenie: {$device}
"
                 . "Alert: " . ($event['title'] ?? '?') . " (" . ($event['severity'] ?? '?') . ")";
        default:
            return "⚠️ {$prefix}[{$tenant}] Alert {$type} na {$device}";
    }
}


function alerts_http_post(string $url, string $body, string $content_type, int $timeout = 10): array {
    $ctx = stream_context_create([
        'http' => [
            'method'        => 'POST',
            'header'        => "Content-Type: {$content_type}\r\nContent-Length: " . strlen($body) . "\r\n",
            'content'       => $body,
            'timeout'       => $timeout,
            'ignore_errors' => true,
        ],
    ]);
    $resp = @file_get_contents($url, false, $ctx);
    $status = 0;
    if (isset($http_response_header[0])
        && preg_match('#HTTP/\S+\s+(\d+)#', $http_response_header[0], $mm)) {
        $status = (int)$mm[1];
    }
    if ($resp === false) {
        return ['ok' => false, 'error' => 'HTTP connection failed'];
    }
    if ($status < 200 || $status >= 300) {
        return ['ok' => false, 'status' => $status, 'error' => substr((string)$resp, 0, 200)];
    }
    return ['ok' => true, 'status' => $status];
}


function alerts_send_telegram(string $bot_token, string $chat_id, string $text): array {
    if ($bot_token === '' || $chat_id === '') {
        return ['ok' => false, 'error' => 'missing bot_token or chat_id'];
    }
    $url = "https://api.telegram.org/bot{$bot_token}/sendMessage";
    $body = http_build_query([
        'chat_id' => $chat_id,
        'text'    => $text,
        'disable_web_page_preview' => 'true',
    ]);
    return alerts_http_post($url, $body, 'application/x-www-form-urlencoded');
}


function alerts_send_webhook(string $url, array $data): array {
    if ($url === '') return ['ok' => false, 'error' => 'missing url'];
    return alerts_http_post($url, json_encode($data), 'application/json');
}


// ── Edge device availability (v1.5) ────────────────────────────────────────

/**
 * Check reachability of a single IP.
 * If $port is provided, does a TCP connect on that port (works around ICMP
 * being blocked/exec disabled). Otherwise runs system ping with a short timeout.
 * Falls back automatically: if ICMP unavailable, tries TCP on port 80.
 *
 * Returns ['ok'=>bool, 'method'=>string, 'detail'=>string] — the method/
 * detail are shown to the operator (edge_device_check_now, last_check_detail
 * column) so "offline" is never a silent, unexplainable verdict. Most PHP
 * shared hosting (this one included, as far as we've confirmed) has exec()
 * disabled — previously the UI just labeled that case "ICMP" with no
 * indication it had silently fallen back to a TCP:80 probe instead, which
 * looks identical to "the address doesn't respond to ping" even when real
 * ICMP was never attempted at all.
 */
function edge_check_ip(string $ip, ?int $port = null, int $timeout = 3): array {
    if ($port !== null && $port > 0) {
        return edge_tcp_check($ip, $port, $timeout);
    }
    // Try ICMP first
    if (function_exists('exec')) {
        $safe = escapeshellarg($ip);
        // Capture stderr too (2>&1, not 2>/dev/null) — needed to tell a real
        // "no reply" from ping itself being unable to run at all (see below).
        $cmd = stripos(PHP_OS, 'WIN') === 0
            ? "ping -n 1 -w " . ($timeout * 1000) . " $safe 2>&1"
            : "ping -c 1 -W $timeout $safe 2>&1";
        $out = []; $code = 1;
        @exec($cmd, $out, $code);
        if ($code === 0) {
            return ['ok' => true, 'method' => 'icmp', 'detail' => 'ping OK'];
        }
        // If exec worked but ping failed, honor the result — don't fallback
        // (avoid false positives just because port 80 responds while ICMP is down)
        //
        // EXCEPT: some shared-hosting environments allow exec() itself but
        // deny the `ping` binary the raw socket it needs (no CAP_NET_RAW /
        // lost setuid bit) — every single invocation then fails identically
        // regardless of target, which is a different situation from "this
        // one host didn't reply". iputils' own exit code convention already
        // distinguishes this: 1 = no reply received, 2 = ping couldn't even
        // run (bad args, or exactly this permission case). Confirmed live:
        // every ICMP-configured edge device on this account failed with
        // exit code 2, while the one device configured with a TCP port
        // checked fine — pointing at the environment, not the targets.
        $out_text = trim(implode("\n", $out));
        $no_raw_socket = $code === 2 && (
            stripos($out_text, 'socket') !== false ||
            stripos($out_text, 'permitted') !== false ||
            stripos($out_text, 'denied') !== false
        );
        if ($no_raw_socket) {
            return [
                'ok' => false,
                'method' => 'icmp_unavailable',
                'detail' => "ping niedostepny na tym serwerze (brak uprawnien do gniazd ICMP) - "
                    . "skonfiguruj port TCP dla tego urzadzenia (np. 8291/443/80), aby uzyskac "
                    . "rzeczywisty test dostepnosci. Szczegoly: exit {$code}: {$out_text}",
            ];
        }
        return ['ok' => false, 'method' => 'icmp', 'detail' => "ping failed (exit code {$code})"];
    }
    // exec() disabled on this server → real ICMP is not possible at all;
    // best-effort TCP fallback to 80 instead. Flagged as 'tcp_fallback' (not
    // 'icmp') specifically so the operator can tell the difference between
    // "this address doesn't answer ping" and "this server can't even try".
    $r = edge_tcp_check($ip, 80, $timeout);
    $r['method'] = 'tcp_fallback';
    $r['detail'] = "exec() unavailable on this server, no real ICMP possible — tried TCP 80 instead: {$r['detail']}";
    return $r;
}


function edge_tcp_check(string $ip, int $port, int $timeout = 3): array {
    $err_no = 0; $err_str = '';
    $sock = @fsockopen($ip, $port, $err_no, $err_str, $timeout);
    if ($sock) {
        @fclose($sock);
        return ['ok' => true, 'method' => 'tcp', 'detail' => "TCP {$ip}:{$port} connected"];
    }
    // errno 111/10061 = connection actively refused (host IS reachable, that
    // port is just closed) vs. a timeout/other error (host may be firewalled
    // or genuinely down, or blocking silently) — worth telling apart.
    $reason = $err_no !== 0 ? "{$err_str} (errno {$err_no})" : 'timed out';
    return ['ok' => false, 'method' => 'tcp', 'detail' => "TCP {$ip}:{$port} failed: {$reason}"];
}


/**
 * Check every enabled edge device whose last_check is older than its
 * interval_sec. Records state changes to edge_events and dispatches
 * notifications to configured channels.
 *
 * Runs at most for $max_seconds to avoid blocking the caller (ingest.php).
 * Remaining devices will be checked on the next tick.
 */
function edge_check_due(PDO $pdo, array $config, int $max_seconds = 8): int {
    $stmt = $pdo->query(
        "SELECT * FROM edge_devices
         WHERE enabled = 1
           AND (last_check IS NULL
                OR TIMESTAMPDIFF(SECOND, last_check, NOW()) >= interval_sec)
         ORDER BY last_check IS NULL DESC, last_check ASC
         LIMIT 40"
    );
    $devices = $stmt->fetchAll(PDO::FETCH_ASSOC);
    $started = microtime(true);
    $checked = 0;

    foreach ($devices as $d) {
        if ((microtime(true) - $started) > $max_seconds) break;
        try {
            edge_check_one($pdo, $config, $d);
        } catch (Throwable $e) {
            // One device's check failing (network hiccup, or — as happened
            // in practice — a schema drift like a column added in code but
            // never migrated on the live DB) must never abort the whole
            // batch: every other due device still needs checking this
            // cycle, not silently skipped because device #1 threw.
            error_log('[mm-edge-check] device ' . ($d['id'] ?? '?') . ': ' . $e->getMessage());
        }
        $checked++;
    }
    return $checked;
}


/**
 * Detect a tenant's agent going silent (no snapshot for longer than
 * agent_offline_threshold_sec) and fire agent_offline/agent_online through
 * the SAME alerts_process()/alert_rules pipeline as every other event type
 * (event_type is a free-text VARCHAR — no schema change needed there).
 *
 * Same "opportunistic tick" trick as edge_check_due() (shared hosting has
 * no real cron): called from every incoming ingest.php request. Debounced
 * by a small JSON state file (one blob, {tenant: 'online'|'offline'}) —
 * NOT a new DB column, since a tenant flipping state is rare compared to
 * every other per-request check in this file, and a file avoids a manual
 * ALTER TABLE step on deploy.
 *
 * Deliberately distinct threshold from the display-only
 * offline_threshold_sec (300s, used by the `tenants` API action for the
 * passive online/offline badge) — that one is tuned for "looks stale right
 * now" in a UI list, far too tight for an actual alert given the agent's
 * own ~2 min heartbeat interval would make it flap on any transient delay.
 */
function tenant_stale_check_due(PDO $pdo, array $config): void {
    $threshold = (int)($config['agent_offline_threshold_sec'] ?? 1200);
    $stmt = $pdo->query(
        'SELECT id, TIMESTAMPDIFF(SECOND, last_seen, NOW()) AS age_sec FROM tenants WHERE last_seen IS NOT NULL'
    );
    $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

    $state_dir = $config['state_dir'] ?? __DIR__ . '/state';
    if (!is_dir($state_dir)) @mkdir($state_dir, 0700, true);
    $state_path = $state_dir . '/tenant_stale_state.json';
    $state = [];
    if (file_exists($state_path)) {
        $decoded = json_decode((string)@file_get_contents($state_path), true);
        if (is_array($decoded)) $state = $decoded;
    }
    $changed = false;

    foreach ($rows as $r) {
        $tenant = (string)$r['id'];
        if ($r['age_sec'] === null) continue;
        $age = (int)$r['age_sec'];
        $current = $age >= $threshold ? 'offline' : 'online';
        $prev = $state[$tenant] ?? null;

        // Only fire on an actual transition, and only once we have a prior
        // observed state — a tenant seen for the very first time (no prior
        // state yet) must never immediately fire "back online" noise.
        if ($prev !== null && $prev !== $current) {
            $event = $current === 'offline'
                ? ['type' => 'agent_offline', 'device_name' => $tenant, 'age_sec' => $age,
                   'count' => 1, 'detected_at' => date('c')]
                : ['type' => 'agent_online', 'device_name' => $tenant,
                   'count' => 1, 'detected_at' => date('c')];
            try {
                alerts_process($pdo, $tenant, [$event]);
            } catch (Throwable $e) {
                error_log('[mm-tenant-stale] alerts_process for ' . $tenant . ': ' . $e->getMessage());
            }
        }
        if ($prev !== $current) {
            $state[$tenant] = $current;
            $changed = true;
        }
    }

    if ($changed) {
        @file_put_contents($state_path, json_encode($state), LOCK_EX);
    }
}


/**
 * OVH's own active probe — thin wrapper around edge_apply_check_result()
 * below. Used by edge_check_due()/edge_device_check_now (the existing
 * "check from OVH's own network" path). Kept exactly as before so nothing
 * here regresses for tenants whose agent doesn't yet self-report (see
 * edge_ingest_check_result() further down) — this stays a real, independent
 * fallback, not replaced.
 */
function edge_check_one(PDO $pdo, array $config, array $d): array {
    $ip = (string)$d['ip'];
    $port = $d['check_port'] !== null ? (int)$d['check_port'] : null;
    $check = edge_check_ip($ip, $port);
    return edge_apply_check_result($pdo, $config, $d, $check['ok'], $check['method'], $check['detail']);
}


/**
 * Debounce + state-change + edge_events + notification dispatch — the
 * actual state machine, fed by THREE independent sources of a check
 * result: OVH's own active probe (edge_check_one()), an agent's
 * self-reported result for its own tenant (edge_ingest_check_result()),
 * and a cross-tenant verification's resolution (edge_resolve_verification(),
 * via $force=true). Same result shape/behavior either way — the state
 * machine has no idea (and doesn't need to know) which source produced
 * $ok/$method/$detail.
 *
 * A device newly going offline is NOT alerted on the spot — see the
 * verify_pending gate and edge_start_verification() call below — unless
 * $force is set (that IS the delayed, cross-tenant-confirmed decision) or
 * no other tenant was available to ask. A symmetric guard protects the
 * OPPOSITE, quieter direction: a device's own agent checking its OWN WAN
 * address is prone to NAT hairpin false positives (many routers happily
 * answer a ping/TCP-connect aimed at their own public IP from inside their
 * own LAN, even though a genuinely external client gets nothing) —
 * confirmed live: an edge device showed "online" indefinitely, from
 * exactly this, while OVH's own probe couldn't even test it (no raw ICMP
 * socket) and a real external ping timed out 100%. That guard fires
 * whenever a $self_reported "ok" report would erase EXISTING doubt
 * (another source's accumulated fails, or an already non-online status) —
 * not merely when it happens to flip the status — because a hairpin-biased
 * self-check succeeding every ~2 minutes would otherwise keep resetting
 * OVH's own, much slower (~15 min) probe before it ever reached the 2
 * consecutive fails needed to even start a down-verification.
 */
function edge_apply_check_result(PDO $pdo, array $config, array $d, bool $ok, string $method, string $detail, bool $force = false, bool $self_reported = false): array {
    $prev = $d['last_status'];
    $consecutive = (int)$d['consecutive_fails'];
    $now = date('Y-m-d H:i:s');

    // A cross-tenant verification is already in flight for this device
    // (edge_start_verification() below started it on a previous call).
    // 'down' direction (suspected offline): a fresh success resolves it
    // immediately as a false positive, no need to wait for the asked
    // verifier(s) too — unchanged from before. 'up' direction (a
    // self-check optimistically claimed online): deliberately NEVER
    // resolved by a repeat report through this same path, trusted or not —
    // that source is exactly what's being doubted, so it carries no new
    // information either way. Only the actual verifier's answer
    // (edge_ingest_verify_result()) or a timeout (edge_verify_timeout_sweep())
    // can settle it, both calling back in here with $force=true — that is
    // the one case allowed to skip this gate (it IS the resolution).
    if (!empty($d['verify_pending']) && !$force) {
        if (($d['verify_direction'] ?? 'down') === 'up') {
            $pdo->prepare('UPDATE edge_devices SET last_check = ?, last_check_detail = ? WHERE id = ?')
                ->execute([$now, $detail, $d['id']]);
            return ['ok' => $ok, 'state_changed' => false, 'new_status' => $prev, 'method' => $method, 'detail' => $detail, 'pending_verification' => true];
        }
        if ($ok) {
            $pdo->prepare('UPDATE edge_devices SET verify_pending = 0, consecutive_fails = 0, last_check = ?, last_check_detail = ? WHERE id = ?')
                ->execute([$now, $detail, $d['id']]);
            $pdo->prepare("UPDATE edge_verifications SET resolved_at = NOW(), resolution = 'false_positive' WHERE edge_id = ? AND resolved_at IS NULL")
                ->execute([$d['id']]);
            return ['ok' => true, 'state_changed' => false, 'new_status' => $prev, 'method' => $method, 'detail' => $detail];
        }
        $pdo->prepare('UPDATE edge_devices SET consecutive_fails = ?, last_check = ?, last_check_detail = ? WHERE id = ?')
            ->execute([$consecutive + 1, $now, $detail, $d['id']]);
        return ['ok' => false, 'state_changed' => false, 'new_status' => $prev, 'method' => $method, 'detail' => $detail, 'pending_verification' => true];
    }

    $cross_verify_count = (int)($config['edge_cross_verify_count'] ?? 2);

    // Guard against the OPPOSITE, quieter failure mode from the down-side
    // guard further below: see this function's own docstring for the
    // NAT-hairpin reasoning. Two independent reasons trigger it:
    //   1. $consecutive > 0 || $prev !== 'online' — some OTHER source has
    //      already recorded doubt this self-report would erase. Checked
    //      BEFORE the debounce computation (which unconditionally zeroes
    //      $consecutive a few lines below) rather than only on an actual
    //      state CHANGE, for the same reason as #2 below.
    //   2. $d['check_port'] === null — OVH's own probe can NEVER
    //      corroborate this device AT ALL (no raw ICMP socket on this
    //      hosting - see edge_check_ip()'s icmp_unavailable branch), so
    //      reason #1 above can never accumulate here: OVH's active probe
    //      also can't even run on its own schedule once a self-check is
    //      active, because BOTH sources share the same last_check column
    //      that edge_check_due()'s "is it due" query reads - a self-check
    //      every ~2 min keeps that timestamp too fresh for OVH's ~15 min
    //      interval to ever look due. This is exactly what let a real,
    //      confirmed-externally-unreachable device sit shown as "online"
    //      indefinitely even after guard #1 shipped. Throttled by
    //      last_up_verify_at so an ICMP-only device gets a fresh
    //      cross-tenant spot-check about once per interval_sec, not on
    //      every single heartbeat.
    // A steady-state healthy, check_port-configured device (consecutive
    // already 0, already 'online', check_port set) has nothing to protect
    // and passes straight through below, same as always — no extra
    // verification churn for the common case. OVH's own probe isn't
    // behind the tenant's NAT, so it has no hairpin bias and is never
    // gated here ($self_reported is only ever true from
    // edge_ingest_check_result()).
    $needs_verify = $consecutive > 0 || $prev !== 'online';
    if (!$needs_verify && $d['check_port'] === null) {
        $last_verified = $d['last_up_verify_at'] ?? null;
        $interval_sec = max(60, (int)($d['interval_sec'] ?? 900));
        $needs_verify = !$last_verified || (time() - strtotime($last_verified)) >= $interval_sec;
    }
    if (!$force && $self_reported && $ok && $needs_verify && $cross_verify_count > 0) {
        if (edge_start_verification($pdo, $config, $d, 'up')) {
            $pdo->prepare('UPDATE edge_devices SET last_check = ?, last_check_detail = ? WHERE id = ?')
                ->execute([$now, $detail, $d['id']]);
            return ['ok' => true, 'state_changed' => false, 'new_status' => $prev, 'method' => $method, 'detail' => $detail, 'pending_verification' => true];
        }
        // No other tenant available to ask — fall through and trust the
        // self-check as before (pre-existing behavior for a lone-tenant
        // deployment; still far better than never clearing a suspected
        // outage at all).
    }

    // State-change rule: transition to offline only after 2 consecutive fails
    // (avoids flapping on a single dropped packet). A trusted source's
    // (OVH's own probe, or a resolved cross-tenant verification) online
    // transition is immediate — a $self_reported one with reason for doubt
    // was already gated above.
    if ($force) {
        // The debounce/trust decision was already made by whoever resolved
        // the cross-tenant verification — this call IS that resolution,
        // not a new report, so it always pushes the direction through
        // ($ok tells us which way: true for a confirmed-online resolution,
        // false for confirmed-offline/timeout).
        $effective = $ok ? 'online' : 'offline';
        $consecutive = $ok ? 0 : max($consecutive, 2);
    } elseif ($ok) {
        $consecutive = 0;
        $effective = 'online';
    } else {
        $consecutive++;
        $effective = $consecutive >= 2 ? 'offline' : $prev;  // stay in prev if just 1 fail
        if ($prev === 'unknown') $effective = 'offline';     // no debounce on first ever check
    }

    $state_changed = ($prev !== $effective);

    // About to declare this device offline for the very first time — before
    // alerting, try to get 1-2 OTHER tenants' agents to independently
    // confirm the address is actually unreachable first. This is exactly
    // the scenario that produced false "WAN down" alerts during a past
    // OVH-side connectivity incident: the evidence was OVH's own network
    // (or the reporting agent itself being unreachable), never the client's
    // real WAN. See edge_start_verification()'s own docstring.
    if (!$force && $state_changed && $effective === 'offline' && $cross_verify_count > 0) {
        if (edge_start_verification($pdo, $config, $d, 'down')) {
            $pdo->prepare('UPDATE edge_devices SET last_check = ?, consecutive_fails = ?, last_check_detail = ? WHERE id = ?')
                ->execute([$now, $consecutive, $detail, $d['id']]);
            return ['ok' => false, 'state_changed' => false, 'new_status' => $prev, 'method' => $method, 'detail' => $detail, 'pending_verification' => true];
        }
        // No other tenant available to ask (single-tenant deployment, or
        // none with a recent heartbeat) — fall through to the original,
        // immediate-alert behavior below. Never suppress a real outage just
        // because nobody was available to double-check it.
    }

    // Update device row
    if ($state_changed) {
        $stmt = $pdo->prepare(
            "UPDATE edge_devices
             SET last_check = ?, last_status = ?, last_state_change = ?, consecutive_fails = ?, last_check_detail = ?
             WHERE id = ?"
        );
        $stmt->execute([$now, $effective, $now, $consecutive, $detail, $d['id']]);
    } else {
        $stmt = $pdo->prepare(
            "UPDATE edge_devices
             SET last_check = ?, consecutive_fails = ?, last_check_detail = ?
             WHERE id = ?"
        );
        $stmt->execute([$now, $consecutive, $detail, $d['id']]);
    }

    $result = ['ok' => $ok, 'state_changed' => $state_changed, 'new_status' => $effective, 'method' => $method, 'detail' => $detail];

    if (!$state_changed) return $result;

    // Compute duration if returning online (from last offline event)
    $duration_sec = null;
    if ($effective === 'online' && $prev === 'offline') {
        $stmt = $pdo->prepare(
            "SELECT UNIX_TIMESTAMP(ts) FROM edge_events
             WHERE edge_id = ? AND event_type = 'offline'
             ORDER BY ts DESC LIMIT 1"
        );
        $stmt->execute([$d['id']]);
        $off_ts = (int)$stmt->fetchColumn();
        if ($off_ts > 0) $duration_sec = time() - $off_ts;
    }

    // Dispatch notifications
    $channel_ids = json_decode($d['channel_ids'] ?? '[]', true) ?: [];
    $notif_results = [];
    foreach ($channel_ids as $cid) {
        $ch = alerts_get_channel($pdo, (int)$cid);
        if (!$ch) { $notif_results[(string)$cid] = ['ok'=>false,'error'=>'channel not found']; continue; }
        $msg = edge_format_message($d, $effective, $duration_sec);
        $notif_results[(string)$cid] = edge_dispatch($ch, $msg);
    }

    $stmt = $pdo->prepare(
        "INSERT INTO edge_events (edge_id, event_type, duration_sec, notifications_result)
         VALUES (?, ?, ?, ?)"
    );
    $stmt->execute([
        $d['id'], $effective, $duration_sec, json_encode($notif_results),
    ]);

    // Cap event history: keep 500 newest per device
    $stmt = $pdo->prepare(
        "DELETE FROM edge_events WHERE edge_id = ? AND id NOT IN (
             SELECT id FROM (
                 SELECT id FROM edge_events WHERE edge_id = ? ORDER BY ts DESC LIMIT 500
             ) t
         )"
    );
    $stmt->execute([$d['id'], $d['id']]);

    $result['duration_sec'] = $duration_sec;
    $result['notifications'] = $notif_results;
    return $result;
}


/**
 * Apply a reachability result the AGENT ITSELF checked and reported, in
 * its own snapshot (services/edge_selfcheck.py) — instead of OVH's own
 * network doing the probe. This is the whole point of this mechanism:
 * OVH's shared hosting has no raw ICMP socket capability and its own
 * routing quirks to some destination networks, while a tenant's agent is
 * a normal OS process with a normal network stack, checking WAN addresses
 * that belong to its own tenant (e.g. a multi-site tenant's own branch
 * routers, connected via VPN tunnels - a genuinely different network path
 * than wherever the agent process itself runs).
 *
 * Looked up by (tenant, ip) - the same uniq_tenant_ip key edge_devices
 * already enforces, so this is unambiguous regardless of whether the row
 * is 'auto' or 'manual'. Unknown (tenant, ip) pairs are silently ignored
 * (a stale/deleted device, or a target the agent hasn't been told about
 * yet) - never an error that could break snapshot ingestion.
 */
function edge_ingest_check_result(PDO $pdo, array $config, string $tenant, string $ip, bool $ok, string $method, string $detail): void {
    $stmt = $pdo->prepare('SELECT * FROM edge_devices WHERE tenant = ? AND ip = ?');
    $stmt->execute([$tenant, $ip]);
    $d = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$d) return;
    // The agent deliberately mirrors edge_check_ip()'s own message text
    // ("ping OK", "TCP x:y connected") so the two sources are otherwise
    // indistinguishable in last_check_detail (the only piece of this that
    // actually gets persisted/shown - $method itself isn't a stored
    // column). Tag it here so a status that flips because the agent's
    // check finally succeeded is visibly different from one OVH's own
    // probe produced, in the same history the operator already reads.
    edge_apply_check_result($pdo, $config, $d, $ok, $method, "(agent) {$detail}", false, true);
}


/**
 * Pick up to $count OTHER tenants (never the device's own owner_tenant) to
 * ask for an independent cross-check, preferring ones with a recent
 * heartbeat (last_seen within 10 min) — asking a tenant whose own agent is
 * itself offline would just add a guaranteed-unanswered verifier and delay
 * the eventual timeout-fallback alert for nothing. Only considers tenants
 * actually present in config.php (a stale/removed tenants-table row that
 * no longer has a config entry could never receive a signed command
 * anyway). Returns an empty array (never an error) when nobody qualifies —
 * the caller treats that as "no verification possible, alert immediately",
 * exactly today's pre-cross-verify behavior.
 */
function edge_pick_verifier_tenants(PDO $pdo, array $config, string $owner_tenant, int $count): array {
    $known = array_values(array_diff(array_keys($config['tenants'] ?? []), [$owner_tenant]));
    if (empty($known)) return [];
    $placeholders = implode(',', array_fill(0, count($known), '?'));
    $stmt = $pdo->prepare(
        "SELECT id FROM tenants WHERE id IN ($placeholders)
           AND last_seen IS NOT NULL AND TIMESTAMPDIFF(SECOND, last_seen, NOW()) < 600
         ORDER BY RAND() LIMIT " . max(1, $count)
    );
    $stmt->execute($known);
    return array_column($stmt->fetchAll(PDO::FETCH_ASSOC), 'id');
}


/**
 * Start a cross-tenant verification for a device about to change state for
 * the first time (called from edge_apply_check_result() right as it's
 * about to flip). $direction is 'down' (about to declare offline — the
 * original use case) or 'up' (a self-check optimistically claimed online,
 * see edge_apply_check_result()'s docstring for the NAT-hairpin reasoning).
 * Picks verifier tenants, records the pending edge_verifications row, and
 * marks the device verify_pending — the actual transition/alert is
 * deferred to whichever resolves it later: edge_ingest_verify_result() (a
 * verifier's agent reports back) or edge_verify_timeout_sweep() (nobody
 * answered in time).
 *
 * Returns true if a verification was actually started (caller must NOT
 * apply the change yet), false if no verifier tenant was available (caller
 * falls back to the original immediate behavior — never silently
 * suppresses a real change just because nobody could be asked to
 * double-check it).
 */
function edge_start_verification(PDO $pdo, array $config, array $d, string $direction = 'down'): bool {
    $count = (int)($config['edge_cross_verify_count'] ?? 2);
    $tenants = edge_pick_verifier_tenants($pdo, $config, (string)$d['tenant'], $count);
    if (empty($tenants)) return false;

    $stmt = $pdo->prepare(
        'INSERT INTO edge_verifications (edge_id, owner_tenant, ip, check_port, verifier_tenants, results, direction)
         VALUES (?, ?, ?, ?, ?, "[]", ?)'
    );
    $stmt->execute([$d['id'], $d['tenant'], $d['ip'], $d['check_port'], json_encode($tenants), $direction]);
    $pdo->prepare('UPDATE edge_devices SET verify_pending = 1, verify_direction = ? WHERE id = ?')
        ->execute([$direction, $d['id']]);
    return true;
}


/**
 * A verifier tenant's agent reported back the result of an independent
 * ping/TCP check it ran, at OVH's request, against ANOTHER tenant's
 * suspect-status WAN address (services/edge_selfcheck.py's
 * check_verify_targets() / the "edge_verify_targets" command) — the
 * cross-tenant confirmation step edge_start_verification() kicked off.
 * Folds this one verifier's answer into the pending edge_verifications
 * row and resolves it the moment enough is known — the bar differs by
 * direction, deliberately asymmetric:
 *   'down' (suspected offline): a single success resolves immediately as
 *     a false positive (low bar to clear a suspected outage); every asked
 *     verifier having now reported failure resolves as confirmed (high
 *     bar to actually alert).
 *   'up' (a self-check optimistically claimed online, NAT-hairpin risk —
 *     see edge_apply_check_result()'s docstring): the FIRST answer either
 *     way is decisive and resolves immediately — a single independent
 *     success is enough to trust the claim (low bar to confirm genuinely
 *     good news), but a single independent failure is enough to reject it
 *     (low bar to distrust a hairpin-prone self-claim; no need to wait for
 *     a second verifier to pile on).
 *
 * Deliberately re-validates that the reporting tenant is actually one of
 * the verifiers THIS row asked, and hasn't already answered — a stale or
 * replayed report is silently ignored, never trusted just because it
 * carries a plausible-looking verification_id.
 */
function edge_ingest_verify_result(PDO $pdo, array $config, string $verifier_tenant, int $verification_id, string $ip, bool $ok, string $method, string $detail): void {
    $stmt = $pdo->prepare('SELECT * FROM edge_verifications WHERE id = ?');
    $stmt->execute([$verification_id]);
    $v = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$v || $v['resolved_at'] !== null || $v['ip'] !== $ip) return;

    $verifiers = json_decode($v['verifier_tenants'], true) ?: [];
    if (!in_array($verifier_tenant, $verifiers, true)) return;

    $results = json_decode($v['results'], true) ?: [];
    foreach ($results as $r) {
        if (($r['tenant'] ?? null) === $verifier_tenant) return; // already answered
    }
    $results[] = ['tenant' => $verifier_tenant, 'ok' => $ok, 'method' => $method, 'detail' => $detail, 'at' => date('c')];
    $pdo->prepare('UPDATE edge_verifications SET results = ? WHERE id = ?')->execute([json_encode($results), $verification_id]);
    $v['results'] = json_encode($results);

    if (($v['direction'] ?? 'down') === 'up') {
        edge_resolve_verification($pdo, $config, $v, $ok ? 'confirmed_up' : 'up_rejected');
        return;
    }

    $any_ok = false;
    foreach ($results as $r) { if (!empty($r['ok'])) { $any_ok = true; break; } }

    if ($any_ok) {
        edge_resolve_verification($pdo, $config, $v, 'false_positive');
    } elseif (count($results) >= count($verifiers)) {
        edge_resolve_verification($pdo, $config, $v, 'confirmed_down');
    }
    // else: still waiting on the remaining verifier(s) — leave unresolved.
}


/**
 * Finish a pending cross-tenant verification: always clears the device's
 * verify_pending flag, then acts per $resolution:
 *   'false_positive' ('down' direction — a verifier reached it fine):
 *     quietly reset back to healthy, reset the debounce counter, like any
 *     other successful check.
 *   'confirmed_down' / 'timeout_down' ('down' direction): push the real
 *     offline transition/alert through now via edge_apply_check_result()'s
 *     $force=true, $ok=false path — that decision has already been made
 *     here, force bypasses its normal debounce.
 *   'confirmed_up' ('up' direction — a verifier independently reached it
 *     too): push the real ONLINE transition through via $force=true,
 *     $ok=true — the self-check's claim turned out to be genuine.
 *   'up_rejected' ('up' direction — a verifier actually answered and
 *     ALSO could not reach it): this is real, external, non-hairpin-biased
 *     evidence the device is genuinely unreachable, not mere silence — so
 *     it pushes the real OFFLINE transition through via $force=true,
 *     $ok=false, the same as a 'confirmed_down' resolution. This matters
 *     especially for a check_port-IS-NULL device, where OVH's own probe
 *     structurally can never reach this conclusion on its own (no raw
 *     ICMP socket) — without this, a rejected self-claim would otherwise
 *     have nothing else to ever flip the status.
 *   'timeout_up' ('up' direction — NOBODY answered in time): true silence,
 *     not a rejection — status and counters are left exactly as they were
 *     before that (untrusted) claim came in, the one resolution that does
 *     nothing beyond clearing verify_pending. Deliberately asymmetric with
 *     'timeout_down' (which DOES alert on silence) — a missed "confirm
 *     it's really down" alert is far costlier than a missed "confirm it's
 *     really back up", so silence defaults toward alerting for 'down' but
 *     toward NOT trusting an unconfirmed self-claim for 'up'.
 */
function edge_resolve_verification(PDO $pdo, array $config, array $v, string $resolution): void {
    $pdo->prepare('UPDATE edge_verifications SET resolved_at = NOW(), resolution = ? WHERE id = ?')
        ->execute([$resolution, $v['id']]);

    $stmt = $pdo->prepare('SELECT * FROM edge_devices WHERE id = ?');
    $stmt->execute([$v['edge_id']]);
    $d = $stmt->fetch(PDO::FETCH_ASSOC);
    if (!$d) return;

    $pdo->prepare('UPDATE edge_devices SET verify_pending = 0 WHERE id = ?')->execute([$d['id']]);
    $d['verify_pending'] = 0;

    if (($v['direction'] ?? 'down') === 'up') {
        // Any 'up'-direction outcome counts as "just spot-checked" for the
        // check_port-IS-NULL throttle in edge_apply_check_result() — even
        // a rejection/timeout means we asked and got an answer (or gave it
        // a fair chance to), so the next self-reported "ok" shouldn't
        // trigger another round for another interval_sec.
        $pdo->prepare('UPDATE edge_devices SET last_up_verify_at = NOW() WHERE id = ?')->execute([$d['id']]);
    }

    if ($resolution === 'false_positive') {
        $pdo->prepare('UPDATE edge_devices SET consecutive_fails = 0 WHERE id = ?')->execute([$d['id']]);
        return;
    }
    if ($resolution === 'timeout_up') {
        return;
    }
    // confirmed_down / timeout_down / confirmed_up / up_rejected all push a
    // real transition through: $ok is true only for confirmed_up, false
    // for everything else (see this function's own docstring for why
    // up_rejected counts as decisive evidence, not mere silence).
    $confirmed_ok = ($resolution === 'confirmed_up');
    edge_apply_check_result($pdo, $config, $d, $confirmed_ok, 'cross-verify',
        "confirmed {$resolution} by cross-tenant check (verification #{$v['id']})", true);
}


/**
 * Opportunistic tick (same "no real cron on shared hosting" trick as
 * edge_check_due()/tenant_stale_check_due(), called on every ingest.php
 * request): force-resolves any edge_verifications still unanswered after
 * edge_cross_verify_timeout_min. Never leaves a suspect-offline device
 * silently looking online forever just because the chosen verifier
 * tenants' agents happened to be offline or slow themselves — falls back
 * to alerting on the original evidence alone, exactly like the
 * pre-cross-verify behavior, just delayed by the timeout window.
 */
function edge_verify_timeout_sweep(PDO $pdo, array $config): void {
    $max_age_min = (int)($config['edge_cross_verify_timeout_min'] ?? 15);
    $stmt = $pdo->prepare(
        'SELECT * FROM edge_verifications WHERE resolved_at IS NULL AND requested_at < (NOW() - INTERVAL ? MINUTE)'
    );
    $stmt->execute([$max_age_min]);
    foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $v) {
        try {
            $resolution = ($v['direction'] ?? 'down') === 'up' ? 'timeout_up' : 'timeout_down';
            edge_resolve_verification($pdo, $config, $v, $resolution);
        } catch (Throwable $e) {
            error_log('[mm-edge-verify] timeout resolve ' . ($v['id'] ?? '?') . ': ' . $e->getMessage());
        }
    }
}


function edge_format_message(array $d, string $status, ?int $duration_sec): string {
    $name = $d['name'];
    $ip = $d['ip'];
    $tenant = $d['tenant'];
    $ts = date('Y-m-d H:i');
    if ($status === 'offline') {
        return "🔴 [{$tenant}] Przerwa w dostępie\n"
             . "Urządzenie: {$name} ({$ip})\n"
             . "Od: {$ts}";
    } else {
        $dur_txt = $duration_sec !== null ? edge_format_duration($duration_sec) : '?';
        return "🟢 [{$tenant}] Urządzenie znowu online\n"
             . "Urządzenie: {$name} ({$ip})\n"
             . "Powr\u{00F3}t: {$ts}\n"
             . "Czas przerwy: {$dur_txt}";
    }
}


function edge_format_duration(int $sec): string {
    if ($sec < 60) return "{$sec}s";
    if ($sec < 3600) return floor($sec / 60) . 'm ' . ($sec % 60) . 's';
    $h = floor($sec / 3600);
    $m = floor(($sec % 3600) / 60);
    return "{$h}h {$m}m";
}


function edge_dispatch(array $channel, string $message): array {
    $cfg = json_decode($channel['config'] ?? '{}', true) ?: [];
    switch ($channel['type']) {
        case 'telegram':
            return alerts_send_telegram(
                (string)($cfg['bot_token'] ?? ''),
                (string)($cfg['chat_id'] ?? ''),
                $message
            );
        case 'webhook':
            return alerts_send_webhook(
                (string)($cfg['url'] ?? ''),
                ['type' => 'edge_status', 'message' => $message]
            );
        default:
            return ['ok' => false, 'error' => 'unknown channel type'];
    }
}


/**
 * Sync edge_devices from an agent's snapshot metadata (v1.6).
 *
 * Reconciles the DB against the current WAN IPs reported by this tenant:
 *   - unknown (tenant, device_id, iface) → insert new row (enabled=0, source='auto')
 *   - existing auto row for that (device_id, iface) → update ip (follows a
 *     WAN IP rotation in place, see uniq_tenant_device_iface in schema.sql)
 *     + last_seen_from_agent + name/iface. Deliberately does NOT touch
 *     enabled/channel_ids/interval_sec/check_port — an operator's existing
 *     monitoring setup for that WAN link survives an IP change untouched.
 *   - auto rows for this tenant not present in current list AND stale
 *     (>7 days) → delete (device genuinely removed, not just a rotated IP —
 *     a rotation now updates the SAME row instead of orphaning it)
 *
 * Manually added rows (source='manual', no source_device_id) are never
 * touched here — NULL never collides with NULL in the unique key this
 * relies on, so they can never be matched/overwritten by an auto sync.
 */
function edge_sync_from_agent(PDO $pdo, string $tenant, array $edge_ips): void {
    if (empty($edge_ips)) return;
    $now = date('Y-m-d H:i:s');
    $seen_ips = [];

    foreach ($edge_ips as $e) {
        if (!is_array($e)) continue;
        $ip = trim((string)($e['ip'] ?? ''));
        if ($ip === '') continue;
        $seen_ips[] = $ip;
        $device_id = isset($e['device_id']) ? (int)$e['device_id'] : null;
        $device_name = (string)($e['device_name'] ?? '');
        $iface = (string)($e['iface'] ?? '');
        $default_name = $device_name !== '' ? "{$device_name} ({$iface})" : $ip;

        // Default check_port=443 (HTTPS/www-ssl) for new auto-discovered IPs —
        // most OVH shared hosting has exec() disabled, so ICMP ping won't work.
        // Previously defaulted to 8291 (Winbox), but that nudges users toward
        // exposing full RouterOS management on WAN just to make this default
        // check pass — a bad practice for a security-hardened deployment, and
        // often not even open on properly firewalled routers (silent timeout,
        // shows as permanently offline despite the router working fine). 443
        // is still just a guess — many routers won't have ANYTHING open on
        // WAN, which is the secure default, and will correctly show offline
        // here until the operator edits check_port to whatever (if anything)
        // is intentionally exposed for monitoring. Existing rows keep their
        // stored check_port — this only changes the default for IPs seen for
        // the very first time (ON DUPLICATE KEY UPDATE below never touches
        // check_port, so already-discovered devices are unaffected).
        //
        // The last_check reset on an IP change comes FIRST in the SET list
        // below, deliberately before "ip = VALUES(ip)" — MySQL evaluates
        // ON DUPLICATE KEY UPDATE assignments left to right, and a later
        // expression sees an earlier one's already-written value, not the
        // original row. Put the ip write first and this comparison would
        // always see ip already equal to VALUES(ip), never firing.
        $stmt = $pdo->prepare(
            'INSERT INTO edge_devices
               (tenant, name, ip, check_port, source, source_device_id, source_device_name,
                source_iface, last_seen_from_agent, channel_ids, enabled)
             VALUES (?, ?, ?, 443, "auto", ?, ?, ?, ?, "[]", 0)
             ON DUPLICATE KEY UPDATE
               last_check = IF(ip <> VALUES(ip), NULL, last_check),
               ip = VALUES(ip),
               source_device_id = VALUES(source_device_id),
               source_device_name = VALUES(source_device_name),
               source_iface = VALUES(source_iface),
               last_seen_from_agent = VALUES(last_seen_from_agent)'
        );
        $stmt->execute([$tenant, $default_name, $ip, $device_id, $device_name, $iface, $now]);
    }

    // Prune stale auto rows for this tenant that weren't in this snapshot
    // AND haven't been seen for a week (grace period for transient reporting).
    $stmt = $pdo->prepare(
        "DELETE FROM edge_devices
         WHERE tenant = ? AND source = 'auto'
           AND (last_seen_from_agent IS NULL
                OR last_seen_from_agent < DATE_SUB(NOW(), INTERVAL 7 DAY))"
    );
    $stmt->execute([$tenant]);
}


// ── Firmware availability alerts (v1.6) ────────────────────────────────────

/**
 * Fire one-off alert per (tenant, latest_stable_version) when:
 *   - producer released a new RouterOS version, AND
 *   - tenant has outdated_count > 0
 *
 * Dedup: check alert_history — if latest alert for this tenant of type
 * 'firmware_available' has SAME latest_stable, skip. After all devices are
 * upgraded (outdated_count=0) we don't clear anything — next producer bump
 * naturally produces a different latest_stable so a fresh alert fires.
 */
function firmware_alerts_process(PDO $pdo, string $tenant, ?array $fw): void {
    if (!$fw || !is_array($fw)) return;
    $outdated = (int)($fw['outdated_count'] ?? 0);
    if ($outdated <= 0) return;
    $latest = trim((string)($fw['latest_stable'] ?? ''));
    if ($latest === '') return;

    // Dedup: same version already alerted for this tenant?
    $stmt = $pdo->prepare(
        "SELECT event_data FROM alert_history
         WHERE tenant = ? AND event_type = 'firmware_available'
         ORDER BY triggered_at DESC LIMIT 1"
    );
    $stmt->execute([$tenant]);
    $last = $stmt->fetchColumn();
    if ($last) {
        $last_data = json_decode($last, true);
        if (is_array($last_data) && ($last_data['latest_stable'] ?? '') === $latest) {
            return;  // already alerted this exact producer version
        }
    }

    // Load rules matching firmware_available
    $stmt = $pdo->prepare(
        "SELECT * FROM alert_rules
         WHERE enabled = 1 AND event_type = 'firmware_available'
           AND (tenant = ? OR tenant IS NULL OR tenant = '')"
    );
    $stmt->execute([$tenant]);
    $rules = $stmt->fetchAll(PDO::FETCH_ASSOC);
    if (empty($rules)) return;

    $devices_outdated = is_array($fw['devices_outdated'] ?? null) ? $fw['devices_outdated'] : [];

    foreach ($rules as $rule) {
        $channel_ids = json_decode($rule['channel_ids'] ?? '[]', true);
        if (!is_array($channel_ids)) $channel_ids = [];
        $results = [];
        foreach ($channel_ids as $cid) {
            $ch = alerts_get_channel($pdo, (int)$cid);
            if (!$ch) { $results[(string)$cid] = ['ok'=>false,'error'=>'channel not found']; continue; }
            $msg = firmware_format_message($tenant, $latest, $outdated, $devices_outdated, $rule['name'] ?? '');
            $results[(string)$cid] = edge_dispatch($ch, $msg);
        }
        $event_data = ['type'=>'firmware_available','latest_stable'=>$latest,'outdated_count'=>$outdated,'devices_outdated'=>$devices_outdated];
        $stmt = $pdo->prepare(
            'INSERT INTO alert_history (tenant, event_type, event_data, matched_rule_id, notifications_result)
             VALUES (?, ?, ?, ?, ?)'
        );
        $stmt->execute([$tenant, 'firmware_available', json_encode($event_data), (int)$rule['id'], json_encode($results)]);
    }
}


function firmware_format_message(string $tenant, string $latest, int $outdated, array $devices, string $rule_name): string {
    $prefix = $rule_name !== '' ? "[$rule_name] " : '';
    $msg = "📦 {$prefix}Nowa wersja RouterOS: {$latest}\n"
         . "Tenant: {$tenant}\n"
         . "Do zaktualizowania: {$outdated} urządzeń";
    if (!empty($devices)) {
        $names = [];
        foreach (array_slice($devices, 0, 10) as $d) {
            if (!is_array($d)) continue;
            $n = $d['name'] ?? '?';
            $cur = $d['current'] ?? '?';
            $names[] = "{$n} ({$cur})";
        }
        if (!empty($names)) $msg .= "\n\n" . implode("\n", $names);
        if (count($devices) > 10) $msg .= "\n... i " . (count($devices) - 10) . " więcej";
    }
    return $msg;
}


// ── RouterBOARD firmware alerts ─────────────────────────────────────────────
// Deliberately SEPARATE from firmware_alerts_process() above — that one is
// about the RouterOS package version; this one is about the RouterBOARD
// bootloader firmware (current-firmware vs upgrade-firmware from
// /system/routerboard), which is what RouterOS's own admin UI actually
// calls "firmware". Conflating the two under one alert was the original
// bug report this was added to fix.
//
// Dedup: unlike the RouterOS-version alert (one producer-wide "latest_
// stable" string to compare), there's no single version figure here — dedup
// by the exact SET of currently firmware-outdated devices instead. Only
// re-alerts when that set actually changes (a device gets fixed, or a new
// one becomes outdated) — same "don't re-fire on stale, unchanged state"
// principle as the agent-side failed-login dedup fix.
function board_firmware_alerts_process(PDO $pdo, string $tenant, ?array $fw): void {
    if (!$fw || !is_array($fw)) return;
    $outdated = (int)($fw['firmware_outdated_count'] ?? 0);
    if ($outdated <= 0) return;
    $devices = is_array($fw['devices_firmware_outdated'] ?? null) ? $fw['devices_firmware_outdated'] : [];
    if (empty($devices)) return;

    $signature_parts = [];
    foreach ($devices as $d) {
        if (!is_array($d)) continue;
        $signature_parts[] = ($d['name'] ?? '?') . ':' . ($d['current'] ?? '?') . '->' . ($d['target'] ?? '?');
    }
    sort($signature_parts);
    $signature = implode('|', $signature_parts);
    if ($signature === '') return;

    // Dedup: same exact set of outdated devices already alerted?
    $stmt = $pdo->prepare(
        "SELECT event_data FROM alert_history
         WHERE tenant = ? AND event_type = 'board_firmware_available'
         ORDER BY triggered_at DESC LIMIT 1"
    );
    $stmt->execute([$tenant]);
    $last = $stmt->fetchColumn();
    if ($last) {
        $last_data = json_decode($last, true);
        if (is_array($last_data) && ($last_data['signature'] ?? '') === $signature) {
            return;  // nothing changed since the last alert
        }
    }

    $stmt = $pdo->prepare(
        "SELECT * FROM alert_rules
         WHERE enabled = 1 AND event_type = 'board_firmware_available'
           AND (tenant = ? OR tenant IS NULL OR tenant = '')"
    );
    $stmt->execute([$tenant]);
    $rules = $stmt->fetchAll(PDO::FETCH_ASSOC);
    if (empty($rules)) return;

    foreach ($rules as $rule) {
        $channel_ids = json_decode($rule['channel_ids'] ?? '[]', true);
        if (!is_array($channel_ids)) $channel_ids = [];
        $results = [];
        foreach ($channel_ids as $cid) {
            $ch = alerts_get_channel($pdo, (int)$cid);
            if (!$ch) { $results[(string)$cid] = ['ok'=>false,'error'=>'channel not found']; continue; }
            $msg = board_firmware_format_message($tenant, $outdated, $devices, $rule['name'] ?? '');
            $results[(string)$cid] = edge_dispatch($ch, $msg);
        }
        $event_data = ['type'=>'board_firmware_available','signature'=>$signature,'outdated_count'=>$outdated,'devices'=>$devices];
        $stmt = $pdo->prepare(
            'INSERT INTO alert_history (tenant, event_type, event_data, matched_rule_id, notifications_result)
             VALUES (?, ?, ?, ?, ?)'
        );
        $stmt->execute([$tenant, 'board_firmware_available', json_encode($event_data), (int)$rule['id'], json_encode($results)]);
    }
}


function board_firmware_format_message(string $tenant, int $outdated, array $devices, string $rule_name): string {
    $prefix = $rule_name !== '' ? "[$rule_name] " : '';
    $msg = "🔧 {$prefix}Dostępna aktualizacja firmware płyty (RouterBOARD)\n"
         . "Tenant: {$tenant}\n"
         . "Do zaktualizowania: {$outdated} urządzeń";
    $names = [];
    foreach (array_slice($devices, 0, 10) as $d) {
        if (!is_array($d)) continue;
        $n = $d['name'] ?? '?';
        $cur = $d['current'] ?? '?';
        $tgt = $d['target'] ?? '?';
        $names[] = "{$n} ({$cur} → {$tgt})";
    }
    if (!empty($names)) $msg .= "\n\n" . implode("\n", $names);
    if (count($devices) > 10) $msg .= "\n... i " . (count($devices) - 10) . " więcej";
    return $msg;
}


// ── Activity log (v1.7) ────────────────────────────────────────────────────

/**
 * Save incoming activity events (from agent) to activity_log table.
 * Also detects agent version changes (unencrypted metadata) and records
 * a synthetic 'agent_updated' event.
 */
function activity_process(PDO $pdo, string $tenant, ?array $events): void {
    if (is_array($events)) {
        foreach ($events as $e) {
            if (!is_array($e)) continue;
            $type = (string)($e['type'] ?? '');
            if ($type === '') continue;
            $msg = activity_format_message($type, $e);
            $stmt = $pdo->prepare(
                'INSERT INTO activity_log (tenant, event_type, message, details) VALUES (?, ?, ?, ?)'
            );
            $stmt->execute([$tenant, $type, $msg, json_encode($e)]);
        }
    }

    // Cap history: keep 500 newest per tenant. A failed command nobody has accepted or rejected yet is never cut (up to a year),
    // however many newer events there are - the "Ostatnie działania" panel keeps it until it is dealt with.
    action_acks_ensure($pdo);
    $failed = action_failed_types();
    $ph = implode(',', array_fill(0, count($failed), '?'));
    $stmt = $pdo->prepare(
        "DELETE FROM activity_log
         WHERE tenant = ?
           AND id NOT IN (
             SELECT id FROM (
               SELECT id FROM activity_log WHERE tenant = ? ORDER BY ts DESC LIMIT 500
             ) t
           )
           AND NOT (event_type IN ($ph) AND ts > (NOW() - INTERVAL 365 DAY) AND id NOT IN (SELECT event_id FROM action_acks))"
    );
    $stmt->execute(array_merge([$tenant, $tenant], $failed));
}

/** Failed-command events the "Ostatnie działania" panel keeps until the user accepts or rejects them. */
function action_failed_types(): array {
    return ['drp_doc_generate_failed', 'firmware_upgrade_failed', 'linux_apt_upgrade_failed', 'windows_update_failed', 'rack_op_failed'];
}

/** Accepted/rejected failed commands (activity_log.id); created on first use so no schema step is needed. */
function action_acks_ensure(PDO $pdo): void {
    static $done = false;
    if ($done) return;
    $pdo->exec('CREATE TABLE IF NOT EXISTS action_acks (
        event_id INT NOT NULL PRIMARY KEY,
        tenant VARCHAR(64) NOT NULL,
        decision VARCHAR(16) NOT NULL,
        acked_by VARCHAR(64) NULL,
        acked_at DATETIME DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4');
    $done = true;
}


/**
 * Detect if this tenant's agent commit changed since last snapshot.
 * If yes → record 'agent_updated' activity event.
 * Called from ingest.php with the current agent_commit from unencrypted metadata.
 */
function activity_detect_agent_update(PDO $pdo, string $tenant, ?string $current_commit): void {
    if (!$current_commit) return;
    $stmt = $pdo->prepare('SELECT last_seen_commit FROM tenants WHERE id = ?');
    $stmt->execute([$tenant]);
    $prev = $stmt->fetchColumn();
    if ($prev !== false && $prev !== null && $prev !== '' && $prev !== $current_commit) {
        // Version changed → agent updated
        $short = substr($current_commit, 0, 8);
        $prev_short = substr((string)$prev, 0, 8);
        $msg = "Agent klienta {$tenant} zaktualizowany: {$prev_short} → {$short}";
        $details = ['type'=>'agent_updated', 'old_commit'=>$prev, 'new_commit'=>$current_commit];
        $stmt = $pdo->prepare(
            'INSERT INTO activity_log (tenant, event_type, message, details) VALUES (?, "agent_updated", ?, ?)'
        );
        $stmt->execute([$tenant, $msg, json_encode($details)]);
    }
    // Update tenant's last known commit
    $stmt = $pdo->prepare('UPDATE tenants SET last_seen_commit = ? WHERE id = ?');
    $stmt->execute([$current_commit, $tenant]);
}


function activity_format_message(string $type, array $e): string {
    $name = $e['device_name'] ?? $e['hostname'] ?? $e['device_ip'] ?? $e['ip'] ?? '?';
    switch ($type) {
        case 'firmware_upgraded':
            $old = $e['old_version'] ?? '?';
            $new = $e['new_version'] ?? '?';
            return "Urządzenie {$name} pomyślnie zaktualizowane {$old} → {$new}";
        case 'firmware_upgrade_failed':
            $err = $e['error'] ?? 'unknown error';
            return "Aktualizacja firmware urządzenia {$name} nie powiodła się: {$err}";
        case 'backup_completed':
            return "Backup urządzenia {$name} utworzony";
        case 'linux_apt_upgraded':
            $host = $e['identity'] ?? $e['ip'] ?? '?';
            return "Host Linux {$host} zaktualizowany (apt)" . (!empty($e['reboot_required']) ? " — wymaga restartu" : "");
        case 'linux_apt_upgrade_failed':
            $host = $e['identity'] ?? $e['ip'] ?? '?';
            return "Aktualizacja apt na hoście Linux {$host} nie powiodła się: " . ($e['error'] ?? 'unknown error');
        case 'linux_restarted':
            $host = $e['identity'] ?? $e['ip'] ?? '?';
            return "Host Linux {$host} zrestartowany (powód: " . ($e['reason'] ?? '?') . ")";
        case 'windows_update_installed':
            $host = $e['identity'] ?? $e['ip'] ?? '?';
            return "Host Windows {$host} zaktualizowany" . (!empty($e['reboot_required']) ? " — wymaga restartu" : "");
        case 'windows_update_failed':
            $host = $e['identity'] ?? $e['ip'] ?? '?';
            return "Aktualizacja Windows na hoście {$host} nie powiodła się: " . ($e['error'] ?? 'unknown error');
        case 'windows_restarted':
            $host = $e['identity'] ?? $e['ip'] ?? '?';
            return "Host Windows {$host} zrestartowany (powód: " . ($e['reason'] ?? '?') . ")";
        case 'drp_doc_generate_done':
            $inc = $e['devices_included'] ?? '?';
            $skip = $e['devices_skipped'] ?? 0;
            $up = !empty($e['uploaded_to_central']) ? ", wysłano do Centrali" : ", tylko lokalnie (brak enc_key)";
            return "Dokumentacja DRP gotowa: {$inc} urządzeń, {$skip} pominiętych{$up}";
        case 'drp_doc_generate_failed':
            return "Generowanie dokumentacji DRP nie powiodło się: " . ($e['error'] ?? 'unknown error');
        case 'agent_restart':
            return "Agent zrestartowany na żądanie z Centrali";
        case 'rack_op_done':
            return "Zmiana w szafie rack wykonana (" . ($e['op'] ?? '?') . ")";
        case 'rack_op_failed':
            return "Zmiana w szafie rack odrzucona (" . ($e['op'] ?? '?') . "): " . ($e['error'] ?? 'unknown error');
        case 'wan_ip_changed':
            $old_ip = $e['old_ip'] ?? '?';
            $new_ip = $e['new_ip'] ?? '?';
            return "Zmiana adresu WAN na {$name}: {$old_ip} → {$new_ip}";
        case 'audit_action':
            // Off-agent copy of the local agent's audit trail (see
            // backend/services/audit.py) — "who did what" for admin
            // actions, forwarded here so a compromised/tampered local
            // agent can't erase the evidence.
            $user = $e['username'] ?? '?';
            $method = $e['method'] ?? '?';
            $path = $e['path'] ?? '?';
            $status = $e['status_code'] ?? '?';
            return "{$user} ({$e['role']}, {$e['source']}): {$method} {$path} → {$status}";
        case 'host_action':
            // 3.84: a service / process action on a managed host (backend/services/host_processes.py)
            $what = ['service_start' => 'start usługi', 'service_stop' => 'zatrzymanie usługi', 'service_restart' => 'restart usługi',
                     'process_kill' => 'zakończenie procesu', 'process_kill_force' => 'wymuszone zakończenie procesu'][$e['kind'] ?? ''] ?? (string)($e['kind'] ?? '?');
            $ok = ($e['status'] ?? '') === 'ok' ? 'wykonano' : 'nie powiodło się';
            return "{$name}: {$what} " . ($e['target'] ?? '?') . " ({$ok}, " . ($e['by'] ?? '?') . "): " . ($e['reason'] ?? '');
        default:
            return "{$type}: {$name}";
    }
}
