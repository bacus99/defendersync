<?php

/**
 * DefenderSync — AJAX "Test AI agent access" endpoint (1.4.0).
 * Checks the Microsoft Graph advanced hunting access of the AI agent
 * inventory (ThreatHunting.Read.All, AgentsInfo table) with the credentials
 * of the form, without saving them.
 * CSRF is validated by CheckCsrfListener before this file runs.
 */

// No include of GLPI's inc/includes.php: the kernel has already booted before a plugin script runs (GLPI 11 and 12); the relative path fails when the plugin lives in a marketplace directory outside the GLPI root.

Session::checkLoginUser();

header('Content-Type: application/json; charset=utf-8');

if (!Session::haveRight('config', UPDATE)) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Access denied']);
    exit;
}

$plugin = new Plugin();
if (!$plugin->isInstalled('defendersync') || !$plugin->isActivated('defendersync')) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Plugin not active']);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Bad request']);
    exit;
}

// Inputs: single-line identifiers (max 255), secret max 1024 (empty = the stored one).
$tenantId     = $_POST['tenant_id'] ?? '';
$clientId     = $_POST['client_id'] ?? '';
$clientSecret = $_POST['client_secret'] ?? '';
if (!is_string($tenantId) || !is_string($clientId) || !is_string($clientSecret)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Bad request']);
    exit;
}
$tenantId = trim($tenantId);
$clientId = trim($clientId);
if (
    mb_strlen($tenantId) > 255 || mb_strlen($clientId) > 255
    || strpbrk($tenantId, "\r\n") !== false || strpbrk($clientId, "\r\n") !== false
) {
    http_response_code(400);
    echo json_encode([
        'ok'    => false,
        'error' => __('The tenant ID and the client ID must be single-line values of at most 255 characters.', 'defendersync'),
    ]);
    exit;
}
if (strlen($clientSecret) > 1024) {
    http_response_code(400);
    echo json_encode([
        'ok'    => false,
        'error' => __('The client secret is too long (1024 characters at most).', 'defendersync'),
    ]);
    exit;
}

try {
    if ($clientSecret === '') {
        $config       = PluginDefendersyncConfig::getConfig();
        $clientSecret = (string) ($config['client_secret'] ?? '');
    }

    if ($tenantId === '' || $clientId === '' || $clientSecret === '') {
        http_response_code(400);
        echo json_encode([
            'ok'    => false,
            'error' => __('Tenant ID, client ID and client secret are required.', 'defendersync'),
        ]);
        exit;
    }

    $api = new PluginDefendersyncGraphapi(
        $tenantId,
        $clientId,
        $clientSecret,
        !empty($_POST['ssl_verify']),
        ['max_attempts' => 1, 'timeout' => 60]   // interactive: one HTTP attempt per call, a retry must not stack on the timeout
    );

    $result      = $api->validateAccess();
    $nameColumn  = strip_tags((string) ($result['name_column'] ?? ''));
    $localAgents = (int) ($result['local_agents'] ?? 0);

    $message = sprintf(
        __('Microsoft Graph OK: AgentsInfo readable (name column: %s), %d local AI agent install(s) in the last 30 days.', 'defendersync'),
        $nameColumn,
        $localAgents
    );
    if ($localAgents === 0) {
        $message .= ' ' . __('None yet: check the local agent discovery prerequisites (Windows client: Defender Antivirus platform 4.18.26090.9+, macOS: Defender for Endpoint 101.26072.0017+, active mode; Windows Server is not confirmed by Microsoft and Linux is not covered).', 'defendersync');
    }

    echo json_encode(['ok' => true, 'message' => $message]);
} catch (PluginDefendersyncPermanentauthexception | RuntimeException $e) {
    http_response_code(500);
    echo json_encode([
        'ok'    => false,
        // strip_tags: the message can carry a proxy / captive-portal body snippet.
        'error' => strip_tags(PluginDefendersyncResilienthttp::scrub($e->getMessage())),
    ], JSON_INVALID_UTF8_SUBSTITUTE);
} catch (Throwable $e) {
    try {
        Toolbox::logInFile('defendersync', '[DefenderSync AI agents] Test AI agent access: unexpected error ' . get_class($e) . "\n", true);
    } catch (Throwable $ignored) {
        // logging must never break the answer
    }
    http_response_code(500);
    echo json_encode([
        'ok'    => false,
        'error' => sprintf(__('Unexpected error (%s), see defendersync.log', 'defendersync'), get_class($e)),
    ]);
}
exit;
