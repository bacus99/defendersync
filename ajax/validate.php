<?php

/**
 * DefenderSync — AJAX validation endpoint.
 * Validates the configured Defender API credentials without saving them.
 */

// No include of GLPI's inc/includes.php: the kernel has already booted before a plugin script runs (GLPI 11 and 12); the relative path fails when the plugin lives in a marketplace directory outside the GLPI root.

Session::checkLoginUser();

if (!Session::haveRight('config', UPDATE)) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Access denied']);
    exit;
}

header('Content-Type: application/json; charset=utf-8');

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

try {
    $apiUrl       = trim($_POST['api_url'] ?? '');
    $tenantId     = trim($_POST['tenant_id'] ?? '');
    $clientId     = trim($_POST['client_id'] ?? '');
    $clientSecret = $_POST['client_secret'] ?? '';

    if ($clientSecret === '') {
        $config = PluginDefendersyncConfig::getConfig();
        $clientSecret = $config['client_secret'] ?? '';
    }
    if ($apiUrl === '') {
        $apiUrl = 'https://api.securitycenter.microsoft.com';
    }

    if ($tenantId === '' || $clientId === '' || $clientSecret === '') {
        throw new RuntimeException(__('Please complete the tenant ID, client ID, and client secret.', 'defendersync'));
    }

    $api = new PluginDefendersyncDefenderapi(
        $apiUrl,
        $tenantId,
        $clientId,
        $clientSecret,
        !empty($_POST['ssl_verify']),
        ['max_attempts' => 1]   // interactive: one HTTP attempt per call, a retry must not stack on the timeout
    );

    $api->validateAccess();

    echo json_encode([
        'ok'      => true,
        'message' => __('Defender API access validated successfully', 'defendersync'),
    ]);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode([
        'ok'    => false,
        'error' => $e->getMessage(),
    ]);
}
exit;
