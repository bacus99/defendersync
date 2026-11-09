<?php

/**
 * DefenderSync — save the per-uninstall-model "Offboard from Defender" toggle.
 * Called via fetch() (FormData + _glpi_csrf_token) the instant the switch on
 * the PluginUninstallModel form is flipped. CSRF is validated by
 * CheckCsrfListener before this file runs.
 */

// No include of GLPI's inc/includes.php: the kernel has already booted before a plugin script runs (GLPI 11 and 12); the relative path fails when the plugin lives in a marketplace directory outside the GLPI root.

Session::checkLoginUser();

if (!Session::haveRight('config', UPDATE)) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Access denied']);
    exit;
}

header('Content-Type: application/json; charset=utf-8');

global $DB;

$plugin = new Plugin();
if (!$plugin->isInstalled('defendersync') || !$plugin->isActivated('defendersync')) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Plugin not active']);
    exit;
}

// Offboarding is parked (see setup.php) — the per-model toggle has no effect
// while disabled, so refuse writes rather than storing misleading state.
if (!PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Offboarding is disabled']);
    exit;
}

$modelId = (int) ($_POST['models_id'] ?? 0);
if ($modelId <= 0) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Missing models_id']);
    exit;
}

$enabled = !empty($_POST['enabled']);

try {
    PluginDefendersyncModelconfig::setEnabled($modelId, $enabled);
    echo json_encode(['ok' => true, 'enabled' => $enabled]);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['ok' => false, 'error' => $e->getMessage()]);
}
exit;
