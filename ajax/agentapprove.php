<?php

/**
 * DefenderSync — AJAX one-shot approval of a refused AI agent absent marking (1.4.0).
 * Records agent_absent_approve_count; the next agent sync applies it once,
 * only if its pending count still matches, then clears it.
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

// count: the pending number shown on the page, digits only, 1..1000000.
$count = $_POST['count'] ?? '';
if (
    !is_string($count) || $count === '' || strlen($count) > 7 || !ctype_digit($count)
    || (int) $count < 1 || (int) $count > 1000000
) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Bad request']);
    exit;
}

try {
    if (PluginDefendersyncAgentsync::approveAbsentOnce((int) $count)) {
        echo json_encode([
            'ok'      => true,
            'message' => __('Approval recorded; it applies once, at the next agent sync.', 'defendersync'),
        ]);
    } else {
        http_response_code(409);
        echo json_encode([
            'ok'    => false,
            'error' => __('Nothing to approve, dry run is on, or the pending count changed; reload the page.', 'defendersync'),
        ]);
    }
} catch (Throwable $e) {
    try {
        Toolbox::logInFile('defendersync', '[DefenderSync AI agents] Approve absent marking: unexpected error ' . get_class($e) . "\n", true);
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
