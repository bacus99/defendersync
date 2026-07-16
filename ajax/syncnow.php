<?php

/**
 * DefenderSync — on-demand sync of ONE item (Computer or NetworkEquipment)
 * from its Defender Security tab ("Sync now" button). Called via fetch()
 * with FormData + _glpi_csrf_token; CSRF is validated by CheckCsrfListener
 * before this runs.
 *
 * This deliberately calls the Defender API — it is an explicit, user-driven
 * refresh of the local cache, not a page render.
 */

include('../../../inc/includes.php');

Session::checkLoginUser();

if (!Session::haveRight('plugin_defendersync_security', READ)) {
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

$itemtype = (string) ($_POST['itemtype'] ?? '');
$itemsId  = (int) ($_POST['items_id'] ?? 0);
if ($_SERVER['REQUEST_METHOD'] !== 'POST'
    || $itemsId <= 0
    || !isset(PluginDefendersyncSync::SUPPORTED_ITEMTYPES[$itemtype])) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Bad request']);
    exit;
}

// A manual sync makes many Defender API round-trips (token, machine match,
// paged findings, paged evidence) — don't let the default 30s PHP limit kill
// the request mid-run (the browser then sees a dead connection: "network").
@set_time_limit(300);

try {
    $matched = PluginDefendersyncSync::syncOne($itemtype, $itemsId);
    echo json_encode(['ok' => true, 'matched' => $matched]);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode(['ok' => false, 'error' => $e->getMessage()]);
}
exit;
