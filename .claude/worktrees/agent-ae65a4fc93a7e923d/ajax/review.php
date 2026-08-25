<?php

/**
 * DefenderSync — AJAX review action endpoint.
 * Accepts approve/reject actions for pending offboardings.
 */

include('../../../inc/includes.php');

Session::checkLoginUser();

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

// Offboarding is parked (see setup.php) — an approve here would reach the
// Defender offboard API, so the endpoint is hard-blocked, not just unlisted.
// Form-POST endpoint: redirect with a message (raw JSON would render as text).
if (!PLUGIN_DEFENDERSYNC_OFFBOARDING_ENABLED) {
    Session::addMessageAfterRedirect(__('Offboarding is disabled in this build', 'defendersync'), false, ERROR);
    Html::redirect(Config::getFormURL() . '?forcetab=PluginDefendersyncConfig$1');
}

$action = strtolower((string) ($_POST['review_action'] ?? ''));
$reviewId = (int) ($_POST['review_id'] ?? 0);

if (!in_array($action, ['approve', 'reject'], true) || $reviewId <= 0) {
    Session::addMessageAfterRedirect(__('Invalid review action', 'defendersync'), false, ERROR);
    Html::redirect(Config::getFormURL() . '?forcetab=PluginDefendersyncConfig$1');
}

try {
    PluginDefendersyncReview::handleAction($reviewId, $action);
    Session::addMessageAfterRedirect(__('Review action completed', 'defendersync'), true);
} catch (Throwable $e) {
    Session::addMessageAfterRedirect($e->getMessage(), false, ERROR);
}

Html::redirect(Config::getFormURL() . '?forcetab=PluginDefendersyncConfig$1');
