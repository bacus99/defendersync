<?php

/**
 * DefenderSync — AJAX review action endpoint.
 * Accepts approve/reject actions for pending offboardings, and retry/dismiss
 * for approvals that ended in needs_attention (failed or interrupted).
 */

// No include of GLPI's inc/includes.php: the kernel has already booted before a plugin script runs (GLPI 11 and 12); the relative path fails when the plugin lives in a marketplace directory outside the GLPI root.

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

if (!in_array($action, ['approve', 'reject', 'retry', 'dismiss'], true) || $reviewId <= 0) {
    Session::addMessageAfterRedirect(__('Invalid review action', 'defendersync'), false, ERROR);
    Html::redirect(Config::getFormURL() . '?forcetab=PluginDefendersyncConfig$1');
}

try {
    if (PluginDefendersyncReview::handleAction($reviewId, $action)) {
        Session::addMessageAfterRedirect(__('Review action completed', 'defendersync'), true);
    } else {
        // false = the row is not in the state the action needs (already handled) or the claim was lost.
        Session::addMessageAfterRedirect(__('This review item was already handled or could not be claimed.', 'defendersync'), false, WARNING);
    }
} catch (Throwable $e) {
    Session::addMessageAfterRedirect($e->getMessage(), false, ERROR);
}

Html::redirect(Config::getFormURL() . '?forcetab=PluginDefendersyncConfig$1');
