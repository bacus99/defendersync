<?php

/**
 * DefenderSync — one AI agent install: detail, device, MCP servers, same agent elsewhere.
 */

// No include of GLPI's inc/includes.php: the kernel has already booted before a plugin script runs (GLPI 11 and 12); the relative path fails when the plugin lives in a marketplace directory outside the GLPI root.

Session::checkRight(PluginDefendersyncAgent::$rightname, READ);

$id    = (int) ($_GET['id'] ?? 0);
$agent = new PluginDefendersyncAgent();

// Unknown id, or a row outside the user's entities: 404 through the GLPI 11 HTTP exception.
if ($id <= 0 || !$agent->getFromDB($id) || !$agent->canViewItem()) {
    throw new \Glpi\Exception\Http\NotFoundHttpException();
}

Html::header(
    PluginDefendersyncAgent::getTypeName(1),
    $_SERVER['PHP_SELF'],
    'assets',
    'PluginDefendersyncAgent'
);

$agent->showAgent();

Html::footer();
