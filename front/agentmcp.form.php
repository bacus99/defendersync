<?php

/**
 * DefenderSync — one AI agent MCP server row: detail + same MCP server elsewhere.
 */

// No include of GLPI's inc/includes.php: the kernel has already booted before a plugin script runs (GLPI 11 and 12); the relative path fails when the plugin lives in a marketplace directory outside the GLPI root.

Session::checkRight(PluginDefendersyncAgentmcp::$rightname, READ);

$id  = (int) ($_GET['id'] ?? 0);
$mcp = new PluginDefendersyncAgentmcp();

// Unknown id, or a row outside the user's entities: 404 through the GLPI 11 HTTP exception.
if ($id <= 0 || !$mcp->getFromDB($id) || !$mcp->canViewItem()) {
    throw new \Glpi\Exception\Http\NotFoundHttpException();
}

Html::header(
    PluginDefendersyncAgentmcp::getTypeName(1),
    $_SERVER['PHP_SELF'],
    'assets',
    'PluginDefendersyncAgentmcp'
);

$mcp->showMcp();

Html::footer();
