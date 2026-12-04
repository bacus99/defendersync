<?php

/**
 * DefenderSync — AI agent MCP server list (GLPI search engine).
 */

// No include of GLPI's inc/includes.php: the kernel has already booted before a plugin script runs (GLPI 11 and 12); the relative path fails when the plugin lives in a marketplace directory outside the GLPI root.

Session::checkRight(PluginDefendersyncAgentmcp::$rightname, READ);

Html::header(
    PluginDefendersyncAgentmcp::getTypeName(Session::getPluralNumber()),
    $_SERVER['PHP_SELF'],
    'assets',
    'PluginDefendersyncAgentmcp'
);

// Run-health banner of the AI agent job (escaped inside the helper).
echo PluginDefendersyncAgentsync::runHealthBanner();

// Back to the agent list (always built, whatever the menu shows).
echo '<div class="mb-2"><a class="btn btn-sm btn-outline-secondary" href="'
    . htmlspecialchars(PluginDefendersyncAgent::getSearchURL()) . '">'
    . '<i class="ti ti-robot me-1"></i>'
    . htmlspecialchars(__('AI agents', 'defendersync')) . '</a></div>';

Search::show('PluginDefendersyncAgentmcp');

Html::footer();
