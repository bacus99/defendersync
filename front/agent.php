<?php

/**
 * DefenderSync — AI agent inventory list (GLPI search engine).
 */

// No include of GLPI's inc/includes.php: the kernel has already booted before a plugin script runs (GLPI 11 and 12); the relative path fails when the plugin lives in a marketplace directory outside the GLPI root.

Session::checkRight(PluginDefendersyncAgent::$rightname, READ);

Html::header(
    PluginDefendersyncAgent::getTypeName(Session::getPluralNumber()),
    $_SERVER['PHP_SELF'],
    'assets',
    'PluginDefendersyncAgent'
);

// Run-health banner of the AI agent job (escaped inside the helper).
echo PluginDefendersyncAgentsync::runHealthBanner();

// Cross-link to the MCP server list (always built, whatever the menu shows).
echo '<div class="mb-2"><a class="btn btn-sm btn-outline-secondary" href="'
    . htmlspecialchars(PluginDefendersyncAgentmcp::getSearchURL()) . '">'
    . '<i class="ti ti-plug-connected me-1"></i>'
    . htmlspecialchars(__('AI agent MCP servers', 'defendersync')) . '</a></div>';

Search::show('PluginDefendersyncAgent');

Html::footer();
