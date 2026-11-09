<?php

/**
 * DefenderSync — direct browser access to config.
 * Redirects to the DefenderSync tab on Setup > General.
 * Saving is handled by ajax/save.php.
 */

// No include of GLPI's inc/includes.php: the kernel has already booted before a plugin script runs (GLPI 11 and 12); the relative path fails when the plugin lives in a marketplace directory outside the GLPI root.

Html::redirect(Config::getFormURL() . '?forcetab=PluginDefendersyncConfig$1');
