<?php

/**
 * DefenderSync — direct browser access to config.
 * Redirects to the DefenderSync tab on Setup > General.
 * Saving is handled by ajax/save.php.
 */

include('../../../inc/includes.php');

Html::redirect(Config::getFormURL() . '?forcetab=PluginDefendersyncConfig$1');
