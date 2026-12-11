<?php

/**
 * Per-uninstall-model "Offboard from Defender" toggle.
 *
 * Stores one row per PluginUninstallModel in glpi_plugin_defendersync_models.
 * Default is DISABLED (opt-in) — offboarding is destructive, so an admin must
 * explicitly enable it on each recycle model.
 *
 * The toggle is injected into the uninstall model's own form via the
 * "post_item_form" hook. It saves IMMEDIATELY when flipped, via ajax/savemodel.php
 * — NOT via the model's Save button. Reason: GLPI's CommonDBTM::update() only
 * fires the ITEM_UPDATE hook when a real DB column changed; our field is a
 * non-column "_"-prefixed input, so toggling it alone would never trigger a
 * save through the item hooks. (Verified against glpi src/CommonDBTM.php.)
 */
class PluginDefendersyncModelconfig
{
    // ------------------------------------------------------------------
    // Storage
    // ------------------------------------------------------------------

    public static function isEnabled(int $modelId): bool
    {
        global $DB;

        if ($modelId <= 0 || !$DB->tableExists('glpi_plugin_defendersync_models')) {
            return false;
        }

        $row = $DB->request([
            'SELECT' => ['enabled'],
            'FROM'   => 'glpi_plugin_defendersync_models',
            'WHERE'  => ['plugin_uninstall_models_id' => $modelId],
            'LIMIT'  => 1,
        ])->current();

        return $row ? (bool) $row['enabled'] : false;
    }

    public static function setEnabled(int $modelId, bool $enabled): void
    {
        global $DB;

        if ($modelId <= 0 || !$DB->tableExists('glpi_plugin_defendersync_models')) {
            return;
        }

        $exists = $DB->request([
            'SELECT' => ['id'],
            'FROM'   => 'glpi_plugin_defendersync_models',
            'WHERE'  => ['plugin_uninstall_models_id' => $modelId],
            'LIMIT'  => 1,
        ])->current();

        if ($exists) {
            $DB->update(
                'glpi_plugin_defendersync_models',
                ['enabled' => $enabled ? 1 : 0],
                ['id' => (int) $exists['id']]
            );
        } else {
            $DB->insert('glpi_plugin_defendersync_models', [
                'plugin_uninstall_models_id' => $modelId,
                'enabled'                    => $enabled ? 1 : 0,
            ]);
        }
    }

    // ------------------------------------------------------------------
    // Form injection (post_item_form hook)
    // ------------------------------------------------------------------

    /**
     * @param array $params GLPI passes ['item' => CommonDBTM, ...].
     */
    public static function showOnModelForm($params = []): void
    {
        if (!is_array($params) || !isset($params['item'])) {
            return;
        }
        $item = $params['item'];

        // Only on the uninstall plugin's model form, and only if it's loaded.
        if (!class_exists('PluginUninstallModel') || !($item instanceof PluginUninstallModel)) {
            return;
        }

        $modelId = (int) ($item->fields['id'] ?? 0);

        echo '<div class="card mt-3">';
        echo '<div class="card-header"><h3 class="card-title">'
            . '<i class="ti ti-shield-check me-2"></i>'
            . __('DefenderSync', 'defendersync')
            . '</h3></div>';
        echo '<div class="card-body">';

        if ($modelId <= 0) {
            // New model not yet saved — no id to attach the toggle to.
            echo '<div class="text-muted">'
                . __('Save this model first, then return here to enable Defender offboarding.', 'defendersync')
                . '</div>';
            echo '</div></div>';
            return;
        }

        $checked = self::isEnabled($modelId) ? 'checked' : '';

        echo '<div class="form-check form-switch">';
        echo '<input type="checkbox" class="form-check-input" role="switch" '
            . 'id="defendersync_model_toggle" value="1" ' . $checked . '>';
        echo '<label class="form-check-label" for="defendersync_model_toggle">'
            . __('Offboard the matching machine from Defender when this model is applied', 'defendersync')
            . '</label>';
        echo '</div>';
        echo '<div class="form-text text-muted">'
            . __('Matches by hostname (FQDN domain stripped). Respects the global dry-run setting in Setup > General > DefenderSync.', 'defendersync')
            . '</div>';
        echo '</div></div>';

        // Save immediately on toggle — independent of the model's Save button.
        $url      = Plugin::getWebDir('defendersync', true) . '/ajax/savemodel.php';
        $okMsg    = __('DefenderSync setting saved', 'defendersync');
        $failMsg  = __('Save failed: ', 'defendersync');
        // Printed through Html::scriptBlock() so GLPI adds its CSP nonce.
        ob_start();
        ?>
        (function () {
            var cb = document.getElementById('defendersync_model_toggle');
            if (!cb) { return; }
            cb.addEventListener('change', function () {
                var sw = this;
                var fd = new FormData();
                fd.append('_glpi_csrf_token', getAjaxCsrfToken());
                fd.append('models_id', <?= json_encode((string) $modelId) ?>);
                fd.append('enabled', sw.checked ? '1' : '0');

                fetch(<?= json_encode($url) ?>, { method: 'POST', body: fd, credentials: 'same-origin' })
                    .then(function (r) { return r.json(); })
                    .then(function (j) {
                        if (j.ok) {
                            glpi_toast_info(<?= json_encode($okMsg) ?>);
                        } else {
                            sw.checked = !sw.checked; // revert UI to real state
                            var d = document.createElement('div');
                            d.textContent = String(j.error || '');
                            glpi_toast_error(<?= json_encode($failMsg) ?> + d.innerHTML);
                        }
                    })
                    .catch(function (e) {
                        sw.checked = !sw.checked;
                        glpi_toast_error(<?= json_encode($failMsg) ?> + 'network');
                        console.error('DefenderSync model save error:', e);
                    });
            });
        })();
        <?php
        echo Html::scriptBlock((string) ob_get_clean());
    }
}
