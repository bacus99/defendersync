<?php

/**
 * Profile integration — adds a "DefenderSync" tab to GLPI profiles so admins can
 * grant the read-only "Security findings" right independently of the catch-all
 * `config` right. The Computer › Defender Security tab is gated by this right.
 *
 * Right pattern mirrors the shared convention (see tasksmanager Profile).
 */
class PluginDefendersyncProfile extends CommonDBTM
{
    /** Right persisted in glpi_profilerights.name — READ = may view findings. */
    public const RIGHT_SECURITY = 'plugin_defendersync_security';

    /** Right for the global vulnerability list (menu + search + item pages). */
    public const RIGHT_VULNERABILITY = 'plugin_defendersync_vulnerability';

    /**
     * Right for the AI agent inventory (1.4.0): Assets > AI agents, AI agent
     * MCP servers, their item pages and the Computer > AI agents tab.
     */
    public const RIGHT_AGENT = 'plugin_defendersync_agent';

    /** All plugin rights, in display order. */
    public const ALL_RIGHTS = [self::RIGHT_SECURITY, self::RIGHT_VULNERABILITY, self::RIGHT_AGENT];

    /** Editing the rights matrix itself requires GLPI's own `profile` right. */
    public static $rightname = 'profile';

    public static function getTypeName($nb = 0): string
    {
        return __('DefenderSync', 'defendersync');
    }

    public static function getIcon(): string
    {
        return 'ti ti-shield-check';
    }

    /**
     * The plugin rights and the granular permissions each exposes. Findings are
     * a read-only view, so we expose READ only.
     */
    public static function getAllRights(): array
    {
        return [
            [
                'itemtype' => 'PluginDefendersyncSecurity',
                'label'    => __('Security findings (Computer / Network equipment tab)', 'defendersync'),
                'field'    => self::RIGHT_SECURITY,
                'rights'   => [
                    READ => __('Read'),
                ],
            ],
            [
                'itemtype' => 'PluginDefendersyncVulnerability',
                'label'    => __('Vulnerability list (global view)', 'defendersync'),
                'field'    => self::RIGHT_VULNERABILITY,
                'rights'   => [
                    READ => __('Read'),
                ],
            ],
            [
                'itemtype' => 'PluginDefendersyncAgent',
                'label'    => __('AI agent inventory', 'defendersync'),
                'field'    => self::RIGHT_AGENT,
                'rights'   => [
                    READ => __('Read'),
                ],
            ],
        ];
    }

    public function getTabNameForItem(CommonGLPI $item, $withtemplate = 0)
    {
        if ($item->getType() === 'Profile') {
            return self::createTabEntry(
                self::getTypeName(),
                0,
                $item::class,
                self::getIcon()
            );
        }
        return '';
    }

    public static function displayTabContentForItem(CommonGLPI $item, $tabnum = 1, $withtemplate = 0): bool
    {
        if ($item->getType() === 'Profile') {
            (new self())->displayRightsForm((int) $item->getID());
        }
        return true;
    }

    /**
     * Render the rights matrix for one profile.
     */
    public function displayRightsForm(int $profiles_id): bool
    {
        if (!self::canView()) {
            return false;
        }

        $canedit = Session::haveRightsOr(self::$rightname, [CREATE, UPDATE, PURGE]);

        $profile = new Profile();
        $profile->getFromDB($profiles_id);

        echo '<form method="post" action="' . htmlspecialchars(Profile::getFormURL()) . '">';

        $profile->displayRightsChoiceMatrix(self::getAllRights(), [
            'canedit'       => $canedit,
            'default_class' => 'tab_bg_2',
        ]);

        if ($canedit) {
            echo '<div class="text-center mt-3">';
            echo Html::hidden('id', ['value' => $profiles_id]);
            echo Html::submit(__('Save'), ['name' => 'update', 'class' => 'btn btn-primary']);
            echo '</div>';
            Html::closeForm();
        } else {
            echo '</form>';
        }

        return true;
    }

    /**
     * Install — declare every plugin right and grant READ to the super-admin
     * profile (default id 4) so the installing admin can use them immediately.
     * Idempotent: only inserts rows for profiles that don't already have the
     * right (also backfills profiles created after a previous install).
     */
    public static function install(): void
    {
        global $DB;

        if (!$DB->tableExists('glpi_profilerights')) {
            return;
        }

        foreach (self::ALL_RIGHTS as $right) {
            $existing = [];
            foreach ($DB->request([
                'SELECT' => ['profiles_id'],
                'FROM'   => 'glpi_profilerights',
                'WHERE'  => ['name' => $right],
            ]) as $row) {
                $existing[(int) $row['profiles_id']] = true;
            }

            if (empty($existing)) {
                ProfileRight::addProfileRights([$right]);
            } else {
                // Backfill profiles created after the first install.
                foreach ($DB->request(['SELECT' => ['id'], 'FROM' => 'glpi_profiles']) as $p) {
                    $pid = (int) $p['id'];
                    if (!isset($existing[$pid])) {
                        $DB->insert('glpi_profilerights', [
                            'profiles_id' => $pid,
                            'name'        => $right,
                            'rights'      => 0,
                        ]);
                    }
                }
            }

            // Grant READ to super-admin (default profile id 4) if present.
            $DB->update(
                'glpi_profilerights',
                ['rights' => READ],
                ['profiles_id' => 4, 'name' => $right]
            );
        }
    }

    public static function uninstall(): void
    {
        ProfileRight::deleteProfileRights(self::ALL_RIGHTS);
    }
}
