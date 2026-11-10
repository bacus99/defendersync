<?php
$lang['defendersync'] = [
    'DefenderSync Configuration'                     => 'Configuration DefenderSync',
    'Microsoft Defender for Endpoint'                => 'Microsoft Defender for Endpoint',
    'API URL'                                        => 'URL de l\'API',
    'Tenant ID'                                      => 'ID du locataire (tenant)',
    'Client ID (application ID)'                     => 'ID client (ID d\'application)',
    'Client secret'                                  => 'Secret client',
    'Leave blank to keep existing secret'            => 'Laisser vide pour conserver le secret actuel',
    'Verify SSL certificate'                         => 'Vérifier le certificat SSL',
    'Dry-run mode (log only, do not offboard)'       => 'Mode simulation (journal uniquement, sans retrait)',
    'Connection settings'                            => 'Paramètres de connexion',
    'Logs:'                                          => 'Journaux :',
    'DefenderSync: '                                 => 'DefenderSync : ',
    'Configuration updated successfully'             => 'Configuration enregistrée',
    'Save failed: '                                  => 'Échec de l\'enregistrement : ',
    'Test connection'                                => 'Tester la connexion',
    'Test failed: '                                  => 'Échec du test : ',
    'Test failed — check server logs.'               => 'Échec du test — vérifier les journaux serveur.',
    'Defender API access validated successfully'     => 'L\'accès à l\'API Defender a été validé avec succès',
    'Please complete the tenant ID, client ID, and client secret.' => 'Veuillez renseigner l\'ID du locataire, l\'ID client et le secret client.',
    'Proof'                                          => 'Preuve',
    'Pending approvals'                              => 'Approbations en attente',
    'Approve'                                        => 'Approuver',
    'Reject'                                         => 'Rejeter',
    'Review action completed'                        => 'Action de revue effectuée',
    'Enable approval queue before offboarding'       => 'Activer la file d\'approbation avant le retrait',
    'Offboarding is disabled in this build — only the findings sync is active.'
        => 'Le retrait (offboarding) est désactivé dans cette version — seule la synchronisation des vulnérabilités est active.',
    'Offboarding is disabled in this build'          => 'Le retrait (offboarding) est désactivé dans cette version',
    'Save failed — check server logs.'               => 'Échec de l\'enregistrement — voir les journaux serveur.',
    'Offboard the matching machine from Defender when this model is applied'
        => 'Retirer (offboard) la machine correspondante de Defender lorsque ce modèle est appliqué',
    'Matches by hostname (FQDN domain stripped). Respects the global dry-run setting in Setup > General > DefenderSync.'
        => 'Correspondance par nom d\'hôte (domaine FQDN retiré). Respecte le mode simulation global dans Configuration > Général > DefenderSync.',
    'Sensor health'                                   => 'État du capteur',
    'Onboarding status'                               => 'Statut d\'intégration',
    'Operating system'                                => 'Système d\'exploitation',
    'Device value'                                    => 'Valeur de l\'appareil',
    'Defender sensor status is "%s" — exposure and findings data below may be stale until it reports again.'
        => 'L\'état du capteur Defender est « %s » — les données d\'exposition et de vulnérabilités ci-dessous peuvent être obsolètes tant qu\'il n\'aura pas signalé à nouveau.',
    'Sync these itemtypes'                            => 'Synchroniser ces types d\'éléments',
    'Computers'                                        => 'Ordinateurs',
    'Network equipment'                                => 'Équipements réseau',
    'Network devices (routers, switches) only appear in Defender if Authenticated network scans (SNMP) are configured on your tenant — otherwise they will consistently show "no match".'
        => 'Les équipements réseau (routeurs, commutateurs) n\'apparaissent dans Defender que si les analyses réseau authentifiées (SNMP) sont configurées sur votre tenant — sinon ils afficheront systématiquement « aucune correspondance ».',
    'Items per cron run (0 = all)'                    => 'Éléments par exécution du cron (0 = tous)',
    'With a batch size set, each run works through one itemtype at a time, continuing where the previous run stopped and moving to the next itemtype after a full pass — polite on the API rate limits.'
        => 'Avec une taille de lot définie, chaque exécution traite un type d\'élément à la fois, reprenant où l\'exécution précédente s\'est arrêtée et passant au type suivant après un passage complet — ménage les limites de débit de l\'API.',
    'Affected items (%d)'                             => 'Éléments affectés (%d)',
    'No item is currently linked to this vulnerability.'
        => 'Aucun élément n\'est actuellement lié à cette vulnérabilité.',
    // Bandeau d'etat des executions (1.3.0), onglet Securite, pages de vulnerabilites et page de configuration.
    // Les formes plurielles ('%d minute' / '%d minutes', heures, jours) sont des appels _n() et
    // ne peuvent pas etre exprimees dans ce tableau plat.
    '%s: no completed run has been recorded yet.' => '%s : aucune exécution terminée n\'a encore été enregistrée.',
    '%s: the last successful run was %s ago.' => '%s : la dernière exécution réussie date d\'il y a %s.',
    '%s: a run started and never finished (killed or timed out).' => '%s : une exécution a démarré sans jamais se terminer (interrompue ou expirée).',
    'Started at %s.' => 'Démarrée le %s.',
    '%s: the latest run finished with errors (partial).' => '%s : la dernière exécution s\'est terminée avec des erreurs (partielle).',
    '%s: the latest run was aborted.' => '%s : la dernière exécution a été interrompue.',
    '%s: the latest run failed.' => '%s : la dernière exécution a échoué.',
    'Last success: %s ago.' => 'Dernière réussite : il y a %s.',
    // File d'approbation : prises en charge en cours / en echec (1.3.0), page de configuration. Le retrait est suspendu.
    'Offboarding in progress. If it stays here for more than 30 minutes it moves to "needs attention".' => 'Retrait en cours. S\'il reste ici plus de 30 minutes, il passe à « à traiter ».',
    'Needs attention: the offboarding failed or was interrupted. Check the Defender console before retrying.' => 'À traiter : le retrait a échoué ou a été interrompu. Vérifiez la console Defender avant de réessayer.',
    'Retry' => 'Réessayer',
    'Dismiss' => 'Ignorer',
    '%d offboarding approval(s) in progress or needing attention.' => '%d approbation(s) de retrait en cours ou à traiter.',
    'This review item was already handled or could not be claimed.' => 'Cet élément de revue a déjà été traité ou n\'a pas pu être pris en charge.',
];
