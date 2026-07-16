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
];
