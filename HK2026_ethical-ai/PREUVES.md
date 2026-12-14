# Preuves — équipe ethical-ai

Essais du 14 décembre 2026 sur une pile locale isolée avec FastAPI, PostgreSQL 16.16, TimescaleDB 2.18.2 et trois processus MinIO de la version du 22 avril 2025. Les clients utilisent les données synthétiques du kit et des secrets DEV temporaires. Le quota partagé était de deux CPU. Les essais d’API et de stockage ont été réalisés hors Compose. Les éléments non constatés et les objectifs manqués restent ouverts.

Les fichiers cités se trouvent dans [preuves/](preuves/). Les séries de mesures sont des instantanés successifs. Les volumes de données augmentent au fil des essais. Le test de rétention additionnel a supprimé un événement expiré de 26 heures en préservant des lignes fraîches. Une exécution de la politique native avait échoué sur cette installation locale de TimescaleDB. Le balayage de secours a été testé séparément.

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
  - Le build des deux services Python avec --pull=false a réussi. La configuration contient 12 services. L’environnement de test n’a pas le jeu complet des images Docker.
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  - GET /health et contrôle du schéma, HTTP 200 healthy pour les quatre dépendances. Voir preuves/live.json et corpus.txt.
- [ ] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
  - Lecture anonyme configurée. L’ouverture dans le navigateur reste à observer sur la pile complète.
- [ ] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
  - Les sept fichiers du jury et la War Room ont été lus. Les neuf requêtes SQL ont réussi sous le compte limité. Voir preuves/dashboards.txt. Le rendu graphique reste à contrôler.
- [x] les tests de `api/tests` passent
  - python -m pytest -q api/tests a réussi 16 tests sans omission, dont les six fichiers de vecteurs. Voir preuves/pytest.txt. L’autotest du kit a réussi ses 16 contrôles dans preuves/self.json.
- [x] un lot du générateur arrive sur `/ingest/batch`
  - Le générateur DEV officiel a construit des lots frais de 1, 7 et 500 événements. Les trois envois ont reçu 202. Voir aussi les 60 lots de 500 dans preuves/short2.json.
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme
  - La procédure de réinitialisation est dans le README. Sa maîtrise individuelle reste à confirmer par l’équipe.

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  - Le lot DEV frais du test de confidentialité a donné HTTP 202. Voir preuves/privacycheck.txt.
- [x] chaque lot fautif de `sample-corpus` reçoit le code attendu
  - python phase1_check.py --corpus sur la pile de test, dans l’ordre 202, 202, 202, 403, 202, 409, 429, 422. Les dates d’enveloppe ont été actualisées avec +300 s pour le cas 08. Les identifiants ont été renouvelés en préservant la paire 05/06. Les événements signés sont inchangés. Voir preuves/corpus.json.
- [x] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
  - PoW et hash invalides donnent 429. Structure et PoW invalides donnent 422. Voir preuves/corpus.txt et test_canonical_admission_and_order.
- [x] un lot signé correctement mais avec une autre clé est refusé en `403`
  - Signature valide avec une autre paire P-256 générée pour le test, résultat 403 key. Voir preuves/corpus.txt.
- [x] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
  - Cas 06 reçu après 05, HTTP 409. Les deux écarts de −300 s et +300 s ont rendu 422. Les limites strictes à ±120 s sont aussi testées. Voir preuves/corpus.txt.
- [x] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
  - Les trois identifiants des lots refusés seuls ont donné chacun 0 ligne Hot, 0 maillon, 0 objet. Pour 12 soumissions simultanées du même lot, 1 acceptation et 11 rejets, un maillon et seulement ses deux événements. Quatre refus sur le corpus ont produit quatre lignes de rejet. Voir preuves/corpus.txt et race-final.txt.
- [x] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
  - Sur l’API, 6 bits à 20 000 événements puis 8 à 20 500, seuil atteint en 0,795 s. Retour à 6 observé 0,306 s après le pic. Voir preuves/window.txt.
- [ ] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
  - Les métriques HTTP ont été mesurées. La variation dans Grafana reste à vérifier.
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple
  - Vérifier les panneaux sur A, B et D pendant les essais.

## Partie 3 — Nettoyer, ranger, prouver

- [ ] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
  - Aucune valeur personnelle du cas 03 retrouvée dans les tables examinées, les trois objets ou le journal de l’API. Le contrôle de docker compose logs sur les 12 services reste ouvert.
- [x] aucun secret des lots de test ne se retrouve en clair, nulle part
  - Les huit messages de fuite ont été masqués. Aucun marqueur secret du jeu DEV trouvé dans les lignes, les trois réplicas ni le journal de l’API. La requête fournie de l’exporteur donne 0 suspect sur 8 pour le cas 03 et 0 sur 20 000 lors du contrôle élargi. Voir preuves/privacycheck.txt et extra.txt.
- [x] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
  - Sur les quatre lots acceptés du corpus, 49 lignes Hot et quatre maillons. Copies identiques et manifestes conformes, délai maximal initial de 179 ms. Sur 101 lots concurrents, maximum de 2,015 s. Sur 121 lots de 500 hors réparation, maximum de 2,202 s arrondi par excès. Au bilan, 835 lots dans chaque nœud et aucun écart de comptage. Voir preuves/corpus.txt, race-final.txt et archive-summary.txt. Le champ synced_at d’une réparation plus tardive mesure l’âge du lot à la réparation, pas le délai de la première livraison.
- [x] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
  - Recalcul indépendant en Python avec json.dumps, clés triées, et hashlib.sha256 sur les événements, les paires binaires et les champs de garde. Concordance du corpus et du lot déclarant 8 bits quand le serveur en exigeait 6. Voir preuves/corpus.txt.
- [x] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
  - 100 identifiants distincts soumis en parallèle, 100 HTTP 202. SELECT count(*), count(DISTINCT previous_hash), count(DISTINCT current_hash) FROM custody a donné 826, 826, 826. Recalcul des 826 liens réussi. Voir preuves/race-final.txt.
- [x] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
  - Sur les versions protégées du lot synthétique et des deux manifestes, les quatre tentatives de suppression de version par le compte racine de test ont été refusées, octets préservés. Mode COMPLIANCE, durée de 365 jours. Voir preuves/extra.txt et corpus.txt.
- [ ] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
  - Schéma validé sur l’API réelle. Les zones Grafana restent à observer.
- [ ] tableau de bord G : « secrets suspects restés en clair » reste à 0
  - La requête SQL de l’exporteur donne 0 suspect. Contrôler aussi le panneau G.

## Partie 4 — Détecter et réparer

- [x] un octet modifié dans un objet N1 : incident en moins de 15 s
  - Un octet et les métadonnées N1 ont changé immédiatement après un contrôle. Sur une population de 831 lots, incident observé après 4,76 s. Voir preuves/verify-final.txt.
- [x] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
  - Restauration autonome en 1,611 s sur l’essai dédié. Octets de nouveau identiques, nouvelle version N1 enregistrée, entrées integrity_incident et restore, source N2, aucun incident ouvert. Voir preuves/recovery-final.txt et archive-summary.txt.
- [ ] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
  - N2 coupé localement, quatre 202 et statut degraded. La jauge est passée à 0 en 0,42 s. Le délai d’affichage Grafana reste à chronométrer.
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  - Après redémarrage du processus MinIO N2 de test, les quatre tâches ont été vidées en 2,231 s. Archives et manifestes identiques, zone de transit vide et santé rétablie. Voir preuves/recovery-final.txt.
- [x] âge de la dernière vérification sous 15 s
  - Dix-sept lectures espacées d’une seconde de GET /integrity/status, âge maximal observé de 4,386 s. Voir preuves/final-checks.txt.
- [ ] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais
  - Contrôler le rendu de C et F pendant la panne et la restauration.

## Partie 5 — Enquêter sans surveiller

- [x] sans rôle, dossier ou justification : `403` et une ligne d'audit
  - Chacun des trois en-têtes omis séparément a produit 403. Un motif court a aussi produit 403. Les refus sont présents dans audit_log. Voir preuves/privacycheck.txt.
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  - HTTP 200, contenu masqué et schéma forensic-proof vérifié. Neuf modes de recherche testés. Chemins Merkle recalculés depuis les originaux, y compris une feuille impaire. Voir preuves/privacycheck.txt.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  - Avec A seule, résultat masqué. Avec A et B, seulement les deux IP synthétiques déchiffrées et lignes forensic_decrypt constatées. Voir preuves/privacycheck.txt.
- [x] export massif refusé
  - Demande limit=501 refusée en 429. Cinq lectures de 100 résultats dans le même dossier ont réussi, la sixième a reçu 429. Voir preuves/extra.txt.
- [x] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
  - Clé enveloppée NULL et date renseignée. Lecture avec les deux approbations devenue [ERASED], autre sujet encore lisible. Empreintes identiques dans les trois nœuds, preuve Merkle inchangée et chaîne valide. Voir preuves/privacycheck.txt.
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  - HTTP 403 sans Bearer ou avec une seule approbation. HTTP 200 avec les trois autorisations. Statut passé de faux à vrai et audit filtré consultable. Voir preuves/privacycheck.txt.
- [ ] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
  - Recalcul indépendant de 56 lignes d’audit réussi, voir preuves/race-final.txt. Confirmer la zone 5 dans Grafana.
- [ ] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés
  - Les refus, l’export et l’effacement ont été enregistrés. Le tableau G reste à contrôler visuellement.

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
  - Objectif manqué. Essai court à cible de 15 000 sur 2 s, 60 lots de 500 acceptés en 6,336 s, débit 4 735,2 événements/s, p99 client 820,83 ms, 0/60 dans le seau serveur ≤ 50 ms. Voir preuves/short2.json. Les anciens essais de 60 s dans le dépôt ont aussi manqué la cible.
- [x] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
  - Essai local bref de 20 500 événements reçus en 0,795 s. 41 lots à PoW invalide ont reçu 429 et un lot légitime à 8 bits a reçu 202. GET /health en 1,3 ms, HTTP 200. Voir preuves/window.txt. La pointe complète du jury à 50 000 événements/s reste à éprouver.
- [ ] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
  - 14/14 et 15/15 séries présentes, voir preuves/privacycheck.txt et live.json. Les cinq zones restent à constater sur la pile complète.
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
  - L’alimentation visuelle des six épreuves et de la synthèse reste à contrôler.
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
  - Validateur public en ligne réussi 11/11 et préflight start réussi. Le préflight final signale les points ouverts dans ce document.
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
  - Le build de l’image Python a réussi. Le redémarrage des 12 services après extraction, sans réseau et en moins de cinq minutes, reste à mesurer.
- [x] `README.md` complet, aucun `.env` ni clé privée dans l'archive
  - Le README décrit les choix, commandes, limites et l’assistance utilisée. Inventaire du ZIP produit par remettre.py et contrôle public des fichiers sensibles. Aucun .env ni fichier de clé privée dans le rendu.
