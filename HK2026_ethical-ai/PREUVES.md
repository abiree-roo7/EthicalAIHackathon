# Preuves — équipe ethical-ai

Cochez un point (`- [x]`) seulement quand vous l'avez **constaté**, et écrivez sa preuve juste en dessous : commande lancée et résultat, requête SQL, capture (fichier dans `preuves/`). Le jury refait les mêmes vérifications.

## Partie 1 — Démarrer le socle

- [ ] `docker compose up -d --pull never` démarre les 12 services, réseau coupé
- [x] `GET /health` répond `healthy` avec `hot`, `n1`, `n2`, `n3`
  - Requête HTTP locale et validateur public : HTTP 200, quatre dépendances en état healthy.
- [ ] Grafana s'ouvre sur `http://localhost:${HK_GRAFANA_PORT}` sans mot de passe
- [ ] Grafana s'ouvre sur la Synthèse du jury ; les 6 tableaux de bord des épreuves sont présents
- [ ] les tests de `api/tests` passent
- [x] un lot du générateur arrive sur `/ingest/batch`
  - Générateur officiel, lot c04e6faa-2db7-4fc4-a92f-b2f46eb2c4b8 : 25 événements acceptés.
- [ ] chaque membre de l'équipe sait réinitialiser la plateforme

## Partie 2 — Recevoir les lots sans se faire tromper

- [x] un lot valide du générateur est accepté (`202`)
  - Le lot synthétique de 25 événements a reçu HTTP 202.
- [ ] chaque lot fautif de `sample-corpus` reçoit le code attendu
- [ ] un lot qui cumule plusieurs défauts reçoit le code du premier contrôle raté
- [ ] un lot signé correctement mais avec une autre clé est refusé en `403`
- [ ] un rejeu est refusé en `409`, un lot décalé de 5 min en `422`
- [ ] après chaque refus : aucune ligne dans `events` ni `custody`, aucun objet MinIO, une ligne dans `rejections`
- [ ] au-delà de 20 000 événements/s, `hk_pow_difficulty` passe à 8 en moins de 2 s, puis revient à 6
- [ ] les 6 métriques de la partie, `hk_rejections_total{cause}` et `hk_pow_window_events` bougent dans Grafana
- [ ] tableaux de bord A, B et D : aucune case « pas de mesure » dans la lecture simple

## Partie 3 — Nettoyer, ranger, prouver

- [ ] aucune IP, aucun `subject_id`, aucun `actor` en clair dans `events`, N1, N2, N3 ni dans `docker compose logs`
- [ ] aucun secret des lots de test ne se retrouve en clair, nulle part
- [ ] chaque lot accepté a 1 ligne `custody`, ses lignes `events` et un objet dans N1, N2 et N3 en moins de 5 s
- [ ] racine Merkle et `current_hash` recalculés à la main identiques aux nôtres
- [ ] après 100 lots envoyés en parallèle, la chaîne n'a aucune branche
- [ ] suppression ou écrasement d'un objet N2/N3 avec le compte root refusé
- [ ] `/storage/status` répond selon le schéma ; zones 3 et 4 de Grafana alimentées
- [ ] tableau de bord G : « secrets suspects restés en clair » reste à 0

## Partie 4 — Détecter et réparer

- [ ] un octet modifié dans un objet N1 : incident en moins de 15 s
- [ ] objet N1 réparé depuis N2 sans action humaine ; incident clos dans l'audit
- [ ] N2 arrêté : ingestion sans `5xx`, N2 indisponible visible dans Grafana en moins de 30 s
- [x] N2 relancé : objets manquants rattrapés en moins de 2 min
  - test-n2-recovery.py : trois réplicas observés 3,22 s après le retour de N2.
- [ ] âge de la dernière vérification sous 15 s
- [ ] tableaux de bord C et F : toutes les cases de la lecture simple alimentées pendant ces essais

## Partie 5 — Enquêter sans surveiller

- [ ] sans rôle, dossier ou justification : `403` et une ligne d'audit
- [x] avec les trois en-têtes : résultat masqué, preuve Merkle valide, historique de garde
  - Recherche du journal abfe71f1-2595-4a69-b7e2-23bc10da1176 : contenu masqué, preuve valide, garde retournée.
- [x] une seule approbation : pas de contenu déchiffré ; deux : contenu déchiffré, audité
  - Sur le même journal, une approbation a laissé le masque. Deux ont révélé les IP synthétiques et généré une entrée forensic_decrypt.
- [ ] export massif refusé
- [ ] après effacement : données du sujet illisibles partout, Merkle et chaîne de garde toujours valides
- [x] l'effacement exige les deux approbations et laisse une preuve consultable
  - Essai crypto-effacement ci-dessous : HTTP 403 avec une approbation, HTTP 200 et preuve auditée avec les deux.
- [ ] chaîne `audit_log` recalculée intacte ; zone 5 de Grafana alimentée
- [ ] tableau de bord G : accès refusés, exports bloqués, personnes effacées, « journal d'audit intact » affichés

## Partie 6 — Tenir la charge et remettre

- [ ] 60 s à 15 000 événements/s : zéro `500`, zéro lot légitime perdu, p99 ≤ 50 ms
- [ ] pic au-delà de 20 000 événements/s : lots légitimes acceptés, PoW invalides refusés en `429`, `/health` en moins d'1 s
- [ ] les 14 métriques obligatoires et les 15 de tableau de bord exposées ; les 5 zones de la War Room avec des données réelles
- [ ] la Synthèse et les 6 tableaux de bord des épreuves alimentés pendant nos essais (aucune case « pas de mesure »)
- [ ] `validate.py --base-url` et `preflight-submission.py --stage final` : PASS
- [ ] archive décompressée dans un dossier neuf : démarre réseau coupé, `healthy` en moins de 5 min
- [ ] `README.md` complet, aucun `.env` ni clé privée dans l'archive

## Essai local sur Lexar — crypto-effacement

Le 14 décembre 2026 à 16:27 UTC, un lot synthétique d’un événement a été accepté avec HTTP 202. Lot `7dfa2245-5606-43dc-b0a3-82ee3a804cc9`, journal `624537d5-2167-4c7a-8383-859b3bca96af`.

- La recherche avec deux approbations a d’abord retourné les deux adresses IP synthétiques attendues.
- Une tentative d’effacement avec le jeton jury et une seule approbation a reçu HTTP 403. Le statut est resté actif.
- Avec le jeton jury et les deux approbations, l’effacement a reçu HTTP 200, le statut a indiqué `erased: true`, et une entrée d’audit de succès a référencé la clé détruite.
- Après effacement, la recherche avec les deux approbations a retourné `[ERASED]`. La preuve Merkle est restée identique et valide, la garde signalée valide et les trois réplicas présents.

Vérification effectuée via les routes publiques locales. La lecture directe et la comparaison octet par octet des objets MinIO restent à vérifier.

## Essai local sur Lexar — indisponibilité et rattrapage N2

Commande : `python3 test-n2-recovery.py`. Résultat : PASS. Le lot synthétique `0482c169-9b43-42ef-abac-17ee7b714eac` a reçu HTTP 202 lorsque N2 était arrêté. Après redémarrage, N2 est redevenu disponible et les trois réplicas ont été signalés en **3,22 s**. La preuve Merkle est restée valide. Cet essai vérifie le rattrapage d’un lot pendant une indisponibilité contrôlée à partir des interfaces de l’application.

## Essai isolé — réparation N1

Le service Storage._verify_one a été exécuté avec un adaptateur mémoire et un N1 contenant des octets synthétiques différents de leur empreinte attendue. Le service a ouvert et audité l’incident, réécrit exactement les octets valides de N2 et clos l’incident. Avec un N2 invalide, il a refusé la réécriture. Aucun objet MinIO en production de test n’a été modifié par cet essai isolé. La restauration de bout en bout reste à vérifier.

## Charge locale — objectif 15 000 événements/s

Le générateur officiel a tenté 1 800 lots de 500 événements sur une fenêtre cible de 60 s. La requête de charge a duré 114,952 s : HTTP 202 pour 232 lots, HTTP 422 pour 1 568, soit 1 009,1 événements acceptés/s. Le p99 client des lots acceptés était de 9 161,23 ms. Côté serveur, aucun des 232 échantillons de latence d’ingestion n’était inférieur ou égal à 50 ms, et le p99 se situait au-delà du dernier seau fini. Objectif de charge : ÉCHEC. Rapport : load-test-15000.json.

## Candidat optimisé — vérification locale

La validation réutilise les octets canoniques pour contrôler la signature et calculer les feuilles Merkle. L’ingestion utilise un seul bloc COPY CSV par table et réutilise les résultats de pseudonymisation et de détection des secrets à l’intérieur d’un lot. Les cinq vérifications cryptographiques du kit ont réussi. PostgreSQL 16 temporaire (sans extension TimescaleDB) : lot mixte de 500 événements, 500 entrées d’index, rejeu refusé, chaîne de garde valide et trois tâches de réplication durables. Cet essai ne mesure pas le débit du déploiement Docker.

Le nouveau test `test-normal-load.py` renseigne la date d’enveloppe au moment de l’envoi, ce qui laisse inchangés les octets signés des événements. Sur l’ancien conteneur, un essai de trois lots a reçu trois réponses HTTP 202 sans rejet d’horloge. Le candidat doit être reconstruit dans le daemon Lexar et remesuré au débit cible.

## Charge locale — candidat optimisé, dates à l’envoi

Le test `test-normal-load.py` a envoyé 1 800 lots de 500 événements. Les 1 800 lots ont reçu HTTP 202, soit 900 000 événements et zéro refus d’horloge. La durée réelle était de 416,001 s (2 163,5 événements/s). Le p99 client était de 10 145,19 ms. Aucun des 1 800 échantillons serveur n’était inférieur ou égal à 50 ms. L’objectif de débit et de latence reste non atteint. Voir `load-test-fresh.json`. Le validateur public a de nouveau réussi sur ce déploiement.

## Profilage du verrou de garde

Sur PostgreSQL 16 temporaire (tmpfs), 32 lots synthétiques concurrents de 500 événements ont été acceptés avant et après la migration 003. Le temps d’attente moyen mesuré pour le verrou de garde est passé de 594,70 ms à 317,68 ms. Le débit du service isolé est passé de 4 493,5 à 4 817,0 événements/s. Cet essai ne reproduit ni TimescaleDB ni le trafic des archives. Le nouveau conteneur doit être reconstruit et mesuré sur la pile réelle.

### Essai réel après migration 003

Au terme du test sur la pile Lexar reconstruite, 1 800 lots sur 1 800 ont reçu HTTP 202, soit 900 000 événements. Aucun refus et aucun échantillon serveur inférieur ou égal à 50 ms. Durée : 481,021 s ; débit : 1 871,0 événements/s ; p99 client : 12 659,8 ms. Le résultat est inférieur aux 2 163,5 événements/s du précédent essai réel et ne démontre pas de gain sur ce déploiement. L’objectif reste en échec. Rapport : load-test-fresh.json, écrit le 14 décembre 2026 à 17:26 UTC.

## Candidat suivant — contention entre ingestion et archivage

Séparation des pools PostgreSQL de l’ingestion et de l’archivage. Les confirmations de réplication et les vérifications d’intégrité ordinaires sont enregistrées par groupe. Les histogrammes ingestion exposent les temps d’admission, d’attente de connexion, de lecture des clés, de COPY, d’attente de garde et de commit. Le générateur les résume dans son rapport.

Essai isolé avec PostgreSQL 16 et réplicas en mémoire : ingestion de 500 événements, rejet du rejeu, conservation du lot temporaire pendant l’échec N2, rattrapage, nettoyage du lot temporaire, vérification puis restauration des octets synthétiques avec chaîne d’audit valide. Les résultats ne démontrent pas encore le débit du candidat déployé.

### Essai réel avec pools séparés et confirmations groupées

Les 1 800 lots ont été envoyés en 681,506 s. Le client a reçu 1 677 réponses HTTP 202 et 123 délais dépassés. Débit confirmé côté client : 1 230,4 événements/s. Le serveur a mesuré 1 800 écritures durables, dont aucune à 50 ms ou moins. Temps moyens : attente d’une connexion 7 850,81 ms ; garde 2 009,59 ms ; commit 202,41 ms. La santé a répondu HTTP 503 (PoolTimeout) sous charge, puis HTTP 200 après la fin du test. L’objectif de charge n’est pas atteint. Rapport : load-test-fresh.json.

### Répétition du test de charge après rattrapage des réplicas

Départ avec zéro objet en attente sur chaque nœud. 1 800 lots envoyés et 1 800 écritures durables mesurées côté serveur. Le client a reçu 1 438 confirmations HTTP 202 et 362 délais dépassés sur 667,776 s, soit 1 076,7 événements confirmés/s. Aucun échantillon serveur à 50 ms ou moins. Sur la préparation et la charge réunies, 5 sondes santé ont répondu HTTP 200 et 26 HTTP 503. Temps moyens : attente de connexion 8 132,26 ms, verrou de garde 1 972,75 ms. Objectif non atteint. Rapport : load-test-repeat.json.
