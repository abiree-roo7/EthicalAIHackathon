# Chronique de confiance · ethical-ai

Cette passerelle FastAPI reçoit des lots signés de 1 à 500 événements, garde une preuve de leur origine et archive une version minimisée. Une recherche reste possible après l’expiration des lignes chaudes. Les données chiffrées d’un sujet deviennent illisibles quand sa clé est détruite.

## Démarrage et arrêt

Le jury fournit ses propres variables HK et les images du kit. En développement, conserver le fichier local `.env` et les clés associées aux volumes. Dans le dépôt complet, `python phase1_check.py --start --corpus` depuis la racine crée un fichier DEV aléatoire seulement s’il est absent, construit et lance les services puis teste les huit lots publics. Cette commande écrit des lots synthétiques. Elle s’utilise sur une base de test.

Depuis le dossier d’équipe, avec les images officielles disponibles localement et les variables du kit renseignées, les commandes CMD sont les suivantes.

```cmd
docker compose config -q
docker compose build --pull=false
docker compose up -d --pull never
docker compose ps -a
curl.exe -fsS http://localhost:19443/health
curl.exe -fsS http://localhost:19443/storage/status
curl.exe -fsS http://localhost:19443/integrity/status
curl.exe -fsS http://localhost:19443/metrics | findstr /B "hk_"
```

Le service ponctuel `storage-init` doit finir avec le code 0. L’API doit annoncer `healthy` pour Hot, N1, N2 et N3 sous cinq minutes. Grafana s’ouvre en lecture anonyme sur http://localhost:19300. Adapter les ports à `HK_PUBLIC_PORT` et `HK_GRAFANA_PORT`. La synthèse du jury, les épreuves A, B, C, D, F et G et la War Room sont provisionnées par le kit.

```cmd
docker compose logs --tail 40 api storage-init hot
docker compose down
```

`down` conserve les volumes. Pour une réinitialisation volontaire sur une machine de test jetable uniquement, `docker compose down -v` supprime la base, les clés et les réplicas locaux. Ne jamais réinitialiser le système à présenter au jury. Les volumes neufs exécutent 001, 002 et 003. Au démarrage, `app.bootstrap` complète un schéma 001 avec 002 si nécessaire, vérifie les contraintes différées de 003 et réserve un rôle SQL limité à Grafana. Un volume déjà utilisé doit retrouver son ancien fichier `.env`.

## Traitement d’un lot

1. `POST /ingest/batch` vérifie dans l’ordre le schéma (422), le PoW sur le hash annoncé (429), le hash recalculé (422), l’empreinte de clé (403), la signature ECDSA (403), la fraîcheur stricte à moins de 120 secondes (422) et le rejeu (409). Un refus conserve seulement les métadonnées minimales et un pseudonyme de l’expéditeur.
2. Un seul processus possède la fenêtre glissante d’une seconde. Elle inclut le lot courant et les événements refusés. Jusqu’à 20 000 événements inclus, le serveur exige 6 bits de tête nuls. Au-dessus il en exige 8. La difficulté déclarée sert au recalcul de la chaîne, tandis que le seuil effectivement exigé est conservé séparément.
3. Le tableau original en JSON UTF-8 compact, clés triées, est signé par ECDSA P-256 avec SHA-256. Les feuilles sont les SHA-256 des événements originaux canoniques. Le dernier nœud est dupliqué aux niveaux impairs. Les paires de condensats binaires sont concaténées et hachées. La racine, le hash du tableau et les champs du maillon permettent le recalcul de la garde à partir du corpus d’origine.
4. Un verrou transactionnel par identifiant protège le rejeu. PostgreSQL reçoit les événements nettoyés par COPY et construit l’index de preuve dans la même transaction. Le verrou global de garde intervient juste avant l’ajout du maillon. Les contraintes uniques sur l’identifiant et le parent préviennent les doublons et les branches. HTTP 202 suit le commit durable des événements, de la garde, de l’archive préparée et des trois tâches de réplication.
5. Hot conserve les événements pendant 24 h. Un balayage toutes les 60 secondes complète la politique TimescaleDB. Les clés de recherche pseudonymisées et preuves restent dans `evidence_index` et `custody` pour les recherches après expiration.

## Archivage et incidents

Les trois travailleurs copient les mêmes octets nettoyés vers `logs/batches/<uuid>.json`. N1 est versionné. N2 et N3 ajoutent `manifests/<uuid>.json` avec feuilles, racine, hash du tableau et hash des octets archivés. Le kit active Object Lock en mode COMPLIANCE pour 365 jours. La garantie porte sur les versions protégées. Une clé S3 peut désigner une nouvelle version. Le service enregistre les identifiants de version et relit les octets avant confirmation. La création conditionnelle évite les doublons lors d’une reprise. Le lecteur utilise l’interface de bas niveau du SDK MinIO épinglé en version 7.2.15 pour envoyer If-None-Match.

Les tâches survivent aux redémarrages. Une panne N2 garde sa tâche et les octets nécessaires en base pendant que N1 et N3 progressent. `GET /storage/status` consulte le stockage réel. `GET /integrity/status` résume les incidents. `POST /integrity/verify` exige le Bearer du jury et déclenche une relecture complète.

Le contrôle périodique compare les versions N1 aux reçus de garde et relit en priorité les objets changés, absents ou en incident, les 16 plus récents et 32 des plus anciens contrôles. Il vérifie les octets contre le SHA-256 de garde et recalcule les deux chaînes. Un écart ouvre un incident audité. Une version N2 conforme, ou à défaut N3, permet d’écrire puis de vérifier une nouvelle version N1 avant clôture. Le délai dépend de la capacité de lecture. Une modification physique sans changement de version sur un ancien objet peut attendre son tour de contrôle.

## Vie privée et accès

Les IP, le sujet, l’acteur, le nœud et l’action utilisent HMAC-SHA-256 tronqué à 16 caractères hexadécimaux. Le texte libre est éliminé avant toute écriture. Seules les catégories détectées restent sous forme de marqueurs. La détection travaille sur une copie normalisée et compte chaque catégorie au plus une fois par événement. La classification peut manquer une forme inédite. Le texte libre reste exclu du stockage même dans ce cas.

Les seules valeurs personnelles déchiffrables sont les deux adresses IP valides pour l’enquête réseau. Chaque sujet possède une clé AES-256-GCM aléatoire protégée par la clé maîtresse. Les données associées lient la clé au pseudonyme et le texte chiffré au lot et à l’index. Les numéros de dossier et justifications sont pseudonymisés dans l’audit.

- `GET /forensics/search?q=...` accepte un UUID de journal ou de lot, un pseudonyme IP ou un hash. Il exige le rôle investigator, un dossier non vide et un motif de 20 à 300 caractères. Le contenu reste masqué sans les deux approbations. La validité de la chaîne est recalculée lors de la lecture.
- 100 résultats maximum par page. Sur une minute glissante, 500 lignes par dossier et 2 500 au total, répétitions incluses. Le dépassement produit 429 et une trace d’audit. `GET /audit/access` exige le rôle investigator et accepte page, action et result.
- `POST /privacy/erase/{subject_id}` exige le Bearer du jury et les deux approbations. La clé enveloppée devient NULL et le marqueur de destruction empêche sa recréation. Les preuves et les objets immuables restent identiques. `GET /privacy/status/{subject_id}` expose uniquement un booléen.
- Le rôle de lecture Grafana utilise le secret du service Grafana et des droits SQL limités aux champs nécessaires aux panneaux. Les tables de clés, les événements et les archives préparées lui sont interdits. Les en-têtes du kit supposent un environnement local de confiance. En production, une identité authentifiée devrait les fournir. L’effacement suppose aussi une politique adéquate pour les sauvegardes et journaux de transactions.

## Vérification et limites

Depuis ce dossier et avec le kit voisin, les commandes sont utilisables sous CMD.

```cmd
set "KIT=..\Phase 1 HK_2026\KIT"
set "HK_KIT_VECTORS=%KIT%\test-vectors"
python -m pytest -q api\tests
python "%KIT%\validator-public\validate.py" --self-test --report ..\kit-test.json
python "%KIT%\validator-public\validate.py" --submission . --base-url http://localhost:19443 --report ..\live.json
python "%KIT%\scripts\preflight-submission.py" . --stage final --report ..\preflight-final.json
```

Le test de charge sur une plateforme DEV dédiée se lance avec `python test-normal-load.py --duration 60 --rate 15000 --workers 32`. Sur l’hôte local limité à deux CPU, l’essai court de 60 lots a accepté 30 000 événements en 6,336 s. Le débit de 4 735,2 événements/s et le p99 client de 820,83 ms restent insuffisants. Aucun des 60 échantillons serveur n’était à 50 ms ou moins. Le seuil de 15 000 événements/s à p99 serveur ≤ 50 ms reste à atteindre. Les tests réalisés et les vérifications manquantes figurent dans [PREUVES.md](PREUVES.md).

Depuis la racine du dépôt, `python "Phase 1 HK_2026\KIT\scripts\remettre.py" HK2026_ethical-ai` crée le ZIP et son empreinte séparée. Toute modification du dossier après création impose de recréer le couple avant envoi. Garder hors archive le fichier local `.env`, les clés privées et les volumes.

## Assistance et réutilisation

OpenAI Codex a assisté l’équipe pour l’analyse, l’implémentation, les tests et la documentation. Le socle, les contrats, les calculs de référence, les tableaux de bord et les dépendances proviennent du kit HK 2026. Aucun paquet d’exécution supplémentaire. Voir `api/requirements.txt`, `vendor/wheels/` et l’inventaire des licences du kit. Pytest et jsonschema ont servi uniquement aux contrôles de développement.
