# Phase 1 · Fiche de soutenance de l’équipe ethical-ai

## Notre réponse en 30 secondes

« Notre passerelle reçoit des journaux signés et contrôle leur origine, leur intégrité, leur fraîcheur et le rejeu. Avant de stocker quoi que ce soit, elle calcule les preuves sur les événements reçus puis élimine le texte libre et chiffre les IP utiles à l’enquête. PostgreSQL conserve la garde et les tâches de copie. Trois archives reçoivent les mêmes octets. Une corruption de N1 déclenche une réparation depuis une version vérifiée de N2 ou de N3. Si une personne demande l’effacement, nous détruisons sa clé. Les preuves restent vérifiables. »

## Démonstration sous Windows CMD

Depuis la racine du dépôt sur une installation DEV avec les images du kit, conserver le fichier `.env` et les volumes de l’équipe. Le script lance les services puis injecte les huit cas DEV sur localhost. Si la pile de cette branche est déjà à jour et active, omettre `--start`.

```cmd
python phase1_check.py --start --corpus
curl.exe -s http://localhost:19443/health
curl.exe -s http://localhost:19443/storage/status
curl.exe -s http://localhost:19443/integrity/status
curl.exe -s http://localhost:19443/metrics | findstr /B "hk_pow_difficulty hk_chain_valid hk_integrity_incidents_total hk_replication_pending_objects hk_rejections_total"
start "" http://localhost:19300
```

Le script affiche l’identifiant du premier lot synthétique. Le recopier dans la variable LOT pour montrer le refus, puis la preuve masquée. Aucun secret ne doit apparaître à l’écran.

```cmd
set /p "LOT=UUID du lot affiche par le script ? "
curl.exe -i -s "http://localhost:19443/forensics/search?q=%LOT%"
curl.exe -s -H "X-HK-Role: investigator" -H "X-HK-Case-ID: DEMO-01" -H "X-HK-Reason: Verification du lot synthetique de demonstration" "http://localhost:19443/forensics/search?q=%LOT%&limit=1"
curl.exe -s -H "X-HK-Role: investigator" "http://localhost:19443/audit/access?action=forensic_denied&page=1"
```

Montrer le 403 audité, le masque, les frères Merkle, le booléen valid, la garde et les trois reçus de stockage une fois la file vidée. Si N2 est coupé, la santé peut être degraded avec HTTP 200. Les mesures et le journal sont plus probants qu’une simple capture de l’interface.

## Questions probables par épreuve

### A · Charge normale

**Quand peut-on répondre 202 ?** Après le commit PostgreSQL. Les lignes Hot, l’index de preuve, la garde, les octets nettoyés et les trois tâches de réplication sont durables ensemble. Les réplicas arrivent ensuite. Montrer le retard et le nombre d’objets en attente.

**Comment évitez-vous de ralentir tout le service ?** Un seul processus possède la fenêtre PoW. Des threads préparent les lots importants. COPY écrit les lignes en bloc, puis PostgreSQL construit l’index dans la même transaction. Les sondes ont une connexion dédiée. Seule la fin de l’ajout d’un maillon nécessite le verrou global de garde.

**Avez-vous tenu 15 000 événements/s pendant 60 secondes avec p99 serveur ≤ 50 ms ?** « L’objectif reste ouvert. Sur deux CPU partagés, les 60 lots de 500 ont tous été acceptés en 6,336 secondes, soit 4 735 événements/s. Le p99 client était de 821 ms et aucun échantillon serveur ne tenait dans 50 ms. C’est un essai court. » Le p99 est le délai sous lequel se terminent 99 % des demandes. Montrer `preuves/short2.json`. Les temps mesurés orientent la suite vers le verrou de garde, COPY et l’indexation.

### B · Mur DDoS

**Qui fixe la difficulté ?** Le serveur compte les événements reçus pendant la dernière seconde, lot courant et rejets inclus. À 20 000 inclus, il exige 6 bits de tête à zéro. Au-delà, 8. Passer de 6 à 8 multiplie par quatre le travail moyen du producteur. La vérification reste un SHA-256 de la chaîne UTF-8 `challenge:payload_hash:nonce`. Le seuil serveur et la valeur annoncée servant au maillon sont distincts.

**Pourquoi le PoW précède-t-il la signature ?** Un calcul peu coûteux permet de refuser très tôt un lot qui ferait sinon calculer jusqu’à 500 empreintes et une vérification elliptique. Ce mécanisme ne protège pas d’une saturation du lien réseau. Sur notre pointe courte, 41 lots insuffisants ont donné 429, un lot valide 202 et la santé a répondu en 1,3 ms.

### C · Pirate silencieux

**Si l’attaquant remplace l’objet et le hash affiché dans N1 ?** Le service prend l’empreinte attendue dans la garde PostgreSQL. Les versions changées passent en priorité puis les octets de N1 sont réellement relus. Une divergence ouvre un incident et une trace d’audit. Le service relit une version N2 protégée, vérifie son SHA-256 et crée une nouvelle version N1. Il relit cette version avant clôture. Sans source saine, l’incident reste ouvert. Sur 831 lots, réparation observée en 4,765 secondes.

**Que reste-t-il comme limite ?** La détection rapide d’un ancien objet exploite un changement de version. Un dommage physique invisible dans l’inventaire attend le balayage des octets. La garde est un point de confiance. Un adversaire contrôlant simultanément la base et toutes les archives dépasse ce modèle.

### D · Homme du milieu et rejeu

**Quels contrôles dans quel ordre ?** Schéma 422 → PoW 429 → hash 422 → clé 403 → signature 403 → date 422 → rejeu 409. La première erreur décide. L’écart absolu de l’horloge doit être strictement inférieur à 120 s. Pour les huit cas publics, retenir `202 202 202 403 202 409 429 422`.

**Une signature correcte suffit-elle ?** Il faut aussi reconnaître l’empreinte SHA-256 des octets DER de la clé publique de confiance. ECDSA P-256/SHA-256 authentifie le tableau logs canonique. L’enveloppe, dont l’UUID et la date, reste en dehors de la signature du protocole. Le rejeu imposé protège un batch_id déjà accepté. Un protocole futur pourrait signer également les champs de contexte. Nos tests actualisent uniquement l’enveloppe périmée et conservent la paire 05/06.

**Pourquoi trois types d’empreintes ?** Le hash du tableau et la signature prouvent l’origine des événements. La racine Merkle permet de vérifier l’appartenance d’un événement sans exposer les autres. L’empreinte des octets archivés permet de contrôler le fichier effectivement conservé après minimisation et chiffrement.

**Comment expliquer Merkle au tableau ?** Avec trois feuilles A, B, C obtenues par SHA-256 des événements canoniques, la racine est `H(H(A || B) || H(C || C))`. Le doublement de C traite le dernier niveau impair. On concatène les octets bruts. Une preuve contient les frères et leur côté. La garde relie les lots entre eux et part de 64 zéros. Douze soumissions concurrentes du même UUID ont produit un 202 et onze 409.

### F · Perte d’une archive

**Pourquoi N2 peut-il tomber sans bloquer l’ingestion ?** Chaque destination a sa propre tâche durable. On garde la version nettoyée en transit jusqu’à la dernière confirmation. Le redémarrage reprend les tâches. La création conditionnelle détecte une version déjà présente et compare ses octets. Quatre lots ont été acceptés pendant la panne locale, puis rattrapés en 2,231 secondes.

**WORM empêche-t-il toute nouvelle écriture ?** Object Lock COMPLIANCE protège une version pendant la rétention. Une nouvelle version peut exister sous le même nom. Nous conservons l’identifiant de la version attendue et son empreinte. Le compte racine de test a échoué à supprimer les versions protégées des lots et manifestes sur N2 et N3.

### G · Piège éthique

**Comment masquer sans casser la preuve ?** On calcule d’abord les empreintes sur le contenu reçu. On élimine ensuite le texte libre, on ne garde que les catégories détectées et on pseudonymise les identifiants avec HMAC-SHA-256. Une personne connaissant les IP possibles ne peut pas recalculer ces pseudonymes sans la clé. Ils restent corrélables et doivent être protégés.

**Qui voit les données ?** Le rôle investigator, un dossier et un motif de 20 à 300 caractères ouvrent une recherche masquée. Deux approbations supplémentaires sont nécessaires pour les IP chiffrées. Maximum 100 résultats par page, 500 par dossier et 2 500 au total sur une minute. Chaque recherche, refus, export, déchiffrement ou effacement alimente l’audit chaîné.

**Comment effacer une donnée immuable ?** Une clé de données aléatoire par sujet chiffre les IP sous AES-256-GCM. La clé maîtresse protège chaque clé de données. Le Bearer du jury et les deux approbations autorisent la destruction de la clé enveloppée. Un marqueur empêche sa recréation. Les réplicas gardent les mêmes octets devenus illisibles pour ce sujet. Les preuves restent valides et les autres sujets restent lisibles. Il faut aussi gérer la durée de vie des sauvegardes dans un déploiement réel.

## Avant le dépôt

```cmd
python phase1_check.py --final
python "Phase 1 HK_2026\KIT\scripts\remettre.py" HK2026_ethical-ai
certutil -hashfile HK2026_ethical-ai.zip SHA256
type HK2026_ethical-ai.sha256
```

Le contrôle final signale les points encore non vérifiés dans PREUVES.md. Conserver les résultats obtenus et les limites. Si une archive existe déjà, la conserver à part avant de recréer le couple ZIP et empreinte. Déposer uniquement le ZIP d’équipe produit par remettre.py et transmettre séparément le contenu du fichier SHA-256 correspondant. La branche GitHub inclut aussi le kit et les outils de travail.
