# Chronique de confiance

Équipe **ethical-ai** · Hackathon HK 2026 · Phase 1

Comment vérifier un journal après avoir effacé les données personnelles qu’il contient ? Nous calculons une preuve de Merkle sur les événements reçus, avant de retirer le texte libre et de chiffrer les adresses IP. Nous pouvons ensuite détruire la clé d’une personne sans modifier les trois copies de l’archive ni la chaîne de garde.

Le dossier [HK2026_ethical-ai](HK2026_ethical-ai/) contient notre soumission. Le [guide technique](HK2026_ethical-ai/README.md) décrit le traitement des lots, la réparation des archives et les contrôles d’accès.

## Essai local

Avec Python, Docker Compose et les [images du kit](Phase%201%20HK_2026/KIT/README.md) déjà chargées, lancer cette commande depuis la racine du dépôt sur une base de test.

```sh
python phase1_check.py --start --corpus
```

Le script conserve les volumes existants et écrit huit lots synthétiques. Gardez le fichier local `.env` avec les volumes correspondants.

Pour la [démonstration](JURY.md), relevez l’identifiant du premier lot. Recherchez-le d’abord sans autorisation pour voir le refus dans le journal d’audit, puis avec le rôle enquêteur pour examiner la preuve et les données masquées.

## Résultats

Les 11 contrôles du validateur public ont réussi. Sur deux CPU, notre essai de 60 lots a traité 30 000 événements en 6,336 s, soit environ 4 735 événements/s. Aucun des 60 lots n’a respecté le seuil serveur de 50 ms. Nous visons 15 000 événements/s avec un p99 serveur de 50 ms maximum.

Les [mesures et vérifications restantes](HK2026_ethical-ai/PREUVES.md) détaillent cet essai. Pour vérifier aussi la liste des preuves sur la pile en cours, lancez `python phase1_check.py --final`. Les [essais précédents](development/history/) sont conservés séparément.

## Sources et assistance

Nous avons utilisé le [kit des organisateurs](Phase%201%20HK_2026/KIT/) et OpenAI Codex pour l’analyse, le développement, les tests et la documentation. Voir la [déclaration de réutilisation](HK2026_ethical-ai/README.md#assistance-et-réutilisation) et le [règlement](Phase%201%20HK_2026/REGLEMENT.md).
