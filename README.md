# Analyse des logs d'accès - Documentation

## Vue d'ensemble

Ce projet analyse un fichier de log Apache compressé (`copie_access.log.gz`) pour identifier les accès suspects à des fichiers de données sensibles (données d'assurance maladie et données de cyber-attaques) ayant eu lieu le 03/11/2025 entre 9h45 et 13h00.

## Fichiers créés

### Scripts Python

1. **`analyze_logs.py`** - Script principal d'analyse
   - Lit le fichier gzip sans décompression
   - Filtre les requêtes GET pour les chemins `/assur/am24` et `/cyberpme/cyb`
   - Extrait les timestamps et identifie les accès avant 11h15 et après 11h30
   - Génère 5 fichiers JSON avec les résultats

2. **`generate_report.py`** - Génération de rapports lisibles
   - Compile les données des fichiers JSON
   - Affiche les IPs suspectes avec motifs d'accès
   - Produit des statistiques de sécurité

### Scripts Bash

3. **`script1.sh`** - Script bash d'analyse générale
    - Entrées :
      - Si un fichier est fourni en argument : lecture de ce fichier.
      - Si une chaîne est fournie : filtre sur les fichiers dans /var/log/SERVEUR contenant cette chaîne.
      - Si rien n'est indiqué : agrégation des fichiers `access.log*` dans le répertoire cible.
    - Option pour indiquer le répertoire parent dans /var/log : `-d|--dir <SERVEUR>` (par défaut `/var/log/SERVEUR`).
    - Options de traitement (activables individuellement) :
      - `--weekly-count` : comptage des requêtes par semaine — extraction de la date et conversion en numéro de semaine (voir docs Python datetime / `date` en bash).
      - `--methods` : recensement et fréquence des méthodes HTTP utilisées.
      - `--illegit-count` : comptage des requêtes utilisant des méthodes considérées illégitimes et calcul de la part de ces requêtes sur l'ensemble.
      - `--weekly-illegit` : estimation de la part de requêtes illégitimes par semaine (heuristique configurable : méthode HTTP, pattern de ressources, codes de statut, type de requêtes…).
      - `--identify-ips` : identification (et optionnellement résolution DNS) des IPs à l'origine des requêtes illégitimes, avec comptes et timestamps.
      - `--referrers` : extraction des referers externes et comptage ; option de classification/agrégation (ex. factorisation, regroupement par domaine).
    - Comportement de sortie :
      - Génère des fichiers d'analyse dans `bash_analysis/` (formats CSV/JSON sommaires).
      - Utilise des outils standards : `zcat`/`gzcat`, `grep`, `awk`, `sed`, `sort`, `uniq`, `date` (pour le calcul des semaines), et `host`/`nslookup` si résolution DNS demandée.
    - Exemples d'utilisation :
      - ./script1.sh -d SERVEUR --weekly-count --methods
      - ./script1.sh "2025-11-03" --illegit-count --identify-ips
    - Notes :
      - Les règles définissant une "requête illégitime" sont paramétrables (fichier de configuration ou options) ; documenter ces règles pour reproductibilité.
      - Pour des analyses complexes (conversion de formats de date, clustering de referers), le script peut exporter des jeux de données réutilisables par des outils Python/R.

## Fichiers de résultats JSON

### Phase 1: `phase1_analysis.json`
Structure complète de tous les accès identifiés:
```json
{
  "IP_address": {
    "resource_path": {
      "name": "...",
      "count": N,
      "before_11h15": true/false,
      "after_11h30": true/false
    }
  }
}
```

### Phase 2: `phase2_multi_access.json`
IPs ayant accédé à plusieurs fichiers du même type:
```json
{
  "IP_address": {
    "assur": ["liste des fichiers d'assurance"],
    "cyber": ["liste des fichiers cyber"]
  }
}
```

### Phase 3: `phase3_filtered_length.json`
Filtrage par longueur de nom de ressource:
- 23 caractères pour `/assur/am24` 
- 27 caractères pour `/cyberpme/cyb`

### Phase 3b: `phase3b_multi_access_filtered.json`
IPs avec accès multiples aux fichiers VALIDES (après filtrage de longueur)

### Phase 4: `phase4_ips_per_resource.json`
Pour chaque ressource valide, liste des IPs qui l'ont accédée

## Comment utiliser les scripts

### Python

```bash
# Exécuter l'analyse complète
python analyze_logs.py

# Générer un rapport lisible
python generate_report.py
```

### Bash

```bash
# Rendre le script exécutable
chmod +x script1.sh

# Exécuter l'analyse (sur un système Unix/Linux avec zcat)
./script1.sh
```

## Interprétation des résultats

### Avant 11h15 vs Après 11h30
- **Avant 11h15**: Accès précoces - peut indiquer une prise de contrôle avant les heures de travail
- **Après 11h30**: Accès tardifs - peut indiquer une tentative de couverture ou extraction continue

### Multiple files de même type
- Accès à plusieurs fichiers du même type = motif de "data scraping"
- Suggestif d'attaque systématique plutôt qu'erreur de saisie

### Longueur de nom valide
- Filtrer par longueur réduit les faux positifs
- Les fichiers avec longueurs invalides sont probablement des erreurs de log

## Format des données

Les fichiers JSON peuvent être rechargés ultérieurement pour:
- Corrélation avec d'autres incidents
- Analyse temporelle détaillée
- Extraction de patterns spécifiques
- Génération de rapports personnalisés

---

**Date d'analyse**: 14/11/2025
**Période de log analysée**: 03/11/2025 09:45-13:00
**Formats supportés**: Gzip (.gz, .gzip), Logs Apache Combined Format
