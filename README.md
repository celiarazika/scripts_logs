# Analyse forensique de logs d'accès Apache

Python et Bash. Investigation d'accès suspects à des données sensibles dans un log Apache, puis outil générique de statistiques de logs. Exercice de cours (M2), le log analysé n'est pas publié.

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

3. **`script1.sh`** - Script bash d'analyse générale de logs Apache non compressés
    - Entrées :
      - `-f <fichier>` : analyse d'un seul fichier.
      - Sinon : tous les fichiers de `-d <répertoire>` (par défaut `/var/log/SERVEUR`) dont le nom contient `-s <motif>` (par défaut `access.log`).
    - Options de traitement (activables individuellement) :
      - `-w` : nombre de requêtes par semaine (numéro de semaine ISO via `date +%V`).
      - `-m` : fréquence des méthodes HTTP.
      - `-i` : part des requêtes dont la méthode n'est pas une méthode HTTP valide (GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH, TRACE).
      - `-t` : requêtes illégitimes par semaine.
      - `-r` : résolution DNS (`host`) des IP à l'origine de requêtes illégitimes.
      - `-e` : les 10 referers externes les plus fréquents.
    - Sortie : résultats affichés dans le terminal, fichier par fichier.
    - Outils : `awk`, `grep`, `sort`, `uniq`, `date`, `host`.
    - Exemples :
      - `./script1.sh -f access.log -w -m`
      - `./script1.sh -d SERVEUR -i -r`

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

# Exemple : méthodes HTTP et requêtes par semaine d'un fichier
./script1.sh -f access.log -w -m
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
