# projet-Un-scanner-de-ports

Ce projet est un scanner de ports simple écrit en Python.
Il permet de scanner une cible sur une plage de ports et d'afficher les ports ouverts.

## Objectif
- Scanner les ports d'une cible IP ou d'un nom de domaine.
- Identifier les ports ouverts et les services potentiels.
- Utiliser la ligne de commande et Python standard.

## Fichiers
- `scanner.py` : script principal pour lancer le scan.
- `.gitignore` : ignore les fichiers temporaires Python.

## Usage
```bash
python scanner.py --target 192.168.1.1 --start 1 --end 1024
```

## Options
- `--target` : adresse IP ou nom de domaine à scanner.
- `--start` : port de début de la plage (par défaut 1).
- `--end` : port de fin de la plage (par défaut 1024).
- `--timeout` : délai en secondes pour chaque connexion (par défaut 0.5).
- `--threads` : nombre de threads à utiliser (par défaut 100).
- `--banner` : récupérer la bannière de service quand le port est ouvert.
- `--report` : chemin du fichier de rapport à générer.

## Exemple
```bash
python scanner.py --target example.com --start 1 --end 200 --banner --report rapport_scan.txt
```

## Améliorations
- Détection des ports ouverts avec multi-threading.
- Identification de services courants par port.
- Option `--banner` pour récupérer la bannière de service.
- Génération d’un rapport détaillé.

## Remarques
- Ce scanner fonctionne avec Python 3 et n'utilise que des bibliothèques standard.
- Exécuter ce script uniquement sur des cibles que vous êtes autorisé à tester.
