# Lab d'administration — simulation pédagogique

Prototype **hors ligne** en Python. Il reproduit les interactions d'une console de lab
avec deux sessions fictives. Il ne contient pas de client distant, ne reçoit aucun
agent réel, n'exécute pas de commandes système, ne collecte pas de données et n'ouvre
aucune caméra ni aucun microphone. Les fichiers sont des chaînes en mémoire ;
les adresses appartiennent à une plage réservée à la documentation.

## Démarrer

Python 3.12 ou plus récent. Aucun paquet tiers n'est nécessaire pour exécuter le prototype.
Se placer dans le dossier `admin-lab-simulation` pour les commandes ci-dessous.

Linux / macOS :

    PYTHONPATH=src python3 -m admin_lab.cli

Windows PowerShell :

    $env:PYTHONPATH = "src"
    python -m admin_lab.cli

Ou, avec Poetry installé :

    poetry install
    poetry run admin-lab
    poetry run pytest
Depuis la racine du dépôt partagé, pour lancer les contrôles du lab
sans remplacer la configuration des anciens TP :

    poetry -C admin-lab-simulation run pre-commit run --config .pre-commit-config.yaml --all-files

Le workflow GitHub Actions `Offline lab tests` vérifie le simulateur
sur Windows et Ubuntu avec Python 3.12. Il ne lance pas les anciens TP.

Tests sans dépendances : sous Linux/macOS, lancer :

    PYTHONPATH=src python3 -m unittest discover -s tests -v

Sous PowerShell, définir PYTHONPATH comme ci-dessus et lancer :

    python -m unittest discover -s tests -v

## Architecture

- model.py : état des sessions, validation des commandes, données fictives.
- cli.py : interface textuelle, exceptions et logging.
- tests/ : tests de comportement avec unittest, compatibles pytest.

## Démonstration vidéo (à réaliser par l'équipe)

Montrer le démarrage, help, sessions, interact agent1, ipconfig,
search demo, download demo.txt, upload example.txt, puis back et
interact agent2. Montrer un échec avec une commande inconnue,
disconnect agent2, interact agent2 (refus), connect agent2.

Les commandes sensibles affichent uniquement des scénarios fictifs :
shell, hashdump, keylogger, screenshot, webcam_snapshot, webcam_stream,
record_audio. Les présenter explicitement comme des simulations.
Terminer avec l'exécution des tests.

## Écart par rapport au cahier des charges

Ce prototype ne satisfait pas les exigences de communication TCP/TLS entre
machines, de concurrence réelle, de transfert de fichiers réels ou de
surveillance. La gestion des sessions et des déconnexions est locale et
simulée. Aucun contournement de protections n'est implémenté.
La compatibilité de l'exécution sur Windows et Linux doit être validée sur
les machines de l'équipe ; le code ne dépend que de la bibliothèque standard.
Le verrou Poetry n'est pas fourni tant que les dépendances de développement
n'ont pas été résolues. Le fichier pre-commit est à vérifier dans le dépôt
de l'équipe. Ne pas présenter la vidéo de simulation comme preuve d'un RAT réel.
