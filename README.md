# Lab d'administration : simulation et expérience TLS

Projet pédagogique Python. Il se compose de deux exercices indépendants :

1. Une console hors ligne avec deux sessions fictives et des commandes simulées.
2. Une expérience TCP/TLS réelle sur la boucle locale, qui échange un message fixe
   et son accusé de réception. Elle n'est pas reliée aux commandes de la console.

Aucune commande réseau n'est exécutée sur une machine distante. Aucun accès aux
fichiers du système, aux mots de passe, aux périphériques audio ou vidéo ou aux
frappes clavier n'est effectué par le simulateur. Les fichiers sont représentés
en mémoire et les adresses fictives appartiennent au bloc de documentation.

## Prérequis et installation

Python 3.12 ou 3.13, Poetry 2 et Git. Depuis la racine du projet :

    poetry install
    poetry check --lock
    poetry run pytest -q

Les dépendances sont verrouillées dans poetry.lock. La console seule ne requiert
aucune dépendance externe ; l'expérience TLS emploie cryptography pour générer
un certificat local éphémère.

## Démonstration 1 : console de simulation

    poetry run admin-lab

Exemple de séquence à taper :

    help
    sessions
    interact agent1
    ipconfig
    search demo
    download demo.txt
    upload example.txt
    back
    interact agent2
    disconnect agent2
    interact agent2
    connect agent2
    quit

L'interaction après la déconnexion est refusée, et les données de chaque
session restent distinctes. Les transferts s'effectuent exclusivement en mémoire.

Alternatives aux fonctionnalités sensibles : les commandes shell, screenshot,
hashdump, keylogger, webcam_snapshot, webcam_stream et record_audio affichent
des résultats fictifs prédéfinis et clairement identifiés. Ne pas les présenter
comme des observations réelles.

## Démonstration 2 : TCP/TLS

    poetry run tls-demo

L'exercice crée un certificat éphémère localhost et démarre un service
temporaire sur 127.0.0.1 (port choisi par le système). Un client vérifie le
certificat et le nom localhost, envoie le message fixe LAB-HELLO/1 et reçoit
LAB-ACK/1. La version TLS négociée est affichée. La connexion et le service
sont fermés à l'issue de cet échange ; les fichiers temporaires sont supprimés.
Le service n'est jamais exposé à un réseau externe. Aucun autre message ni
aucune commande de la console ne sont acceptés par cet exercice.

## Qualité et tests

    poetry run pytest -v
    poetry run ruff check src tests
    poetry run ruff format --check src tests
    poetry run pre-commit install
    poetry run pre-commit run --all-files

Les deux dernières commandes nécessitent un dépôt Git.
Le workflow GitHub Actions vérifie Windows et Ubuntu avec Python 3.12 et 3.13.

## Structure

- src/admin_lab/model.py : sessions et validation des commandes simulées.
- src/admin_lab/cli.py : interface et journalisation.
- src/admin_lab/tls_demo.py : expérience TLS indépendante.
- tests/ : tests unitaires et test de l'échange TLS local.

## Écarts et vidéo

Le projet ne constitue pas un RAT : aucun client distant ne peut exécuter des
ordres du serveur. L'expérience réseau isole le principe du chiffrement et la
console modélise les sessions, sans connexion entre ces deux exercices. Les
opérations de collecte et la concurrence d'agents réels ne sont pas
implémentées, ni le contournement de protections. L'acceptation de ces
alternatives relève du professeur.

Pour la vidéo : afficher les commandes de démonstration, l'erreur attendue,
l'échange TLS et les résultats de pytest sur les deux systèmes. Présenter les
simulations comme telles.

## Tableau de bord HTML (hors ligne)

    poetry run lab-report > lab-report.html

Ouvrir lab-report.html dans un navigateur. Les cartes résument les deux
sessions et les listes de fichiers fictifs. Les détails sont dépliables.
Il s'agit d'une vue statique en lecture seule d'un nouvel état fictif, pas
d'une console Web ni d'une connexion avec des agents distants.

## Conteneur Docker

Depuis la racine du projet, avec Docker installé :

    docker build -t admin-lab-demo .
    docker run --rm --network none --read-only --cap-drop ALL admin-lab-demo > lab-report.html

Le conteneur est non privilégié et génère uniquement la vue HTML par défaut.
Aucun port, montage de fichiers ni réseau hôte n'est nécessaire.
La console de simulation reste disponible localement via Poetry.

## Médias de démonstration

    poetry run lab-media

Cette commande indépendante crée un dossier neuf demo-media contenant :
- screen-demo.png : illustration d'un écran fictif, marquée DEMO ;
- camera-test-pattern.png : mire synthétique, marquée DEMO ;
- audio-test-tone.wav : signal de calibration synthétique d'une seconde.

Les images et le son sont générés mathématiquement, sans capture d'écran,
ouverture de caméra, enregistrement du microphone, ni transfert sur le réseau.
Le générateur n'est pas relié à la console ni à l'expérience TLS.
Pour une seconde exécution, choisir un dossier neuf :

    poetry run lab-media --output demo-media-2

Des exemples pré-générés peuvent être présents dans media-examples dans
l'archive de livraison. Ils ne constituent pas des captures réelles.

## Vidéo de présentation

Ajouter video-demo.mp4 à la racine de l'archive après décompression, puis
recompresser son contenu en conservant les fichiers cachés, notamment .git.
Présenter explicitement les données et médias comme fictifs.
