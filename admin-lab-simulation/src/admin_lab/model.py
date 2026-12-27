"""In-memory sessions: no network or access to the host machine."""

from dataclasses import dataclass, field


class CommandError(ValueError):
    """Invalid simulator command."""


@dataclass
class Session:
    name: str
    system: str
    connected: bool = True
    files: dict[str, str] = field(
        default_factory=lambda: {"demo.txt": "Exemple fictif", "notes.txt": "Données de TP"}
    )


COMMANDS = {
    "help": "Liste des commandes",
    "sessions": "Liste des sessions simulées",
    "connect": "connect agent1|agent2",
    "disconnect": "disconnect agent1|agent2",
    "interact": "interact agent1|agent2",
    "back": "Revenir au menu",
    "ipconfig": "Configuration réseau fictive",
    "search": "search <texte> (fichiers fictifs)",
    "download": "download <nom> (copie en mémoire)",
    "upload": "upload <nom> (copie en mémoire)",
    "shell": "shell (sortie prédéfinie, sans exécution)",
    "screenshot": "Capture simulée",
    "hashdump": "Exemple fictif, aucune lecture de comptes",
    "keylogger": "Événements clavier fictifs",
    "webcam_snapshot": "Photo simulée",
    "webcam_stream": "Flux simulé",
    "record_audio": "Enregistrement simulé",
    "quit": "Quitter",
}

SIMULATIONS = {
    "shell": "SIMULATION : session de démonstration ; aucune commande système exécutée.",
    "screenshot": "SIMULATION : image de démonstration (aucune capture réelle).",
    "hashdump": "SIMULATION : utilisateur-fictif : [EMPREINTE FICTIVE]",
    "keylogger": "SIMULATION : touche A, touche B, touche Entrée (événements inventés).",
    "webcam_snapshot": "SIMULATION : image fictive ; aucune caméra ouverte.",
    "webcam_stream": "SIMULATION : images fictives 1, 2, 3 ; aucun flux réel.",
    "record_audio": "SIMULATION : séquence audio fictive ; aucun microphone ouvert.",
}


class Lab:
    """Manages two entirely fictional endpoints and their virtual files."""

    def __init__(self) -> None:
        self.sessions = {
            "agent1": Session("agent1", "Linux"),
            "agent2": Session("agent2", "Windows"),
        }
        self.selected: str | None = None
        self.server_files = {"example.txt": "Contenu de test"}

    @property
    def prompt(self) -> str:
        return f"lab {self.selected} > " if self.selected else "lab > "

    def _session(self, name: str) -> Session:
        try:
            return self.sessions[name]
        except KeyError as exc:
            raise CommandError("Session inconnue") from exc

    @staticmethod
    def _argument(args: list[str], command: str) -> str:
        if len(args) != 1:
            raise CommandError(f"Usage : {COMMANDS[command]}")
        return args[0]

    def execute(self, line: str) -> str:
        parts = line.strip().split()
        if not parts:
            return ""
        command, *args = parts
        command = command.casefold()
        if command not in COMMANDS:
            raise CommandError("Commande inconnue ; tapez help.")
        if command in {"help", "sessions", "back", "quit", "ipconfig"} and args:
            raise CommandError(f"Usage : {command}")
        if command == "help":
            return "\n".join(f"{key:18} {value}" for key, value in COMMANDS.items())
        if command == "sessions":
            return "\n".join(
                f"{s.name} | {s.system} | {'connecté' if s.connected else 'déconnecté'} (fictif)"
                for s in self.sessions.values()
            )
        if command in {"connect", "disconnect", "interact"}:
            name = self._argument(args, command)
            session = self._session(name)
            if command == "interact":
                if not session.connected:
                    raise CommandError("Session déconnectée")
                self.selected = name
                return f"Session fictive sélectionnée : {name}"
            session.connected = command == "connect"
            if not session.connected and self.selected == name:
                self.selected = None
            return f"{name} : {'connecté' if session.connected else 'déconnecté'} (fictif)"
        if command == "back":
            self.selected = None
            return "Menu principal"
        if command == "quit":
            return "Fin de la simulation."
        if self.selected is None:
            raise CommandError("Sélectionnez une session avec interact.")
        session = self._session(self.selected)
        if command == "ipconfig":
            address = "192.0.2.10" if session.system == "Linux" else "192.0.2.11"
            return f"SIMULATION : {session.system} / IPv4 {address}/24"
        if command == "search":
            term = self._argument(args, command).casefold()
            matches = [name for name in session.files if term in name.casefold()]
            return "\n".join(matches) or "Aucun résultat"
        if command in {"download", "upload"}:
            name = self._argument(args, command)
            source, target = (
                (session.files, self.server_files)
                if command == "download"
                else (self.server_files, session.files)
            )
            if name not in source:
                raise CommandError("Fichier virtuel absent")
            target[name] = source[name]
            return f"Copie simulée : {name} ({len(source[name].encode())} octets)"
        if command in SIMULATIONS:
            if args:
                raise CommandError("Cette simulation ne prend aucun argument")
            return SIMULATIONS[command]
        raise CommandError("Commande indisponible")
