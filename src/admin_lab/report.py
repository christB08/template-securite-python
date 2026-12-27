"""Generate a read-only HTML view of the fictional lab, without a web server."""

import sys
from html import escape

from .model import COMMANDS, Lab


def render_report(lab: Lab) -> str:
    """Render a snapshot of in-memory demonstration data only."""
    active = sum(session.connected for session in lab.sessions.values())
    cards = []
    for session in lab.sessions.values():
        status = "Connectée" if session.connected else "Déconnectée"
        files = "".join(f"<li>{escape(name)}</li>" for name in sorted(session.files))
        cards.append(
            f"<article><h2>{escape(session.name)}</h2>"
            f"<p>{escape(session.system)} · {status}</p>"
            f"<details><summary>Fichiers fictifs ({len(session.files)})</summary>"
            f"<ul>{files}</ul></details></article>"
        )
    commands = "".join(
        f"<tr><td><code>{escape(name)}</code></td><td>{escape(description)}</td></tr>"
        for name, description in COMMANDS.items()
    )
    return f"""<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Lab — tableau de bord de simulation</title>
<style>
* {{box-sizing:border-box}}
body {{margin:0;background:#f4f6f9;color:#18243a;font:16px/1.5 system-ui,sans-serif}}
header {{background:#18243a;color:white;padding:2rem max(5vw,1rem)}}
header h1 {{font-size:clamp(1.5rem,4vw,2.4rem);margin:0}}
header p {{color:#d5e0ed;margin:.6rem 0 0}}
main {{max-width:980px;margin:auto;padding:1.5rem}}
section {{margin-bottom:2rem}}
.grid {{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:1rem}}
article, .metric, table {{background:white;border:1px solid #dce1ea;border-radius:12px;padding:1rem}}
article h2 {{margin:0;font-size:1.2rem}}
.metric strong {{display:block;font-size:2rem}}
summary {{cursor:pointer;color:#28518a}}
table {{width:100%;border-collapse:collapse;overflow-wrap:anywhere}}
td, th {{text-align:left;padding:.65rem;border-bottom:1px solid #e6e9ef}}
code {{font-size:.875rem}}
footer {{color:#526079;font-size:.875rem}}
</style>
</head>
<body>
<header><h1>Tableau de bord du lab</h1>
<p>Simulation hors ligne — données fictives, aucune machine distante.</p></header>
<main>
<section class="grid" aria-label="Résumé">
<div class="metric">Sessions fictives<strong>{len(lab.sessions)}</strong></div>
<div class="metric">Connectées (simulées)<strong>{active}</strong></div>
<div class="metric">Fichiers virtuels du serveur<strong>{len(lab.server_files)}</strong></div>
</section>
<section><h2>Sessions de démonstration</h2><div class="grid">{"".join(cards)}</div></section>
<section><h2>Référence des commandes de la console hors ligne</h2>
<table><thead><tr><th>Commande</th><th>Description</th></tr></thead>
<tbody>{commands}</tbody></table></section>
<footer>Vue statique en lecture seule. Aucun formulaire, script, accès réseau ou collecte.</footer>
</main></body></html>
"""


def main() -> None:
    """Emit the default fictional snapshot to standard output."""
    sys.stdout.write(render_report(Lab()))


if __name__ == "__main__":
    main()
