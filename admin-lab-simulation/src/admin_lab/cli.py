"""Interactive console for the offline simulator."""

import logging

from .model import CommandError, Lab

logger = logging.getLogger(__name__)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    lab = Lab()
    logger.info("LAB HORS LIGNE — deux agents fictifs. Tapez help.")
    while True:
        try:
            line = input(lab.prompt)
        except (EOFError, KeyboardInterrupt):
            logger.info("Fin de la simulation.")
            break
        try:
            response = lab.execute(line)
            if response:
                logger.info("%s", response)
        except CommandError as exc:
            logger.warning("Erreur : %s", exc)
        if line.strip().casefold() == "quit":
            break


if __name__ == "__main__":
    main()
