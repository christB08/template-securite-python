"""Exercise the console without a terminal or a network."""

import unittest
from unittest.mock import patch

from admin_lab.cli import main


class ConsoleTests(unittest.TestCase):
    def test_interaction_and_error(self):
        commands = ["sessions", "bogus", "interact agent1", "ipconfig", "QUIT"]
        with (
            patch("builtins.input", side_effect=commands),
            self.assertLogs("admin_lab.cli", level="INFO") as logs,
        ):
            main()
        output = "\n".join(logs.output)
        self.assertIn("agent2", output)
        self.assertIn("Commande inconnue", output)
        self.assertIn("SIMULATION", output)
        self.assertIn("Fin de la simulation", output)

    def test_eof(self):
        with (
            patch("builtins.input", side_effect=EOFError),
            self.assertLogs("admin_lab.cli", level="INFO") as logs,
        ):
            main()
        self.assertIn("Fin de la simulation", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
