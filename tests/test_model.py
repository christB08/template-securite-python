import unittest

from admin_lab.model import CommandError, Lab


class LabTests(unittest.TestCase):
    def setUp(self):
        self.lab = Lab()

    def select(self):
        self.lab.execute("interact agent1")

    def test_sessions(self):
        result = self.lab.execute("sessions")
        self.assertIn("Linux", result)
        self.assertIn("Windows", result)

    def test_select_disconnect_reconnect(self):
        self.select()
        self.assertEqual(self.lab.prompt, "lab agent1 > ")
        self.lab.execute("disconnect agent1")
        self.assertIsNone(self.lab.selected)
        with self.assertRaises(CommandError):
            self.select()
        self.lab.execute("connect agent1")
        self.select()
        self.assertEqual(self.lab.selected, "agent1")

    def test_unknown_command(self):
        with self.assertRaises(CommandError):
            self.lab.execute("notacommand")

    def test_requires_selection(self):
        with self.assertRaises(CommandError):
            self.lab.execute("ipconfig")

    def test_virtual_transfer(self):
        self.select()
        self.lab.execute("download demo.txt")
        self.assertIn("demo.txt", self.lab.server_files)
        self.lab.execute("upload example.txt")
        self.assertIn("example.txt", self.lab.sessions["agent1"].files)
        self.assertNotIn("example.txt", self.lab.sessions["agent2"].files)

    def test_no_real_paths(self):
        self.select()
        with self.assertRaises(CommandError):
            self.lab.execute("download /etc/shadow")

    def test_search(self):
        self.select()
        self.assertEqual(self.lab.execute("search DEMO"), "demo.txt")

    def test_sensitive_features_are_simulated(self):
        self.select()
        for name in (
            "shell",
            "screenshot",
            "hashdump",
            "keylogger",
            "webcam_snapshot",
            "webcam_stream",
            "record_audio",
        ):
            self.assertIn("SIMULATION", self.lab.execute(name))
        with self.assertRaises(CommandError):
            self.lab.execute("shell arbitrary-command")

    def test_help(self):
        self.assertIn("sessions", self.lab.execute("help"))

    def test_back(self):
        self.select()
        self.lab.execute("back")
        self.assertIsNone(self.lab.selected)

    def test_invalid_arguments(self):
        self.select()
        for line in (
            "help extra",
            "sessions extra",
            "ipconfig extra",
            "upload",
            "download a b",
            "interact",
            "connect agent9",
            "quit now",
        ):
            with self.subTest(line=line), self.assertRaises(CommandError):
                self.lab.execute(line)

    def test_unknown_virtual_file(self):
        self.select()
        before = self.lab.server_files.copy()
        with self.assertRaises(CommandError):
            self.lab.execute("download missing.txt")
        self.assertEqual(self.lab.server_files, before)

    def test_independent_labs(self):
        self.select()
        self.lab.execute("upload example.txt")
        another = Lab()
        self.assertNotIn("example.txt", another.sessions["agent1"].files)

    def test_whitespace_and_case(self):
        self.assertEqual(self.lab.execute("  "), "")
        self.assertIn("Linux", self.lab.execute("  SESSIONS  "))
        self.assertIn("agent2", self.lab.execute("INTERACT agent2"))
        self.assertIn("192.0.2.11", self.lab.execute("ipconfig"))

    def test_missing_search(self):
        self.select()
        self.assertEqual(self.lab.execute("search missing"), "Aucun résultat")


if __name__ == "__main__":
    unittest.main()


def test_virtual_transfer_keeps_original_after_copy():
    lab = Lab()
    lab.execute("interact agent1")
    original = lab.sessions["agent1"].files["demo.txt"]
    lab.execute("download demo.txt")
    assert lab.sessions["agent1"].files["demo.txt"] == original
    assert lab.server_files["demo.txt"] == original


def test_rejected_operation_has_no_side_effect():
    lab = Lab()
    lab.execute("interact agent1")
    snapshot = lab.sessions["agent1"].files.copy()
    for command in ("upload ../private", "download missing", "shell extra"):
        try:
            lab.execute(command)
        except CommandError:
            pass
        else:
            raise AssertionError("Invalid command accepted")
    assert lab.sessions["agent1"].files == snapshot
