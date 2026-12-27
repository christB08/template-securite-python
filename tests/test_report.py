"""The HTML report is an offline, read-only snapshot."""

from admin_lab.model import Lab
from admin_lab.report import main, render_report


def test_default_report():
    report = render_report(Lab())
    assert "<!doctype html>" in report
    assert "agent1" in report and "agent2" in report
    assert "Simulation hors ligne" in report
    assert "demo.txt" in report
    assert "default-src 'none'" in report
    assert "<script" not in report
    assert "<form" not in report


def test_current_virtual_state():
    lab = Lab()
    lab.execute("disconnect agent2")
    lab.execute("interact agent1")
    lab.execute("upload example.txt")
    report = render_report(lab)
    assert "Déconnectée" in report
    assert "example.txt" in report
    assert "Connectées (simulées)<strong>1</strong>" in report


def test_escape_names():
    lab = Lab()
    lab.sessions["agent1"].files["<script>alert(1)</script>"] = "unused"
    report = render_report(lab)
    assert "&lt;script&gt;" in report
    assert "<script>" not in report


def test_deterministic_snapshot():
    lab = Lab()
    assert render_report(lab) == render_report(lab)


def test_cli_output(capsys):
    main()
    assert capsys.readouterr().out == render_report(Lab())
