"""Regression coverage for optional Chromium discovery in ``gistatlas doctor``."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import Mock

import pytest

from gistatlas import cli
from gistatlas.constants import EXIT_OK


@pytest.fixture(autouse=True)
def isolated_browser_discovery(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never probe the host browser or inherit a developer's override."""
    monkeypatch.delenv("CHROMIUM_PATH", raising=False)
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)


@pytest.mark.parametrize("configured", [
    "/opt/Playwright Browsers/chrome-linux/chrome",
    r"C:\Program Files\Chromium\chrome.exe",
])
def test_chromium_path_takes_precedence_and_remains_one_argument(
    monkeypatch: pytest.MonkeyPatch, configured: str,
) -> None:
    monkeypatch.setenv("CHROMIUM_PATH", configured)
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/bin/" + name)
    probe = Mock(return_value=subprocess.CompletedProcess([], 0, "Chromium 160.0\n", ""))
    monkeypatch.setattr(cli.subprocess, "run", probe)

    assert cli._check_chromium() == {
        "available": True, "path": configured, "version": "Chromium 160.0",
    }
    probe.assert_called_once_with(
        [configured, "--version"], capture_output=True, text=True, timeout=5, check=False,
    )


@pytest.mark.parametrize("failure", [
    subprocess.TimeoutExpired(["configured-browser", "--version"], 5),
    OSError("configured browser is missing or not executable"),
    subprocess.CompletedProcess([], 1, "Chromium 160.0\n", "launch failed"),
    subprocess.CompletedProcess([], 0, "", ""),
    subprocess.CompletedProcess([], 0, " \n\t", ""),
], ids=["timeout", "os-error", "nonzero-exit", "empty-output", "blank-output"])
def test_failed_configured_browser_falls_back_to_path(
    monkeypatch: pytest.MonkeyPatch, failure: object,
) -> None:
    monkeypatch.setenv("CHROMIUM_PATH", "/configured/browser")
    monkeypatch.setattr(
        cli.shutil, "which", lambda name: "/usr/bin/chromium" if name == "chromium" else None,
    )
    probe = Mock(side_effect=[
        failure, subprocess.CompletedProcess([], 0, "Chromium 159.0\n", ""),
    ])
    monkeypatch.setattr(cli.subprocess, "run", probe)

    assert cli._check_chromium() == {
        "available": True, "path": "/usr/bin/chromium", "version": "Chromium 159.0",
    }
    assert [call.args[0] for call in probe.call_args_list] == [
        ["/configured/browser", "--version"], ["/usr/bin/chromium", "--version"],
    ]


def test_timed_out_path_candidate_does_not_hide_a_working_browser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/bin/" + name)
    probe = Mock(side_effect=[
        subprocess.TimeoutExpired(["/usr/bin/chromium", "--version"], 5),
        subprocess.CompletedProcess([], 0, "Chromium 159.0\n", ""),
    ])
    monkeypatch.setattr(cli.subprocess, "run", probe)

    assert cli._check_chromium() == {
        "available": True, "path": "/usr/bin/chromium-browser", "version": "Chromium 159.0",
    }
    assert [call.args[0] for call in probe.call_args_list] == [
        ["/usr/bin/chromium", "--version"], ["/usr/bin/chromium-browser", "--version"],
    ]


def test_no_browser_returns_unavailable_without_spawning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe = Mock(side_effect=AssertionError("No browser should be launched"))
    monkeypatch.setattr(cli.subprocess, "run", probe)

    assert cli._check_chromium() == {"available": False, "path": None, "version": None}
    probe.assert_not_called()


def test_duplicate_browser_paths_are_only_probed_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CHROMIUM_PATH", "/same/browser")
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/same/browser")
    probe = Mock(side_effect=subprocess.TimeoutExpired(["/same/browser", "--version"], 5))
    monkeypatch.setattr(cli.subprocess, "run", probe)

    assert cli._check_chromium() == {"available": False, "path": None, "version": None}
    probe.assert_called_once()


@pytest.mark.parametrize("exact_tokenizer,expected_tier", [
    (True, "CORE_LOCAL"), (False, "DEGRADED_LOCAL"),
])
def test_doctor_reports_json_and_degrades_when_all_browser_probes_time_out(
    monkeypatch: pytest.MonkeyPatch, capsys,
    exact_tokenizer: bool, expected_tier: str,
) -> None:
    monkeypatch.setenv("CHROMIUM_PATH", "/configured/browser")
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(cli, "get_tokenizer_info", lambda: (None, "test-tokenizer"))
    monkeypatch.setattr(cli, "is_exact_tokenizer_available", lambda: exact_tokenizer)
    monkeypatch.setattr(cli, "_check_treesitter", lambda: {"tree_sitter": True})
    probe = Mock(side_effect=subprocess.TimeoutExpired(["browser", "--version"], 5))
    monkeypatch.setattr(cli.subprocess, "run", probe)

    assert cli.main(["doctor"]) == EXIT_OK
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert captured.err == ""
    assert payload["status"] == "ok"
    assert payload["data"]["chromium"] == {"available": False, "path": None, "version": None}
    assert payload["data"]["capability_tier"] == expected_tier
    assert probe.call_count == 4
    assert all(call.kwargs["timeout"] == 5 for call in probe.call_args_list)


def test_doctor_reports_full_local_for_the_configured_browser(
    monkeypatch: pytest.MonkeyPatch, capsys,
) -> None:
    monkeypatch.setenv("CHROMIUM_PATH", "/playwright/chrome")
    monkeypatch.setattr(cli, "get_tokenizer_info", lambda: (None, "test-tokenizer"))
    monkeypatch.setattr(cli, "is_exact_tokenizer_available", lambda: True)
    monkeypatch.setattr(cli, "_check_treesitter", lambda: {"tree_sitter": True})
    probe = Mock(return_value=subprocess.CompletedProcess([], 0, "Chromium 160.0\n", ""))
    monkeypatch.setattr(cli.subprocess, "run", probe)

    assert cli.main(["doctor"]) == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert payload["data"]["capability_tier"] == "FULL_LOCAL"
    assert payload["data"]["chromium"]["path"] == "/playwright/chrome"
    probe.assert_called_once()
