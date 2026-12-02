from __future__ import annotations

import argparse
from unittest.mock import MagicMock

import pytest

from robinshood.cli import _tor_control_addr, _tor_control_password, _tor_rotate
from robinshood.core.tor import TorControlError, new_identity


@pytest.mark.parametrize(
    ("responses", "error", "commands"),
    [
        (["250 OK", "250 OK"], None, ['AUTHENTICATE ""', "SIGNAL NEWNYM"]),
        (["515 Authentication failed"], "authentication failed", ['AUTHENTICATE ""']),
        (
            ["250 OK", "552 Unrecognized signal"],
            "NEWNYM signal failed",
            ['AUTHENTICATE ""', "SIGNAL NEWNYM"],
        ),
    ],
)
def test_control_protocol(monkeypatch, responses, error, commands):
    connect = MagicMock()
    stream = connect.return_value.__enter__.return_value.makefile.return_value
    stream.readline.side_effect = [response + "\r\n" for response in responses]
    monkeypatch.setattr("socket.create_connection", connect)
    if error:
        with pytest.raises(TorControlError, match=error):
            new_identity()
    else:
        new_identity()
    assert [call.args[0].rstrip() for call in stream.write.call_args_list] == commands


def test_new_identity_raises_a_clear_error_when_unreachable(monkeypatch):
    connect = MagicMock(side_effect=ConnectionRefusedError)
    monkeypatch.setattr("socket.create_connection", connect)
    with pytest.raises(TorControlError, match="could not reach Tor"):
        new_identity()


def test_cli_tor_rotate_flag(monkeypatch):
    monkeypatch.delenv("ROBINSHOOD_TOR_ROTATE", raising=False)
    assert _tor_rotate(argparse.Namespace(tor_rotate=True)) is True
    assert _tor_rotate(argparse.Namespace(tor_rotate=False)) is False


def test_cli_tor_rotate_env_fallback(monkeypatch):
    monkeypatch.setenv("ROBINSHOOD_TOR_ROTATE", "1")
    assert _tor_rotate(argparse.Namespace(tor_rotate=False)) is True


def test_cli_tor_control_addr_parses_host_port():
    args = argparse.Namespace(tor_control="10.0.0.5:9999")
    assert _tor_control_addr(args) == ("10.0.0.5", 9999)


def test_cli_tor_control_addr_default(monkeypatch):
    monkeypatch.delenv("ROBINSHOOD_TOR_CONTROL", raising=False)
    assert _tor_control_addr(argparse.Namespace(tor_control=None)) == ("127.0.0.1", 9051)


def test_cli_tor_control_password_precedence(monkeypatch):
    monkeypatch.setenv("ROBINSHOOD_TOR_CONTROL_PASSWORD", "from-env")
    args = argparse.Namespace(tor_control_password="from-flag")
    assert _tor_control_password(args) == "from-flag"
