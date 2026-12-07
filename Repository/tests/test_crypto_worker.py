import builtins

import pytest

from crypto_workstation.crypto_worker import _ask_backup


@pytest.mark.parametrize(
    "prompt",
    [
        "Backup done? [Y/N]: ",
        "Fingerprint backed up? [Y/N]: ",
    ],
)
def test_backup_prompt_flushes_before_waiting(monkeypatch, prompt):
    class FakeOutput:
        def __init__(self):
            self.flushed = False
            self.contents = ""

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def write(self, value):
            self.contents += value

        def flush(self):
            self.flushed = True

    class FakeInput:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def readline(self):
            assert output.flushed
            return "y\n"

    output = FakeOutput()
    terminal_input = FakeInput()

    def fake_open(name, mode="r", **kwargs):
        if mode == "r":
            return terminal_input
        return output

    monkeypatch.setattr(builtins, "open", fake_open)

    assert _ask_backup(prompt) is True
    assert output.contents == prompt
    assert output.flushed
