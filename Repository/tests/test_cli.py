from crypto_workstation import cli


def test_yes_no(monkeypatch):
    answers = iter(["invalid", "Y", "N"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))

    assert cli.ask_yes_no("Continue? [Y/N]: ") is True
    assert cli.ask_yes_no("Continue? [Y/N]: ") is False


def test_existing_wallet_y_opens(monkeypatch, tmp_path):
    path = tmp_path / "wallet.json"
    path.touch()

    prompts = []
    opened = []

    monkeypatch.setattr(cli, "get_path", lambda: path)
    monkeypatch.setattr(
        cli,
        "ask_yes_no",
        lambda prompt: prompts.append(prompt) or True,
    )
    monkeypatch.setattr(cli, "open_wallet", lambda p: opened.append(p))

    cli.main()

    assert prompts == ["Open wallet? [Y/N]: "]
    assert opened == [path]


def test_existing_wallet_n_exits(monkeypatch, tmp_path):
    path = tmp_path / "wallet.json"
    path.touch()

    monkeypatch.setattr(cli, "get_path", lambda: path)
    monkeypatch.setattr(cli, "ask_yes_no", lambda _: False)

    opened = []
    monkeypatch.setattr(cli, "open_wallet", lambda p: opened.append(p))

    cli.main()

    assert opened == []


def test_new_wallet_y_starts_worker(monkeypatch, tmp_path):
    path = tmp_path / "wallet.json"
    prompts = []
    started = []

    monkeypatch.setattr(cli, "get_path", lambda: path)
    monkeypatch.setattr(
        cli,
        "ask_yes_no",
        lambda prompt: prompts.append(prompt) or True,
    )
    monkeypatch.setattr(cli, "start_worker", lambda: started.append(True) or 0)
    monkeypatch.setattr(cli, "open_wallet", lambda p: None)

    def create_wallet():
        path.touch()

    monkeypatch.setattr(cli, "start_worker", lambda: create_wallet() or 0)

    cli.main()

    assert prompts == ["Get new wallet? [Y/N]: "]
    assert path.exists()


def test_new_wallet_n_exits(monkeypatch, tmp_path):
    path = tmp_path / "wallet.json"

    monkeypatch.setattr(cli, "get_path", lambda: path)
    monkeypatch.setattr(cli, "ask_yes_no", lambda _: False)

    started = []
    monkeypatch.setattr(cli, "start_worker", lambda: started.append(True) or 0)

    cli.main()

    assert started == []
    assert not path.exists()


def test_worker_argument(monkeypatch):
    called = []

    monkeypatch.setattr(
        cli.sys,
        "argv",
        ["ColdAddr", "--coldaddr-worker"],
    )
    monkeypatch.setattr(cli, "new_wallet", lambda: called.append(True))

    cli.main()

    assert called == [True]
