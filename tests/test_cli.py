from vapt import cli


def test_create_admin_rejects_placeholder_email(capsys):
    assert cli.main(["create-admin", "--email", "YOUR-EMAIL", "--name", "X", "--password", "Abcdefgh1234"]) == 1
    assert "not a valid email" in capsys.readouterr().err


def test_create_admin_rejects_weak_password(capsys):
    assert cli.main(["create-admin", "--email", "a@example.com", "--name", "X", "--password", "short"]) == 1
    assert "12 characters" in capsys.readouterr().err
