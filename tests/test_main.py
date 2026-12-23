"""Tests de bout en bout : des fichiers de logs jusqu'à alertes.json (F10)."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

import main
from siem.config import Config
from siem.storage import Storage

ROOT = Path(__file__).resolve().parents[1]

# Cinq échecs SSH en cinq secondes : une force brute, donc une alerte R1.
BRUTE_FORCE = "".join(
    f"Oct 12 08:14:0{s} srv sshd[1]: Failed password for root "
    "from 192.0.2.1 port 4000 ssh2\n"
    for s in range(5)
)


@pytest.fixture
def config(tmp_path) -> Config:
    """Un petit projet dans un dossier temporaire : les tests ne touchent ni
    aux vrais logs ni à la vraie base."""
    shutil.copy(ROOT / "config.yaml", tmp_path)
    logs = tmp_path / "data" / "logs"
    logs.mkdir(parents=True)
    for name in ("auth.log", "apache_access.log", "firewall.csv"):
        (logs / name).touch()
    intel = tmp_path / "data" / "threat_intel"
    intel.mkdir()
    (intel / "malicious_ips.csv").write_text("ip,category\n", encoding="utf-8")
    return Config.load(tmp_path / "config.yaml")


def write_log(config: Config, name: str, text: str) -> None:
    (config.path("logs_dir") / name).write_text(text, encoding="utf-8")


def exported_rules(config: Config) -> list[str]:
    alerts = json.loads(config.path("output").read_text(encoding="utf-8"))
    return [a["rule_id"] for a in alerts]


# --- F1 : une ligne abîmée n'arrête pas le programme ----------------------

@pytest.mark.parametrize("name, line", [
    ("auth.log", "Oct 32 08:14:03 srv sshd[1]: Failed password for root "
                 "from 192.0.2.9 port 4000 ssh2"),
    ("auth.log", "Oct 12 08:14:03 srv sshd[1]: Failed password for root "
                 "from 192.0.2.9 port 99999999999999999999 ssh2"),
    ("apache_access.log", '192.0.2.9 - - [32/Oct/2026:15:21:33 +0200] '
                          '"GET / HTTP/1.1" 200 5 "-" "x"'),
    ("apache_access.log", '192.0.2.9 - - [12/Oct/2026:15:21:33 +0200] '
                          '"GET / HTTP/1.1" 200 99999999999999999999 "-" "x"'),
    ("firewall.csv", "2026-10-12T06:00:12Z,DENY,TCP,192.0.2.9,²,"
                     "10.0.1.10,22,60"),
])
def test_damaged_line_does_not_stop_the_program(config, name, line):
    """L'attaque présente dans les autres lignes est toujours trouvée."""
    write_log(config, "auth.log", BRUTE_FORCE)
    with open(config.path("logs_dir") / name, "a", encoding="utf-8") as f:
        f.write(line + "\n")
    main.cmd_run(config)
    assert exported_rules(config) == ["R1"]


# --- Changement de logs ---------------------------------------------------

def test_run_on_other_logs_forgets_the_old_ones(config):
    """Une fois les logs remplacés, run ne garde aucune ancienne alerte."""
    write_log(config, "auth.log", BRUTE_FORCE)
    main.cmd_run(config)
    assert exported_rules(config) == ["R1"]

    write_log(config, "auth.log", "Oct 13 09:00:00 srv CRON[42]: message\n")
    main.cmd_run(config)
    assert exported_rules(config) == []


def test_ingest_keeps_previous_events(config):
    """Utilisé seul, ingest complète la base sans la vider."""
    write_log(config, "auth.log", BRUTE_FORCE)
    main.cmd_ingest(config)
    write_log(config, "auth.log", BRUTE_FORCE.replace("Oct 12", "Oct 13"))
    main.cmd_ingest(config)
    with Storage(config.path("database")) as store:
        assert store.count_events_by_source() == {"ssh": 10}
