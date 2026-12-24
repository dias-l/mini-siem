"""Analyseur de ``auth.log`` (SSH et sudo).

Une ligne est corrompue si elle ne commence pas par
``Mois Jour HH:MM:SS machine processus:``, ou si sa date n'existe pas.

Événements produits :
* ``ssh_failed``   : ``Failed password for [invalid user] <user> from <ip> ...``
* ``ssh_success``  : ``Accepted <méthode> for <user> from <ip> ...``
* ``sudo_command`` : ``<user> : ... COMMAND=<cmd>``

Les autres lignes valides (CRON, ``Invalid user`` seul, ``Connection closed``,
sessions pam) sont ignorées sans être comptées comme corrompues.
"""
from __future__ import annotations

import re
from pathlib import Path

from .. import timeutils
from ..config import Config
from ..models import Event, SourceStats

# Préfixe syslog : mois, jour (1 ou 2 chiffres), heure, machine, processus[pid]:
# Le nom du processus va jusqu'au premier « [ » ou « : ». Il peut donc contenir
# un tiret ou une barre, comme systemd-logind ou postfix/smtpd.
_PREFIX = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s\[:]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

# L'optionnel « invalid user » couvre les deux variantes du même échec.
_FAILED = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d{1,5})\b"
)
_ACCEPT = re.compile(
    r"^Accepted \S+ for (?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d{1,5})\b"
)
_SUDO = re.compile(r"^(?P<user>\S+)\s*:.*?COMMAND=(?P<cmd>.*)$")


def parse(path: str | Path, config: Config) -> tuple[list[Event], SourceStats]:
    year = config.parsing["auth_log"]["year"]
    offset = config.parsing["auth_log"]["timezone_offset_hours"]

    events: list[Event] = []
    stats = SourceStats(source="ssh")

    # errors="replace" : un caractère illisible est remplacé au lieu de faire
    # planter la lecture. On lit ligne par ligne, sans charger tout le fichier.
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            stats.lines_read += 1
            raw = line.rstrip("\n")
            if raw.strip() == "":
                continue  # ligne vide : ignorée

            # Si la ligne n'a pas le début attendu, on la compte comme corrompue et
            # on continue. Une ligne abîmée ne doit jamais arrêter le programme.
            m = _PREFIX.match(raw)
            if not m:
                stats.corrupted += 1
                continue

            proc, msg = m.group("proc"), m.group("msg")
            try:
                ts = timeutils.parse_syslog_time(
                    m.group("mon"), m.group("day"), m.group("time"),
                    year, offset,
                )
            except (KeyError, ValueError):  # mois inconnu, « Oct 32 », 25 h...
                stats.corrupted += 1
                continue
            host = m.group("host")

            # On regarde quel programme a écrit la ligne : sshd pour les connexions,
            # sudo pour les commandes lancées en administrateur.
            if proc == "sshd":
                fm = _FAILED.match(msg)
                if fm:
                    events.append(Event(
                        timestamp=ts, source="ssh", event_type="ssh_failed", raw=raw,
                        src_ip=fm.group("ip"), src_port=int(fm.group("port")),
                        host=host, user=fm.group("user"),
                    ))
                    stats.events += 1
                    continue

                am = _ACCEPT.match(msg)
                if am:
                    events.append(Event(
                        timestamp=ts, source="ssh", event_type="ssh_success", raw=raw,
                        src_ip=am.group("ip"), src_port=int(am.group("port")),
                        host=host, user=am.group("user"),
                    ))
                    stats.events += 1
                    continue
                # autres lignes sshd : ignorées
                # "Invalid user bob" en fait partie exprès : le même essai a aussi sa
                # ligne "Failed password", on le compterait deux fois.

            elif proc == "sudo":
                # Pas d'IP ici : sudo se lance sur la machine, pas à distance.
                sm = _SUDO.match(msg)
                if sm:
                    events.append(Event(
                        timestamp=ts, source="ssh", event_type="sudo_command", raw=raw,
                        host=host, user=sm.group("user"), command=sm.group("cmd").strip(),
                    ))
                    stats.events += 1
                    continue

            # CRON et tout le reste : ignoré

    return events, stats
