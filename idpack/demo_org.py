"""Klinika Demo: a made-up clinic with 40 accounts, for showing the report. Every name in it is invented.

The dates count back from a fixed day and never move, so the numbers stay the same.
"""

from datetime import UTC, datetime, timedelta

from .sources import Account, Directory

TODAY = datetime(2026, 12, 26, 9, 0, tzinfo=UTC)

# Group -> (roles, applications)
GROUPS = {
    "Mjekët": (["Kartela e pacientit: lexim dhe shkrim"], ["Kartela e pacientit"]),
    "Infermierët": (["Kartela e pacientit: lexim"], ["Kartela e pacientit"]),
    "Laboratori": (["Laboratori: rezultatet"], ["Laboratori"]),
    "Recepsioni": (["Rezervimet: lexim dhe shkrim"], ["Rezervimet"]),
    "Financa": (["Faturimi: lexim dhe shkrim"], ["Faturimi"]),
    "IT": (["realm-management: realm-admin"], []),
}

# Name, username, group, created (days ago), last sign-in (days ago or None for never), MFA
PEOPLE = [
    ("Gent Marku", "gent.marku", "IT", 1100, 1, True),
    ("Elira Hoxha", "elira.hoxha", "IT", 860, 2, True),
    ("Arben Kola", "arben.kola", "Mjekët", 1300, 1, True),
    ("Besa Shehu", "besa.shehu", "Mjekët", 1290, 3, True),
    ("Dorian Prifti", "dorian.prifti", "Mjekët", 940, 1, False),
    ("Enkela Gjoka", "enkela.gjoka", "Mjekët", 720, 6, True),
    ("Fatos Dervishi", "fatos.dervishi", "Mjekët", 1250, 203, False),
    ("Ilda Basha", "ilda.basha", "Mjekët", 410, 2, True),
    ("Kujtim Çela", "kujtim.cela", "Mjekët", 1180, 131, False),
    ("Anila Rama", "anila.rama", "Infermierët", 1010, 1, False),
    ("Blerina Toska", "blerina.toska", "Infermierët", 980, 154, False),
    ("Drita Nika", "drita.nika", "Infermierët", 875, 2, True),
    ("Edlira Zeqiri", "edlira.zeqiri", "Infermierët", 640, 89, False),
    ("Flora Hysa", "flora.hysa", "Infermierët", 590, 4, False),
    ("Juliana Meta", "juliana.meta", "Infermierët", 505, 118, False),
    ("Klea Bardhi", "klea.bardhi", "Infermierët", 20, None, False),
    ("Lindita Gashi", "lindita.gashi", "Infermierët", 330, 1, True),
    ("Alban Duka", "alban.duka", "Laboratori", 900, 1, True),
    ("Mirela Kodra", "mirela.kodra", "Laboratori", 760, 3, False),
    ("Neritan Lleshi", "neritan.lleshi", "Laboratori", 610, 97, False),
    ("Ornela Sina", "ornela.sina", "Laboratori", 240, 2, True),
    ("Rezarta Mema", "rezarta.mema", "Recepsioni", 830, 1, False),
    ("Sokol Berisha", "sokol.berisha", "Recepsioni", 450, 1, False),
    ("Teuta Frashëri", "teuta.frasheri", "Recepsioni", 215, None, False),
    ("Valbona Çuni", "valbona.cuni", "Financa", 1020, 1, True),
    ("Zana Pepa", "zana.pepa", "Financa", 700, 5, True),
    ("Agim Vata", "agim.vata", "Financa", 1150, 176, False),
    ("Marsela Lika", "marsela.lika", "", 380, 12, False),
    ("Petrit Doda", "petrit.doda", "", 95, 30, False),
]
LEFT = [
    ("Luan Xhafa", "luan.xhafa", "Mjekët", 1280, 260, False),
    ("Suela Bega", "suela.bega", "Recepsioni", 910, 340, False),
    ("Viktor Leka", "viktor.leka", "Financa", 1090, 415, False),
]
SHARED = [
    ("Recepsioni", "recepsioni", "Recepsioni", 1200, 0, False),
    ("Laboratori", "laborator", "Laboratori", 1200, 1, False),
]
SERVICES = [
    ("Pajisjet e laboratorit", "service-account-pajisjet", "Laboratori: rezultatet", 760, 0),
    ("Rezervimet online", "service-account-rezervimet", "Rezervimet: lexim dhe shkrim", 520, 0),
    ("SMS e vjetër", "service-account-sms", "Rezervimet: lexim dhe shkrim", 990, 312),
]


def _ago(days: int | None) -> datetime | None:
    return None if days is None else TODAY - timedelta(days=days)


def _member(name: str, username: str, group: str, created: int, seen: int | None, mfa: bool) -> Account:
    roles, apps = GROUPS.get(group, ([], []))
    account = Account(
        id=username,
        name=name,
        username=username,
        created=_ago(created),
        groups=[group] if group else [],
        roles=list(roles),
        apps=list(apps),
        mfa=mfa,
        last_sign_in=_ago(seen),
    )
    if group == "IT":
        account.admin, account.admin_why = True, [("realm-admin", "IT")]
    return account


def directory() -> Directory:
    accounts = [_member(*row) for row in PEOPLE + LEFT + SHARED]
    for account in accounts[len(PEOPLE) : len(PEOPLE) + len(LEFT)]:
        account.enabled = False
    for name, username, seen in (("Dritan Mosi", "dritan.mosi", 1), ("", "admin", 140)):
        account = _member(name, username, "", 1350, seen, False)
        account.roles = ["realm-management: realm-admin"]
        account.admin, account.admin_why = True, [("realm-admin", "")]
        accounts.append(account)
    for name, username, role, created, seen in SERVICES:
        account = _member(name, username, "", created, seen, False)
        account.kind, account.mfa = "service", None
        account.roles, account.apps = [role], [role.partition(":")[0]]
        accounts.append(account)
    guest = _member("Studio Kontabël", "studio@kontabel.example.test", "Financa", 300, 8, False)
    guest.kind, guest.mfa, guest.gaps = "guest", None, {"mfa": "mfa_elsewhere"}
    accounts.append(guest)
    return Directory(
        source="demo",
        name="Klinika Demo",
        now=TODAY,
        accounts=accounts,
        open_apps=["Intraneti"],
        limits=[("master_admins", {})],
    )
