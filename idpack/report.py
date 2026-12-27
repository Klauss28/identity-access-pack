"""python -m idpack report: who has access to what, from Keycloak or Microsoft Entra ID. It only reads.

Writes report.html, accounts.csv and findings.csv. Without a source it shows a made-up clinic.
What the source could not tell is shown as unknown, with the reason. The findings are
proposals: the organisation decides.
The Entra source is not tested against a real tenant yet.
"""

import argparse
import csv
import fnmatch
import os
import re
import sys
import unicodedata
import urllib.parse
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import demo_org, http, page, secret, sources
from .kc import KeycloakAdmin
from .sources import Account, Directory, SourceError

FILES = ("report.html", "accounts.csv", "findings.csv")

# Words that name a desk, a role or a purpose, not a person. Compared without ë and ç.
GENERIC_WORDS = set(
    """
    recepsion recepsioni recepsionisti reception receptionist frontdesk sporteli
    info kontakt kontakti contact mail email office zyra sekretaria sekretari sekretare secretary
    admin administrator administratori administrata root sysadmin superuser
    laborator laboratori lab laboratory infermieria infermier infermieri nurse nurses urgjenca emergency
    farmacia pharmacy klinika clinic spitali hospital
    financa finance kontabiliteti accounting arka arketar cashier magazina warehouse shitje shitjet sales
    marketing hr burimenjerezore rezervime rezervimet reservations booking hotel restorant restaurant bar
    test testi tester testuser prova provat demo user useri perdorues perdoruesi guest mysafir temp default
    helpdesk it staff stafi personeli team ekipi shared perbashket pune scanner skaneri printer printeri kiosk
    """.split()
)

TEXT = {
    "sq": {
        "title": "Raporti i aksesit",
        "lead": "Kush ka akses ku, më {date}. Burimi: {source}.",
        "source_demo": "shembull me të dhëna të sajuara",
        "source_keycloak": "Keycloak, realm “{realm}”",
        "source_entra": "Microsoft Entra ID",
        "read": ("Raporti lexoi 1 llogari", "Raporti lexoi {n} llogari"),
        "active": ("1 prej tyre është aktive", "{n} prej tyre janë aktive"),
        "say_admins": ("Një është administrator", "{n} janë administratorë"),
        "say_no_mfa": ("një prej tyre nuk ka MFA", "{n} prej tyre nuk kanë MFA"),
        "say_unused": (
            "Një llogari s’e ka përdorur njeri prej {days} ditësh.",
            "{n} llogari s’i ka përdorur njeri prej {days} ditësh.",
        ),
        "say_generic": ("Një llogari është gjenerike.", "{n} llogari janë gjenerike."),
        "and": " dhe ",
        "say_gaps": "Disa të dhëna burimi nuk i dha: shihni pjesën “{see}”.",
        "say_end": "Raporti vetëm lexon. Asgjë nuk hiqet pa vendimin tuaj.",
        "tile_unused": (
            "llogari që s’e ka përdorur njeri prej {days} ditësh",
            "llogari që s’i ka përdorur njeri prej {days} ditësh",
        ),
        "tile_admins": ("administrator", "administratorë"),
        "tile_admins_no_mfa": ("administrator pa MFA", "administratorë pa MFA"),
        "tile_generic": ("llogari gjenerike", "llogari gjenerike"),
        "tile_unknown": "nuk dihet",
        "tile_more": ("për 1 tjetër nuk dihet", "për {n} të tjera nuk dihet"),
        "findings": "Çfarë duhet vendosur",
        "findings_lead": (
            "Këto janë propozime dhe vendimin e merrni ju. Një llogari mund të dalë në më shumë se një pikë. "
            "Llogaritë e çaktivizuara dalin vetëm te pika e tyre."
        ),
        "level_1": "Vendosini të parat",
        "level_2": "Vendosini pastaj",
        "level_3": "Vendosini në fund",
        "decide": "Për të vendosur",
        "nothing": "Nuk u gjet asnjë rast për",
        "unknown_line": ("Për 1 llogari tjetër nuk dihet.", "Për {n} llogari të tjera nuk dihet."),
        "admins_no_mfa": {
            "title": ("1 administrator pa MFA", "{n} administratorë pa MFA"),
            "why": "Kush ua merr vesh fjalëkalimin, mund të ndryshojë gjithçka që ndryshojnë edhe ata.",
            "decide": "Kush e vendos MFA dhe deri kur? Nëse llogaria nuk duhet më, a mbyllet?",
            "none": "administratorë pa MFA",
        },
        "admins_mfa_unknown": {
            "title": ("1 administrator me MFA të panjohur", "{n} administratorë me MFA të panjohur"),
            "why": "Burimi nuk tregon nëse e kanë faktorin e dytë.",
            "decide": "Kush e kontrollon secilin prej tyre?",
            "none": "administratorë me MFA të panjohur",
        },
        "admins": {
            "title": ("1 administrator", "{n} administratorë"),
            "why": "Këto llogari mund të ndryshojnë përdoruesit, rolet ose konfigurimet.",
            "decide": "A i duhet ende secilit ky rol?",
            "none": "administratorë",
        },
        "unused": {
            "title": (
                "1 llogari që s’e ka përdorur njeri prej {days} ditësh",
                "{n} llogari që s’i ka përdorur njeri prej {days} ditësh",
            ),
            "why": "Një llogari e harruar mbetet derë e hapur, sidomos kur dikush është larguar.",
            "decide": "Cilat mbyllen dhe cilat mbeten? Pyesni përgjegjësin para se të mbyllet ndonjëra.",
            "none": "llogari të papërdorura",
        },
        "generic": {
            "title": ("1 llogari gjenerike", "{n} llogari gjenerike"),
            "why": "Emri nuk tregon një person, prandaj nuk dihet kush hyri. Raporti i njeh vetëm nga emri.",
            "decide": "Kush i përdor? A mund të ketë secili llogarinë e vet?",
            "none": "llogari gjenerike",
        },
        "no_mfa": {
            "title": ("1 llogari tjetër pa MFA", "{n} llogari të tjera pa MFA"),
            "why": "Hyrjen e tyre e mbron vetëm fjalëkalimi. Administratorët janë më lart.",
            "decide": "Cili grup e merr i pari MFA, dhe kur?",
            "none": "llogari të tjera pa MFA",
        },
        "disabled": {
            "title": (
                "1 llogari e çaktivizuar që mban ende role ose grupe",
                "{n} llogari të çaktivizuara që mbajnë ende role ose grupe",
            ),
            "why": "Sot nuk hyjnë dot. Por po u aktivizuan përsëri, i marrin mbrapsht të gjitha akseset.",
            "decide": "A mund t’u hiqen rolet dhe grupet?",
            "none": "llogari të çaktivizuara me role ose grupe",
        },
        "no_access": {
            "title": ("1 llogari pa grup dhe pa rol", "{n} llogari pa grup dhe pa rol"),
            "why": "Mund të kenë mbetur nga dikur, ose aksesi mund t’u jepet brenda vetë aplikacionit.",
            "decide": "A duhen ende?",
            "none": "llogari pa grup dhe pa rol",
        },
        "accounts": "Të gjitha llogaritë",
        "col_account": "Llogaria",
        "col_type": "Lloji",
        "col_access": "Grupet dhe rolet",
        "col_apps": "Aplikacionet",
        "col_admin": "Administrator",
        "col_mfa": "MFA",
        "col_seen": "Hyrja e fundit",
        "col_created": "Krijuar",
        "groups": "Grupe",
        "roles": "Role",
        "person": "person",
        "service": "shërbim",
        "guest": "i ftuar",
        "generic_type": "gjenerike",
        "off": "e çaktivizuar",
        "yes": "po",
        "no": "jo",
        "none": "asnjë",
        "unknown": "nuk dihet",
        "not_for_service": "nuk vlen",
        "maybe_more": "mund të ketë të tjera",
        "never": "asnjë hyrje",
        "through": "përmes {via}",
        "isAdmin": "e shënuar si administrator te Microsoft",
        "created_on": "krijuar më {date}",
        "seen_on": "hyrja e fundit më {date}",
        "open_apps": "Aplikacione ku hyn çdo përdorues aktiv",
        "open_apps_lead": (
            "Burimi nuk tregon kufizim për këto aplikacione, prandaj nuk janë përsëritur te çdo llogari. "
            "Vetë aplikacioni mund të ketë rregulla të tjera."
        ),
        "own_rules": "Këto aplikacione kanë rregulla të vetat të hyrjes, që raporti nuk i lexon dot: {apps}.",
        "limits": "Çfarë nuk pa ky raport",
        "gap_last_sign_in": "Hyrja e fundit nuk dihet për {n} llogari.",
        "gap_mfa": "MFA nuk dihet për {n} llogari.",
        "gap_admin": "Nuk dihet nëse janë administratorë {n} llogari.",
        "gap_roles": "Rolet mund të mos jenë të plota për {n} llogari.",
        "gap_groups": "Grupet nuk dihen për {n} llogari.",
        "gap_apps": "Aplikacionet mund të mos jenë të plota për {n} llogari.",
        "refused": "Burimi nuk e dha këtë të dhënë (përgjigjja {status}). Zakonisht mungon një leje leximi.",
        "events_off": "Keycloak nuk e mban hyrjen e fundit te llogaria, dhe ruajtja e ngjarjeve është e fikur.",
        "events_no_login": "Keycloak i ruan ngjarjet, por jo hyrjet.",
        "events_short": (
            "Keycloak i ruan ngjarjet vetëm {retention} ditë, më pak se {days} ditët e raportit. "
            "Mungesa e një hyrjeje nuk tregon që llogaria është e papërdorur."
        ),
        "events_young": (
            "Hyrjet e ruajtura nuk shkojnë {days} ditë prapa. "
            "Mungesa e një hyrjeje nuk tregon që llogaria është e papërdorur."
        ),
        "mfa_elsewhere": "Hyrja bëhet përmes një ofruesi tjetër identiteti dhe faktori i dytë kontrollohet atje.",
        "mfa_not_covered": "Raporti i Microsoft-it për MFA nuk i ka. Llogaritë e çaktivizuara nuk janë kurrë aty.",
        "no_p1": "Microsoft e jep këtë vetëm me licencën Entra ID P1, që kjo organizatë nuk e ka.",
        "graph_refused": "Microsoft Graph nuk e pranoi kërkesën për hyrjet e fundit (përgjigjja {status}).",
        "renewals": (
            "Hyrja e fundit vjen vetëm nga hyrjet e reja që ruan Keycloak. "
            "Kush vetëm vazhdon një hyrje të vjetër, mund të duket sikur nuk e përdor llogarinë."
        ),
        "guest_mfa": "zakonisht kontrollohet te organizata e vet",
        "service_not_read": "Raporti nuk e lexon këtë për llogaritë e shërbimit në Entra ID.",
        "clients_hidden": (
            "Llogaria e raportit nuk i sheh rolet e aplikacioneve, as ato të administrimit. "
            "I duhet e drejta view-clients."
        ),
        "realm_hidden": (
            "Llogaria e raportit nuk i sheh rolet e realm-it, dhe ato mund të japin edhe administrim. "
            "I duhet e drejta view-realm."
        ),
        "clients_refused": (
            "Lista e aplikacioneve nuk u lexua (përgjigjja {status}). Mungojnë llogaritë e shërbimit dhe "
            "aplikacionet ku hyn çdo përdorues."
        ),
        "service_refused": "{n} llogari shërbimi nuk u lexuan dhe mungojnë në raport.",
        "open_apps_refused": "Aplikacionet ku hyn çdo përdorues nuk u lexuan (përgjigjja {status}).",
        "roles_unmatched": "{n} role administrimi i mban dikush që raporti nuk e gjeti te llogaritë.",
        "read_only_roles_kc": "Rolet që vetëm lexojnë konfigurimet (view, query) nuk numërohen si administrator.",
        "read_only_roles_entra": (
            "Këto role vetëm lexojnë dhe nuk numërohen si administrator: {roles}. Çdo rol tjetër numërohet."
        ),
        "master_admins": "Administratorët e realm-it “master” mund ta ndryshojnë këtë realm, por nuk dalin këtu.",
        "pim": "Rolet që aktivizohen sipas nevojës (PIM) nuk lexohen, vetëm ato që janë aktive tani.",
        "app_permissions": (
            "Nuk lexohen lejet që kanë vetë aplikacionet te të dhënat e Microsoft 365, dhe as grupet brenda grupeve."
        ),
        "untested": "Leximi i Entra ID nuk është provuar ende me një organizatë të vërtetë.",
        "mfa_meaning": "MFA “po” do të thotë që faktori i dytë është regjistruar, jo që kërkohet në çdo hyrje.",
        "outside": "Llogaritë që një aplikacion i mban vetë, jashtë këtij burimi, nuk duken këtu.",
        "csv_accounts": [
            "Emri",
            "Përdoruesi",
            "Aktive",
            "Lloji",
            "Grupet",
            "Rolet",
            "Aplikacionet",
            "Administrator",
            "Pse administrator",
            "MFA",
            "Hyrja e fundit",
            "Krijuar",
            "Çfarë nuk dihet",
        ],
        "csv_findings": ["Radha", "Gjetja", "Emri", "Përdoruesi", "Hollësi", "Për të vendosur"],
    },
    "en": {
        "title": "Access report",
        "lead": "Who has access to what, on {date}. Source: {source}.",
        "source_demo": "example with made-up data",
        "source_keycloak": "Keycloak, realm “{realm}”",
        "source_entra": "Microsoft Entra ID",
        "read": ("The report read 1 account", "The report read {n} accounts"),
        "active": ("1 of them is active", "{n} of them are active"),
        "say_admins": ("One is an administrator", "{n} are administrators"),
        "say_no_mfa": ("one of them has no MFA", "{n} of them have no MFA"),
        "say_unused": ("Nobody used one account for {days} days.", "Nobody used {n} accounts for {days} days."),
        "say_generic": ("One account is generic.", "{n} accounts are generic."),
        "and": " and ",
        "say_gaps": "The source did not give some of the data: see “{see}”.",
        "say_end": "The report only reads. Nothing is removed without your decision.",
        "tile_unused": ("account nobody used for {days} days", "accounts nobody used for {days} days"),
        "tile_admins": ("administrator", "administrators"),
        "tile_admins_no_mfa": ("administrator without MFA", "administrators without MFA"),
        "tile_generic": ("generic account", "generic accounts"),
        "tile_unknown": "unknown",
        "tile_more": ("1 more is unknown", "{n} more are unknown"),
        "findings": "What to decide",
        "findings_lead": (
            "These are proposals, and the decision is yours. An account can appear under more than one point. "
            "Disabled accounts appear only under their own point."
        ),
        "level_1": "Decide first",
        "level_2": "Decide next",
        "level_3": "Decide last",
        "decide": "To decide",
        "nothing": "No case was found for",
        "unknown_line": ("1 more account is unknown.", "{n} more accounts are unknown."),
        "admins_no_mfa": {
            "title": ("1 administrator without MFA", "{n} administrators without MFA"),
            "why": "Whoever learns their password can change everything they can change.",
            "decide": "Who sets up MFA, and by when? If the account is no longer needed, can it be closed?",
            "none": "administrators without MFA",
        },
        "admins_mfa_unknown": {
            "title": ("1 administrator with unknown MFA", "{n} administrators with unknown MFA"),
            "why": "The source does not show whether they have a second factor.",
            "decide": "Who checks each of them?",
            "none": "administrators with unknown MFA",
        },
        "admins": {
            "title": ("1 administrator", "{n} administrators"),
            "why": "These accounts can change users, roles or settings.",
            "decide": "Does each of them still need this role?",
            "none": "administrators",
        },
        "unused": {
            "title": ("1 account nobody used for {days} days", "{n} accounts nobody used for {days} days"),
            "why": "A forgotten account stays an open door, most of all when someone has left.",
            "decide": "Which ones close and which ones stay? Ask the person in charge before closing any.",
            "none": "unused accounts",
        },
        "generic": {
            "title": ("1 generic account", "{n} generic accounts"),
            "why": "The name is not a person's, so nobody can tell who signed in. The report judges by name only.",
            "decide": "Who uses them? Can each person have an account of their own?",
            "none": "generic accounts",
        },
        "no_mfa": {
            "title": ("1 other account without MFA", "{n} other accounts without MFA"),
            "why": "Only a password protects their sign-in. Administrators are listed above.",
            "decide": "Which group gets MFA first, and when?",
            "none": "other accounts without MFA",
        },
        "disabled": {
            "title": (
                "1 disabled account that still holds roles or groups",
                "{n} disabled accounts that still hold roles or groups",
            ),
            "why": "They cannot sign in today. If they are enabled again, all their access comes back.",
            "decide": "Can their roles and groups be removed?",
            "none": "disabled accounts with roles or groups",
        },
        "no_access": {
            "title": ("1 account with no group and no role", "{n} accounts with no group and no role"),
            "why": "They may be left over, or the application itself may give them access.",
            "decide": "Are they still needed?",
            "none": "accounts with no group and no role",
        },
        "accounts": "All accounts",
        "col_account": "Account",
        "col_type": "Type",
        "col_access": "Groups and roles",
        "col_apps": "Applications",
        "col_admin": "Administrator",
        "col_mfa": "MFA",
        "col_seen": "Last sign-in",
        "col_created": "Created",
        "groups": "Groups",
        "roles": "Roles",
        "person": "person",
        "service": "service",
        "guest": "guest",
        "generic_type": "generic",
        "off": "disabled",
        "yes": "yes",
        "no": "no",
        "none": "none",
        "unknown": "unknown",
        "not_for_service": "not applicable",
        "maybe_more": "there may be more",
        "never": "no sign-in",
        "through": "through {via}",
        "isAdmin": "marked as administrator by Microsoft",
        "created_on": "created on {date}",
        "seen_on": "last sign-in on {date}",
        "open_apps": "Applications every active user can sign in to",
        "open_apps_lead": (
            "The source shows no restriction for these applications, so they are not repeated on each account. "
            "The application itself may have other rules."
        ),
        "own_rules": "These applications have their own sign-in rules, which the report cannot read: {apps}.",
        "limits": "What this report could not see",
        "gap_last_sign_in": "The last sign-in is unknown (accounts: {n}).",
        "gap_mfa": "MFA is unknown (accounts: {n}).",
        "gap_admin": "It is unknown whether they are administrators (accounts: {n}).",
        "gap_roles": "The roles may be incomplete (accounts: {n}).",
        "gap_groups": "The groups are unknown (accounts: {n}).",
        "gap_apps": "The applications may be incomplete (accounts: {n}).",
        "refused": "The source did not give this (answer {status}). Usually a read permission is missing.",
        "events_off": "Keycloak keeps no last sign-in on the account, and saving of events is off.",
        "events_no_login": "Keycloak saves events, but not sign-ins.",
        "events_short": (
            "Keycloak keeps events for only {retention} days, less than the report's {days} days. "
            "A missing sign-in does not show that the account is unused."
        ),
        "events_young": (
            "The saved sign-ins do not go back {days} days. "
            "A missing sign-in does not show that the account is unused."
        ),
        "mfa_elsewhere": "They sign in through another identity provider, and the second factor is checked there.",
        "mfa_not_covered": "Microsoft's MFA report does not have them. Disabled accounts are never in it.",
        "no_p1": "Microsoft gives this only with the Entra ID P1 licence, which this organisation does not have.",
        "graph_refused": "Microsoft Graph refused the request for the last sign-ins (answer {status}).",
        "renewals": (
            "The last sign-in comes only from new sign-ins that Keycloak saved. "
            "Someone who only continues an old session can look as if they do not use the account."
        ),
        "guest_mfa": "usually checked by their own organisation",
        "service_not_read": "The report does not read this for service accounts in Entra ID.",
        "clients_hidden": (
            "The report's account cannot see the roles of applications, and the administration roles are among them. "
            "It needs the role view-clients."
        ),
        "realm_hidden": (
            "The report's account cannot see the roles of the realm, and those can give administration too. "
            "It needs the role view-realm."
        ),
        "clients_refused": (
            "The list of applications was not read (answer {status}). Service accounts and applications open to "
            "every user are missing."
        ),
        "service_refused": "Service accounts that could not be read and are missing from the report: {n}.",
        "open_apps_refused": "The applications open to every user were not read (answer {status}).",
        "roles_unmatched": "Administration roles held by someone the report did not find among the accounts: {n}.",
        "read_only_roles_kc": "Roles that only read settings (view, query) do not count as administrator.",
        "read_only_roles_entra": (
            "These roles only read and do not count as administrator: {roles}. Every other role counts."
        ),
        "master_admins": "Administrators of the realm “master” can change this realm, but are not listed here.",
        "pim": "Roles that are switched on when needed (PIM) are not read, only those active now.",
        "app_permissions": (
            "The report does not read the permissions that applications themselves have on Microsoft 365 data, "
            "or groups inside groups."
        ),
        "untested": "Reading Entra ID is not tested against a real tenant yet.",
        "mfa_meaning": "MFA “yes” means a second factor is registered, not that every sign-in asks for it.",
        "outside": "Accounts that an application keeps by itself, outside this source, do not show here.",
        "csv_accounts": [
            "Name",
            "Username",
            "Enabled",
            "Type",
            "Groups",
            "Roles",
            "Applications",
            "Administrator",
            "Why administrator",
            "MFA",
            "Last sign-in",
            "Created",
            "What is unknown",
        ],
        "csv_findings": ["Order", "Finding", "Name", "Username", "Details", "To decide"],
    },
}

CSS = """
@page{size:A4 landscape;margin:12mm}
main{max-width:1180px}td,li,p,h1,h4{overflow-wrap:anywhere}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:22px 0}
.stats div{border:1px solid var(--line);border-top:3px solid var(--accent);border-radius:8px;padding:12px 14px}
.stats b{display:block;font:700 34px/1.1 "Red Hat Display","Segoe UI",sans-serif}
.stats b.words{font-size:21px;line-height:37px}.stats small{display:block;color:var(--muted)}
.level{margin:28px 0 0;font-size:17px;color:var(--accent)}
.finding{border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:10px 0}
.finding h4{margin:0 0 8px;font:700 18px/1.2 "Red Hat Display","Segoe UI",sans-serif}.finding p{margin-bottom:6px}
.who{list-style:none;margin:10px 0 0;padding:0;display:grid;grid-template-columns:1fr 1fr;column-gap:28px}
.who li{break-inside:avoid;padding:5px 0;border-top:1px solid var(--line)}
.who small,td small{display:block;color:var(--muted);font-size:13px}
.accounts{font-size:14px}.accounts td{min-width:76px}.accounts td:first-child{min-width:150px}
.accounts td:nth-child(2),.accounts td:nth-child(n+7){white-space:nowrap}
.tag{font-size:12px;font-weight:600;border:1px solid var(--line);border-radius:4px;padding:0 5px;white-space:nowrap}
.limits li{margin-bottom:8px;max-width:80ch}
@media(max-width:700px){
main{padding:22px 16px 48px}h1{font-size:25px}.stats{grid-template-columns:1fr 1fr}.who{grid-template-columns:1fr}
.accounts,.accounts tbody,.accounts tr,.accounts td{display:block}.accounts thead{display:none}
.accounts tr{border:1px solid var(--line);border-radius:8px;padding:8px 12px;margin:0 0 10px}
.accounts td{border:0;padding:3px 0 3px 112px;position:relative;min-height:27px}
.accounts td:first-child{padding-left:0}
.accounts td::before{content:attr(data-label);position:absolute;left:0;width:104px;
color:var(--muted);font-size:13px}
.accounts td:first-child::before{content:none}}
@media print{body{font-size:11px}.finding{break-inside:avoid-page}.accounts{font-size:10px}
.accounts td{min-width:0}thead{display:table-header-group}h1{font-size:24px}}
"""


@dataclass
class Finding:
    code: str
    level: int
    accounts: list[Account]
    unknown: int = 0


# What the numbers mean


def _plain(text: str) -> str:
    """Lower case, without ë and ç."""
    split = unicodedata.normalize("NFKD", text.lower())
    return "".join(char for char in split if not unicodedata.combining(char))


def _words(text: str) -> list[str]:
    return [word for word in (part.rstrip("0123456789") for part in re.split(r"[\W_]+", _plain(text))) if word]


def is_generic(username: str, name: str, patterns: list[str] = ()) -> bool:
    """Does the user name stand for a desk or a purpose? `arta.admin` with a person's name does not."""
    local = username.partition("#EXT#")[0].rpartition("_")[0] if "#EXT#" in username else username.partition("@")[0]
    parts, names = _words(local), _words(name)
    if any(fnmatch.fnmatchcase(_plain(local), _plain(pattern)) for pattern in patterns):
        return True
    if not parts:
        return False
    if all(part in GENERIC_WORDS for part in parts):
        return True
    if not names:
        return any(part in GENERIC_WORDS for part in parts)
    if names[0] not in GENERIC_WORDS:
        has_person = any(part in names for part in parts if part not in GENERIC_WORDS)
        return parts[0] in GENERIC_WORDS and not has_person
    return parts[0] in GENERIC_WORDS or not any(part in names for part in parts)


def is_unused(account: Account, now: datetime, days: int) -> bool | None:
    """None means that nobody can tell from this source."""
    edge = now - timedelta(days=days)
    if account.last_sign_in:
        return account.last_sign_in <= edge
    if account.created and account.created > edge:
        return False  # younger than the period, so it cannot be unused for that long
    if "last_sign_in" in account.gaps or not account.created:
        return None
    return True


def find(directory: Directory, days: int) -> list[Finding]:
    active = [account for account in directory.accounts if account.enabled]
    disabled = [account for account in directory.accounts if not account.enabled]
    people = [account for account in active if account.kind != "service"]
    admins = [account for account in active if account.admin]
    maybe_admins = [account for account in active if account.admin is None]
    unused = {id(account): is_unused(account, directory.now, days) for account in active}

    def holds(account: Account) -> bool:
        return bool(account.groups or account.roles or account.apps)

    def may_hold(account: Account) -> bool:
        return not holds(account) and any(name in account.gaps for name in ("groups", "roles", "apps"))

    def pick(accounts, test) -> list[Account]:
        return [account for account in accounts if test(account)]

    return [
        Finding(
            "admins_no_mfa",
            1,
            pick(people, lambda a: a.admin and a.mfa is False),
            len(pick(people, lambda a: a.admin is not False and a.mfa is not True and None in (a.admin, a.mfa))),
        ),
        Finding("admins_mfa_unknown", 1, pick(people, lambda a: a.admin and a.mfa is None)),
        Finding("admins", 2, admins, len(maybe_admins)),
        Finding(
            "unused",
            2,
            pick(active, lambda a: unused[id(a)]),
            len(pick(active, lambda a: unused[id(a)] is None)),
        ),
        Finding("generic", 2, pick(active, lambda a: a.generic)),
        Finding(
            "no_mfa",
            2,
            pick(people, lambda a: not a.admin and a.mfa is False),
            len(pick(people, lambda a: not a.admin and a.mfa is None)),
        ),
        Finding("disabled", 3, pick(disabled, holds), len(pick(disabled, may_hold))),
        Finding(
            "no_access",
            3,
            pick(active, lambda a: not holds(a) and not may_hold(a)),
            len(pick(active, may_hold)),
        ),
    ]


def key_numbers(findings: list[Finding]) -> dict[str, tuple[int, int]]:
    """The four numbers at the top: how many, and for how many more the source cannot tell."""
    by_code = {finding.code: finding for finding in findings}
    return {
        code: (len(by_code[code].accounts), by_code[code].unknown)
        for code in ("unused", "admins", "admins_no_mfa", "generic")
    }


# Words


class Words:
    def __init__(self, lang: str, directory: Directory, days: int):
        self.lang = lang
        self.text = TEXT[lang]
        self.values = {"days": days, **directory.facts}

    def __call__(self, key: str, n: int | None = None, **values) -> str:
        return self.fill(self.text[key], n, **values)

    def fill(self, text, n: int | None = None, **values) -> str:
        if isinstance(text, tuple):
            text = text[0] if n == 1 else text[1]
        return text.format(**{**self.values, "n": n, **values})

    def date(self, moment: datetime | None) -> str:
        if not moment:
            return self("unknown")
        months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
        if self.lang == "en":
            return f"{moment.day} {months[moment.month - 1]} {moment.year}"
        return f"{moment:%d.%m.%Y}"

    def gap(self, code: str) -> str:
        """The reason of a gap. 'refused:403' carries the answer of the server."""
        key, _, status = code.partition(":")
        return self(key, status=status)

    def kind(self, account: Account) -> str:
        return self("generic_type" if account.generic and account.kind == "person" else account.kind)

    def flag(self, value: bool | None) -> str:
        return self("unknown" if value is None else "yes" if value else "no")

    def mfa(self, account: Account) -> str:
        if account.kind == "service":
            return self("not_for_service")
        note = self.guest_note(account)
        return self.flag(account.mfa) + (f" ({note})" if note else "")

    def guest_note(self, account: Account) -> str:
        """A guest's own organisation usually asks for the second factor, so a missing one here is not a plain no."""
        return self("guest_mfa") if account.kind == "guest" and account.mfa is False else ""

    def seen(self, account: Account) -> str:
        if account.last_sign_in:
            return self.date(account.last_sign_in)
        return self("unknown" if "last_sign_in" in account.gaps else "never")

    def why_admin(self, account: Account) -> str:
        said = []
        for role, via in account.admin_why:
            role = self("isAdmin") if role == "isAdmin" else role
            said.append(role + (f" ({self('through', via=via)})" if via else ""))
        return ", ".join(said)

    def several(self, account: Account, name: str) -> str:
        items = getattr(account, name)
        if not items:
            return self("unknown" if name in account.gaps else "none")
        if name == "apps":
            via = account.app_via
            items = [f"{app} ({self('through', via=via[app])})" if app in via else app for app in items]
        return ", ".join(items) + (f" ({self('maybe_more')})" if name in account.gaps else "")

    def detail(self, code: str, account: Account) -> str:
        parts = [self._detail(code, account)]
        if code in ("admins_no_mfa", "no_mfa") and account.kind == "guest":
            parts.append(f"MFA: {self.guest_note(account)}")
        return ". ".join(part for part in parts if part)

    def _detail(self, code: str, account: Account) -> str:
        if code.startswith("admins"):
            return self.why_admin(account)
        if code == "unused" and account.last_sign_in:
            return self("seen_on", date=self.date(account.last_sign_in))
        if code in ("unused", "no_access"):
            text = self("created_on", date=self.date(account.created))
            return f"{self('never')}, {text}" if code == "unused" else text
        held = [("groups", account.groups), ("roles", account.roles if code == "disabled" else [])]
        if code == "disabled" and not account.groups and not account.roles:
            held = [("col_apps", account.apps)]
        return ". ".join(f"{self(key)}: {', '.join(items)}" for key, items in held if items)


def limit_lines(directory: Directory, words: Words) -> list[tuple[str, str]]:
    """(what is unknown, why) for the last section of the report."""
    lines = []
    counted = Counter((name, code) for account in directory.accounts for name, code in account.gaps.items())
    order = ("last_sign_in", "mfa", "admin", "roles", "groups", "apps")
    for (name, code), n in sorted(counted.items(), key=lambda item: (order.index(item[0][0]), item[0][1])):
        lines.append((words(f"gap_{name}", n), words.gap(code)))
    explained = {code for _, code in counted}
    lines += [("", words(key, **values)) for key, values in directory.limits if key not in explained]
    return lines + [("", words("mfa_meaning")), ("", words("outside"))]


# The page


def _summary(directory: Directory, findings: list[Finding], words: Words) -> str:
    numbers = key_numbers(findings)
    total, active = len(directory.accounts), sum(account.enabled for account in directory.accounts)
    said = [words("read", total) + ("." if active == total else words("and") + words("active", active) + ".")]
    admins, unknown = numbers["admins"]
    without, without_unknown = numbers["admins_no_mfa"]
    if admins or not unknown:
        said.append(words("say_admins", admins))
        said[-1] += words("and") + words("say_no_mfa", without) + "." if without else "."
    for code in ("unused", "generic"):
        count, unknown = numbers[code]
        if count:
            said.append(words(f"say_{code}", count))
    if any(account.gaps for account in directory.accounts):
        said.append(words("say_gaps", see=words("limits")))
    return " ".join([*said, words("say_end")])


def _tiles(findings: list[Finding], words: Words) -> str:
    tiles = []
    for code, (count, unknown) in key_numbers(findings).items():
        more = ""
        if unknown and not count:
            value = f'<b class="words">{words("tile_unknown")}</b>'
        else:
            value = f"<b>{count}</b>"
            more = f"<small>{words('tile_more', unknown)}</small>" if unknown else ""
        tiles.append(f"<div>{value}{words(f'tile_{code}', count)}{more}</div>")
    return f'<div class="stats">{"".join(tiles)}</div>'


def _shown_name(account: Account) -> str:
    return account.name or account.username or account.id


def _findings(findings: list[Finding], words: Words) -> str:
    html = [f"<h2>{words('findings')}</h2><p>{words('findings_lead')}</p>"]
    for level in (1, 2, 3):
        cards = []
        for finding in findings:
            if finding.level != level or not finding.accounts:
                continue
            text = words.text[finding.code]
            people = []
            for account in finding.accounts:
                second = [account.username] if account.name else []
                second.append(words.detail(finding.code, account))
                small = " · ".join(page.esc(part) for part in second if part)
                people.append(f"<li>{page.esc(_shown_name(account))}<small>{small}</small></li>")
            more = f"<p>{words('unknown_line', finding.unknown)}</p>" if finding.unknown else ""
            cards.append(
                f'<section class="finding"><h4>{words.fill(text["title"], len(finding.accounts))}</h4>'
                f"<p>{words.fill(text['why'])}</p>{more}"
                f"<p><b>{words('decide')}:</b> {words.fill(text['decide'])}</p>"
                f'<ul class="who">{"".join(people)}</ul></section>'
            )
        if cards:
            html.append(f'<h3 class="level">{words(f"level_{level}")}</h3>{"".join(cards)}')
    empty = [
        words.text[finding.code]["none"]
        for finding in findings
        if not finding.accounts and not finding.unknown and finding.code != "admins_mfa_unknown"
    ]
    if empty:
        html.append(f'<p class="muted">{words("nothing")}: {", ".join(empty)}.</p>')
    return "".join(html)


def _table(directory: Directory, words: Words) -> str:
    columns = ("account", "type", "access", "apps", "admin", "mfa", "seen", "created")
    head = "".join(f"<th>{words(f'col_{name}')}</th>" for name in columns)
    rows = []
    for account in sorted(directory.accounts, key=lambda item: _plain(_shown_name(item))):
        off = "" if account.enabled else f' <span class="tag">{words("off")}</span>'
        username = f"<small>{page.esc(account.username)}</small>" if account.name else ""
        access = "".join(
            f"<div>{words(name)}: {page.esc(words.several(account, name))}</div>" for name in ("groups", "roles")
        )
        reason = f"<small>{page.esc(words.why_admin(account))}</small>" if account.admin_why else ""
        mfa_class = {True: "good", False: "bad"}.get(account.mfa, "muted")
        if account.kind in ("service", "guest") and not account.mfa:
            mfa_class = "muted"
        note = words.guest_note(account)
        mfa, note = (words.flag(account.mfa), f"<small>{note}</small>") if note else (words.mfa(account), "")
        cells = (
            f"<b>{page.esc(_shown_name(account))}</b>{off}{username}",
            words.kind(account),
            access,
            page.esc(words.several(account, "apps")),
            words.flag(account.admin) + reason,
            f'<span class="{mfa_class}">{mfa}</span>{note}',
            words.seen(account),
            words.date(account.created),
        )
        labels = [words(f"col_{name}") for name in columns]
        pairs = zip(labels, cells, strict=True)
        rows.append("<tr>" + "".join(f'<td data-label="{label}">{cell}</td>' for label, cell in pairs) + "</tr>")
    return (
        f"<h2>{words('accounts')}</h2>"
        f'<div class="table"><table class="accounts"><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table></div>"
    )


def render(directory: Directory, days: int, lang: str) -> str:
    words = Words(lang, directory, days)
    findings = find(directory, days)
    source = words(f"source_{directory.source}", realm=directory.facts.get("realm", directory.name))
    title = f"{words('title')}: {directory.name}"
    body = [
        f"<h1>{page.esc(title)}</h1>",
        f'<p class="muted">{page.esc(words("lead", date=words.date(directory.now), source=source))}</p>',
        f"<p>{_summary(directory, findings, words)}</p>",
        _tiles(findings, words),
        _findings(findings, words),
        _table(directory, words),
    ]
    if directory.open_apps:
        apps = "".join(f"<li>{page.esc(app)}</li>" for app in sorted(directory.open_apps, key=_plain))
        body.append(f"<h2>{words('open_apps')}</h2><p>{words('open_apps_lead')}</p><ul>{apps}</ul>")
    if directory.own_rules:
        body.append(f"<p>{page.esc(words('own_rules', apps=', '.join(sorted(directory.own_rules))))}</p>")
    lines = [
        f"<li>{f'<b>{page.esc(what)}</b> ' if what else ''}{page.esc(why)}</li>"
        for what, why in limit_lines(directory, words)
    ]
    body.append(f'<h2>{words("limits")}</h2><ul class="limits">{"".join(lines)}</ul>')
    return page.document(title, "".join(body), lang, CSS)


# The files


def _cell(value) -> str:
    """Excel runs a cell that starts with one of these signs as a formula. A leading ' keeps it as text."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def _write_csv(path: Path, lang: str, rows: list[list]) -> None:
    # Excel with Albanian settings splits columns at a semicolon, with English settings at a comma.
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file, delimiter=";" if lang == "sq" else ",")
        writer.writerows([_cell(value) for value in row] for row in rows)


def account_rows(directory: Directory, words: Words) -> list[list]:
    def day(moment: datetime | None) -> str:
        return moment.date().isoformat() if moment else ""

    rows = [words.text["csv_accounts"]]
    for account in directory.accounts:
        rows.append(
            [
                account.name,
                account.username,
                words.flag(account.enabled),
                words.kind(account),
                words.several(account, "groups"),
                words.several(account, "roles"),
                words.several(account, "apps"),
                words.flag(account.admin),
                words.why_admin(account),
                words.mfa(account),
                day(account.last_sign_in) or words.seen(account),
                day(account.created) or words("unknown"),
                " ".join(f"{words(_FIELD_NAMES[name])}: {words.gap(code)}" for name, code in account.gaps.items()),
            ]
        )
    return rows


_FIELD_NAMES = {
    "last_sign_in": "col_seen",
    "mfa": "col_mfa",
    "admin": "col_admin",
    "roles": "roles",
    "groups": "groups",
    "apps": "col_apps",
}


def finding_rows(findings: list[Finding], words: Words) -> list[list]:
    rows = [words.text["csv_findings"]]
    for finding in findings:
        text = words.text[finding.code]
        for account in finding.accounts:
            rows.append(
                [
                    f"{finding.level}. {words(f'level_{finding.level}')}",
                    words.fill(text["none"]),
                    account.name,
                    account.username,
                    words.detail(finding.code, account),
                    words.fill(text["decide"]),
                ]
            )
    return rows


def write(directory: Directory, days: int, lang: str, out: Path, patterns: list[str] = ()) -> list[Finding]:
    """Mark generic accounts, then write the three files. Other files in the folder stay as they are."""
    for account in directory.accounts:
        account.generic = account.kind != "service" and is_generic(account.username, account.name, patterns)
    findings = find(directory, days)
    words = Words(lang, directory, days)
    out.mkdir(parents=True, exist_ok=True)
    (out / FILES[0]).write_text(render(directory, days, lang), encoding="utf-8", newline="\n")
    _write_csv(out / FILES[1], lang, account_rows(directory, words))
    _write_csv(out / FILES[2], lang, finding_rows(findings, words))
    return findings


# The command


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m idpack report",
        description="Who has access to what, as a page and as CSV. The source is only read, never changed.",
        epilog=f"""
Passwords and secrets are never options. They come from the environment or from a prompt.

Keycloak
  IDPACK_KC_PASSWORD (with --username) or IDPACK_KC_SECRET (with --client-id).
  The account needs these roles of realm-management: view-users, view-clients, view-realm, view-events.
  From Keycloak 26.8 on, a client also needs the client scope kc-admin-api (Clients, Client scopes, Default).
  The last sign-in needs saved user events (Realm settings, Events) that go back --unused-days or more.

Microsoft Entra ID ({sources.UNTESTED})
  Signs in with a code on Microsoft's page, or takes a token from IDPACK_GRAPH_TOKEN.
  The app registration must allow public client flows. Read permissions only:
  {", ".join(sources.SCOPES)}.
  The last sign-in and the MFA report need Entra ID P1.

Examples
  python -m idpack report
  python -m idpack report --source keycloak --url https://sso.example.test --realm klinika --username raporti
  python -m idpack report --source entra --tenant TENANT-ID --client-id APP-ID
""",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument("--source", choices=("demo", "keycloak", "entra"), default="demo", help="default: demo")
    parser.add_argument("--url", help="Keycloak: address of the server")
    parser.add_argument("--realm", help="Keycloak: the realm to read")
    parser.add_argument("--username", help="Keycloak: sign in as this person")
    parser.add_argument("--auth-realm", help="Keycloak: realm of the person (default: master)")
    parser.add_argument("--client-id", help="Keycloak: client with a service account. Entra: application id")
    parser.add_argument("--tenant", help="Entra: tenant id")
    parser.add_argument("--unused-days", type=int, default=90, metavar="N", help="default: 90")
    parser.add_argument(
        "--generic",
        action="append",
        default=[],
        metavar="PATTERN",
        help="one more user name to count as generic; * stands for anything, can be repeated",
    )
    parser.add_argument("--name", help="name of the organisation in the title")
    parser.add_argument("--lang", choices=("sq", "en"), default="en", help="language of the report (default: en)")
    parser.add_argument("--out", type=Path, help="folder for the files (default: out/report-SOURCE)")
    return parser


def _check(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    allowed = {
        "demo": (),
        "keycloak": ("url", "realm", "username", "auth_realm", "client_id"),
        "entra": ("tenant", "client_id"),
    }[args.source]
    for name in ("url", "realm", "username", "auth_realm", "client_id", "tenant"):
        if getattr(args, name) and name not in allowed:
            parser.error(f"--{name.replace('_', '-')} does not go with --source {args.source}")
    if args.unused_days < 1 or args.unused_days > 3650:
        parser.error("--unused-days must be between 1 and 3650")
    if args.source == "keycloak":
        if not args.url or not args.realm:
            parser.error("--source keycloak needs --url and --realm")
        if bool(args.username) == bool(args.client_id):
            parser.error("--source keycloak needs either --username or --client-id")
        if "@" in urllib.parse.urlsplit(args.url).netloc:
            parser.error("--url must not contain a user name or password")


def _read(parser: argparse.ArgumentParser, args: argparse.Namespace) -> Directory:
    now = datetime.now(UTC)
    if args.source == "demo":
        return demo_org.directory()
    if args.source == "keycloak":
        http.check_url(args.url)
        if args.username:
            login = {"username": args.username, "password": secret.ask("IDPACK_KC_PASSWORD", "Keycloak password")}
        else:
            login = {"client_id": args.client_id, "client_secret": secret.ask("IDPACK_KC_SECRET", "Client secret")}
        admin = KeycloakAdmin(args.url, args.realm, auth_realm=args.auth_realm, **login)
        directory = sources.read_keycloak(admin, args.unused_days, now)
        directory.facts["realm"] = args.realm
        return directory
    token = os.environ.get("IDPACK_GRAPH_TOKEN", "").strip()
    if not token:
        if not args.tenant or not args.client_id:
            parser.error("--source entra needs --tenant and --client-id, or a token in IDPACK_GRAPH_TOKEN")
        token = sources.device_code_token(args.tenant, args.client_id)
    return sources.read_entra(sources.Graph(token), now)


def main(argv: list[str]) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    _check(parser, args)
    out = args.out or Path("out") / f"report-{args.source}"
    try:
        directory = _read(parser, args)
        if args.name:
            directory.name = args.name
        findings = write(directory, args.unused_days, args.lang, out, args.generic)
    except (SourceError, secret.MissingSecret, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    except http.HttpError as error:
        print(f"The server refused the request ({error.status}).", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Could not write to {out}: {error.strerror}. Is a file from it open in Excel?", file=sys.stderr)
        return 1
    words = Words("en", directory, args.unused_days)
    print(f"{directory.name}: {len(directory.accounts)} accounts")
    for code, (count, unknown) in key_numbers(findings).items():
        value = "?" if unknown and not count else count
        more = f" ({unknown} unknown)" if unknown else ""
        print(f"{value:>5}  {words(f'tile_{code}', count)}{more}")
    if args.source == "entra":
        print(f"The Entra source is {sources.UNTESTED}.")
    print(f"Report: {(out / FILES[0]).resolve()}")
    return 0
