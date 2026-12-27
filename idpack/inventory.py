"""The inventory workbook: make it, check what somebody filled in, and turn it into a printable draft.

AKSK had not published its form for the self-declaration when the texts were checked, so this workbook is a
working template that follows the law and decision 531, and says so wherever a reader can see it.
"""

import argparse
import ipaddress
import re
import sys
import tempfile
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path

from idpack import measures, xlsx
from idpack.page import document, esc

LANGS = ("sq", "en")
OUT = Path("out")  # filled-in files stay out of Git: the repository ignores this folder
LAST_ROW = 2002  # dropdowns and filters reach this row


def tr(lang: str, sq: str, en: str) -> str:
    return sq if lang == "sq" else en


# --- lists for the dropdowns: (key, Albanian, English) --------------------------------------------------------

YES_NO = (("yes", "po", "yes"), ("no", "jo", "no"))
YES_PARTLY_NO = (("yes", "po", "yes"), ("partly", "pjesërisht", "partly"), ("no", "jo", "no"))
IMPACT = (("low", "i ulët", "low"), ("medium", "mesatar", "medium"), ("high", "i lartë", "high"))

# Sectors and subsectors as annexes I and II of the law name them.
SECTORS = (
    ("energy", "Energjia", "Energy"),
    ("transport", "Transporti", "Transport"),
    ("banking", "Bankar", "Banking"),
    ("markets", "Infrastruktura e tregjeve financiare", "Financial market infrastructure"),
    ("health", "Shëndetësor", "Health"),
    (
        "classified",
        "Subjektet që ofrojnë shërbime ose hostojnë sisteme për përpunimin dhe transmetimin e informacionit "
        "të klasifikuar, që lidhen më sigurinë publike",
        "Bodies that process or transmit classified information related to public security",
    ),
    ("water", "Furnizimi me ujë të pijshëm", "Drinking water supply"),
    ("waste_water", "Ujërat e zeza", "Waste water"),
    ("digital", "Infrastrukturat digjitale", "Digital infrastructure"),
    ("ict", "Menaxhimi i shërbimeve TIK (biznes me biznes)", "ICT service management (business to business)"),
    ("public", "Administrata publike", "Public administration"),
    ("space", "Hapësira", "Space"),
    ("education", "Sektori arsimor", "Education"),
    ("tourism", "Turizmi", "Tourism"),
    ("postal", "Postar dhe shërbimet e korrierit", "Postal and courier services"),
    ("waste", "Menaxhimi i mbetjeve", "Waste management"),
    (
        "chemicals",
        "Prodhimi, përpunimi dhe shpërndarja e kimikateve",
        "Production, processing and distribution of chemicals",
    ),
    ("food", "Prodhimi, procesimi dhe shpërndarja e ushqimit", "Production, processing and distribution of food"),
    ("manufacturing", "Prodhimi", "Manufacturing"),
    ("digital_providers", "Ofruesit e shërbimeve digjitale", "Digital service providers"),
    ("none", "Asnjë nga këta sektorë", "None of these sectors"),
)
SUBSECTORS = (
    ("electricity", "Elektriciteti", "Electricity"),
    ("heating", "Ngrohja dhe ftohja qendrore", "District heating and cooling"),
    ("oil", "Nafta", "Oil"),
    ("gas", "Gazi", "Gas"),
    ("hydrogen", "Hidrogjeni", "Hydrogen"),
    ("air", "Ajror", "Air"),
    ("rail", "Hekurudhor", "Rail"),
    ("sea", "Detar", "Sea"),
    ("road", "Rrugor", "Road"),
    ("communications", "Shërbime elektronike dhe komunikimi", "Electronic services and communication"),
    (
        "medical_devices",
        "Prodhimi i pajisjeve mjekësore dhe në pajisje mjekësore diagnostikuese vitro",
        "Medical devices and in vitro diagnostic devices",
    ),
    (
        "computers",
        "Prodhim i produkteve kompjuterike, elektronike dhe optike",
        "Computer, electronic and optical products",
    ),
    ("electrical", "Prodhimi i pajisjeve elektrike", "Electrical equipment"),
    ("machinery", "Prodhim makinerish dhe pajisjesh n.e.c.", "Machinery and equipment n.e.c."),
    (
        "vehicles",
        "Prodhimi i automjeteve, rimorkiove dhe gjysmërimorkiove",
        "Motor vehicles, trailers and semi-trailers",
    ),
    ("other_transport", "Prodhimi i pajisjeve të tjera të transportit", "Other transport equipment"),
)
SUBSECTORS_OF = {
    "energy": ("electricity", "heating", "oil", "gas", "hydrogen"),
    "transport": ("air", "rail", "sea", "road"),
    "digital": ("communications",),
    "manufacturing": ("medical_devices", "computers", "electrical", "machinery", "vehicles", "other_transport"),
}
OPERATOR = (
    ("critical", "operator i infrastrukturës kritike", "operator of critical infrastructure"),
    ("important", "operator i infrastrukturës së rëndësishme", "operator of important infrastructure"),
    ("not_listed", "nuk jemi në listë", "not on the list"),
    ("unknown", "nuk e dimë", "we don't know"),
)
CATEGORY = (
    ("server", "server", "server"),
    ("workstation", "kompjuter", "workstation"),
    ("laptop", "laptop", "laptop"),
    ("mobile", "telefon ose tabletë", "phone or tablet"),
    ("network", "pajisje rrjeti", "network device"),
    ("firewall", "firewall", "firewall"),
    ("storage", "ruajtje dhe kopje rezervë", "storage and backup"),
    ("software", "software ose shërbim cloud", "software or cloud service"),
    ("printer", "printer ose skaner", "printer or scanner"),
    ("medical", "pajisje mjekësore", "medical device"),
    ("control", "kontroll industrial ose i ndërtesës", "industrial or building control"),
    ("iot", "pajisje IoT (kamera, sensorë)", "IoT device (cameras, sensors)"),
    ("other", "tjetër", "other"),
)
ASSET_STATUS = (
    ("in_use", "në përdorim", "in use"),
    ("spare", "rezervë", "spare"),
    ("repair", "në riparim", "in repair"),
    ("retired", "jashtë përdorimi", "retired"),
)
HOSTING_TYPE = (
    ("own", "në ambientet tona", "on our premises"),
    ("colocation", "pajisjet tona në një qendër të dhënash", "our equipment in a data centre"),
    ("provider", "server te një ofrues hostimi", "server at a hosting provider"),
    ("cloud", "platformë cloud (IaaS ose PaaS)", "cloud platform (IaaS or PaaS)"),
    ("saas", "shërbim online i gatshëm (SaaS)", "ready-made online service (SaaS)"),
    ("mixed", "i përzier", "mixed"),
)
VIRTUAL = (
    ("none", "asnjëra", "neither"),
    ("virtual", "virtualizim", "virtualisation"),
    ("public_cloud", "cloud publik", "public cloud"),
    ("private_cloud", "cloud privat", "private cloud"),
    ("hybrid_cloud", "cloud hibrid", "hybrid cloud"),
)
CONTRACT = (
    ("secure", "po, me kërkesa sigurie", "yes, with security requirements"),
    ("weak", "po, pa kërkesa sigurie", "yes, without security requirements"),
    ("no", "jo", "no"),
    ("own", "nuk duhet, e mbajmë vetë", "not needed, we run it ourselves"),
)
SIGN_IN = (
    ("local", "llogari vetëm në këtë sistem", "account in this system only"),
    ("directory", "Active Directory ose LDAP", "Active Directory or LDAP"),
    ("keycloak", "Keycloak", "Keycloak"),
    ("entra", "Microsoft Entra ID", "Microsoft Entra ID"),
    ("other", "tjetër", "other"),
)
DEVICE = (
    ("phone", "telefon", "phone"),
    ("laptop", "laptop", "laptop"),
    ("tablet", "tabletë", "tablet"),
    ("other", "tjetër", "other"),
)
STATE = (
    ("done", "e bërë", "done"),
    ("partly", "pjesërisht", "partly"),
    ("not_done", "nuk është bërë", "not done"),
    ("not_applicable", "nuk zbatohet", "not applicable"),
)
POINT_STATE = (("open", "e hapur", "open"), ("closed", "e mbyllur", "closed"))


# --- the sheets and their fields ------------------------------------------------------------------------------


@dataclass(frozen=True)
class Field:
    key: str
    sq: str
    en: str
    help_sq: str
    help_en: str
    kind: str = "text"  # text, choice, ip, date, number, year, email, phone, fixed
    width: float = 18
    required: bool = True
    choices: tuple = ()

    def label(self, lang: str) -> str:
        return tr(lang, self.sq, self.en)

    def header(self, lang: str) -> str:
        return self.label(lang) + ("\u00a0*" if self.required and self.kind != "fixed" else "")

    def help(self, lang: str) -> str:
        return tr(lang, self.help_sq, self.help_en)


SHEET_NAMES = {
    "readme": ("Lexojeni së pari", "Read me"),
    "org": ("Organizata", "Organisation"),
    "assets": ("Asetet", "Assets"),
    "hosting": ("Hostimi", "Hosting"),
    "access": ("Aksesi", "Access"),
    "byod": ("Pajisjet personale", "Personal devices"),
    "measures": ("Masat", "Measures"),
    "open": ("Pikat e hapura", "Open points"),
    "lists": ("Listat", "Lists"),
}

PICK_SQ, PICK_EN = "Zgjidhni nga lista.", "Choose from the list."

ORG = (
    Field("name", "Emri i organizatës", "Name of the organisation", "Siç është në QKB.", "As registered."),
    Field(
        "nuis",
        "NUIS",
        "NUIS (tax number)",
        "Numri i identifikimit, p.sh. L12345678A. Për një subjekt të huaj, numri i ngjashëm.",
        "Identification number, e.g. L12345678A. For a foreign body, its similar number.",
    ),
    Field("address", "Adresa e selisë", "Address of the head office", "Rruga, qyteti.", "Street, city."),
    Field(
        "sector",
        "Sektori",
        "Sector",
        "Sipas anekseve I dhe II të ligjit nr. 25/2024. " + PICK_SQ,
        "From annexes I and II of Law 25/2024. " + PICK_EN,
        "choice",
        choices=SECTORS,
    ),
    Field(
        "subsector",
        "Nënsektori",
        "Subsector",
        "Vetëm për energjinë, transportin, infrastrukturat digjitale dhe prodhimin.",
        "Only for energy, transport, digital infrastructure and manufacturing.",
        "choice",
        required=False,
        choices=SUBSECTORS,
    ),
    Field(
        "status",
        "Statusi si operator",
        "Status as an operator",
        "Lista e operatorëve është konfidenciale. Nëse nuk e dini, pyesni AKSK-në.",
        "The list of operators is confidential. If you don't know, ask AKSK.",
        "choice",
        choices=OPERATOR,
    ),
    Field(
        "contact",
        "Personi i kontaktit",
        "Contact person",
        "Personi i autorizuar të veprojë në emër të operatorit (neni 18 i ligjit).",
        "The person authorised to act for the operator (article 18 of the law).",
    ),
    Field("email", "Email-i i kontaktit", "Contact email", "Një adresë që lexohet çdo ditë.", "Read daily.", "email"),
    Field(
        "phone",
        "Telefoni i kontaktit",
        "Contact phone",
        "Me prefiks, p.sh. +355.",
        "With prefix, e.g. +355.",
        "phone",
    ),
    Field(
        "ip_ranges",
        "Rangjet IP",
        "IP ranges",
        "Adresat publike të organizatës, të ndara me presje, p.sh. 203.0.113.16/29. Nëse nuk ka: “nuk ka”.",
        "The organisation's public addresses, separated by commas, e.g. 203.0.113.16/29. If none: “none”.",
        "ip",
    ),
    Field(
        "byod",
        "A lejohen pajisjet personale?",
        "Are personal devices allowed?",
        "Telefona ose laptopë personalë që hapin email-in ose sistemet e punës.",
        "Personal phones or laptops that open work email or systems.",
        "choice",
        choices=YES_NO,
    ),
    Field("filled_by", "Plotësuar nga", "Filled in by", "Emri dhe roli.", "Name and role."),
    Field("filled_on", "Data e plotësimit", "Date filled in", "dd.mm.vvvv", "dd.mm.yyyy", "date"),
)

SYSTEM_HELP = ("I njëjti emër si te fleta “Hostimi”.", "The same name as in the sheet “Hosting”.")

ASSETS = (
    Field("id", "ID", "ID", "Një numër që nuk përsëritet, p.sh. A-001.", "A number used once, e.g. A-001.", width=10),
    Field(
        "name",
        "Emri",
        "Name",
        "Si e quani te ju, p.sh. serveri kryesor.",
        "What you call it, e.g. main server.",
        width=26,
    ),
    Field(
        "it_ot",
        "IT ose OT",
        "IT or OT",
        "OT: pajisje që drejtojnë procese fizike.",
        "OT: devices that control physical processes.",
        "choice",
        11,
        choices=(("it", "IT", "IT"), ("ot", "OT", "OT")),
    ),
    Field("category", "Kategoria", "Category", PICK_SQ, PICK_EN, "choice", 19, choices=CATEGORY),
    Field(
        "model",
        "Modeli",
        "Model",
        "Prodhuesi, modeli dhe sistemi i operimit.",
        "Maker, model and operating system.",
        width=30,
    ),
    Field(
        "serial", "Numri i serisë", "Serial number", "Nëse nuk ka: “nuk ka”.", "If there is none: “none”.", width=18
    ),
    Field(
        "ip",
        "Adresa IP",
        "IP address",
        "Disa adresa ndahen me presje. Mund të shkruani edhe “DHCP” ose “nuk ka”.",
        "Separate several with commas. “DHCP” or “none” are fine too.",
        "ip",
        18,
    ),
    Field("location", "Vendndodhja", "Location", "Qyteti, kati, dhoma.", "City, floor, room.", width=22),
    Field(
        "year",
        "Viti ose vjetërsia",
        "Year or age",
        "Viti i blerjes (2021) ose vjetërsia (4 vjet).",
        "Year bought (2021) or age (4 years).",
        "year",
        11,
    ),
    Field("status", "Statusi", "Status", PICK_SQ, PICK_EN, "choice", 14, choices=ASSET_STATUS),
    Field("owner", "Përgjegjësi", "Owner", "Personi ose roli që e mban.", "Person or role in charge.", width=18),
    Field("system", "Sistemi", "System", *SYSTEM_HELP, width=26),
    Field(
        "c",
        "Ndikimi: konfidencialiteti",
        "Impact: confidentiality",
        "Sa dëm sjell nëse të dhënat i sheh dikush që nuk duhet?",
        "How much harm if the wrong person sees the data?",
        "choice",
        16,
        choices=IMPACT,
    ),
    Field(
        "i",
        "Ndikimi: integriteti",
        "Impact: integrity",
        "Sa dëm sjell nëse të dhënat ndryshohen pa leje?",
        "How much harm if data is changed without permission?",
        "choice",
        16,
        choices=IMPACT,
    ),
    Field(
        "a",
        "Ndikimi: disponueshmëria",
        "Impact: availability",
        "Sa dëm sjell nëse aseti nuk punon?",
        "How much harm if the asset is down?",
        "choice",
        16,
        choices=IMPACT,
    ),
    Field(
        "eol",
        "Fundi i ciklit të jetës (EOL)",
        "End of life (EOL)",
        "Data kur prodhuesi ndal përditësimet, nëse dihet.",
        "The date the maker stops updates, if known.",
        "date",
        14,
        required=False,
    ),
    Field(
        "eol_plan",
        "Plani i zëvendësimit ose izolimit",
        "Replacement or isolation plan",
        "I detyrueshëm kur data EOL ka kaluar.",
        "Required once the end-of-life date has passed.",
        width=30,
        required=False,
    ),
)

HOSTING = (
    Field(
        "system",
        "Sistemi",
        "System",
        "Një rresht për çdo sistem. Këtë emër përdoreni edhe te fletët e tjera.",
        "One row per system. Use this same name in the other sheets.",
        width=28,
    ),
    Field(
        "host",
        "Kush e hoston ose e administron",
        "Who hosts or administers it",
        "Emri i subjektit. Nëse janë dy, shkruani të dy.",
        "Name of the body. If there are two, write both.",
        width=28,
    ),
    Field("type", "Lloji i hostimit", "Type of hosting", PICK_SQ, PICK_EN, "choice", 26, choices=HOSTING_TYPE),
    Field(
        "location",
        "Vendndodhja e infrastrukturës",
        "Location of the infrastructure",
        "Qyteti dhe shteti.",
        "City and country.",
        width=24,
    ),
    Field(
        "virtual",
        "Cloud ose virtualizim",
        "Cloud or virtualisation",
        PICK_SQ,
        PICK_EN,
        "choice",
        18,
        choices=VIRTUAL,
    ),
    Field(
        "technical",
        "Masat teknike",
        "Technical measures",
        "P.sh. enkriptim, kopje rezervë, firewall, MFA.",
        "E.g. encryption, backups, firewall, MFA.",
        width=36,
    ),
    Field(
        "organisational",
        "Masat organizative",
        "Organisational measures",
        "P.sh. kush ka akses, kush njoftohet, çfarë procedure ndiqet.",
        "E.g. who has access, who is told, which procedure applies.",
        width=36,
    ),
    Field("contract", "Kontratë ose SLA", "Contract or SLA", PICK_SQ, PICK_EN, "choice", 24, choices=CONTRACT),
)

ACCESS = (
    Field("system", "Sistemi", "System", *SYSTEM_HELP, width=28),
    Field("approver", "Kush e miraton aksesin", "Who approves access", "Emri ose roli.", "Name or role.", width=24),
    Field("method", "Mënyra e hyrjes", "Sign-in method", PICK_SQ, PICK_EN, "choice", 24, choices=SIGN_IN),
    Field(
        "sso",
        "Hyrje e vetme (SSO)",
        "Single sign-on (SSO)",
        "A hyhet me të njëjtën llogari si te sistemet e tjera?",
        "Is it the same account as for the other systems?",
        "choice",
        14,
        choices=YES_NO,
    ),
    Field(
        "mfa_admins",
        "MFA për administratorët",
        "MFA for administrators",
        "Me faktor të dytë për çdo administrator?",
        "With a second factor for every administrator?",
        "choice",
        16,
        choices=YES_PARTLY_NO,
    ),
    Field(
        "mfa_users",
        "MFA për përdoruesit",
        "MFA for users",
        "Me faktor të dytë për të gjithë përdoruesit?",
        "With a second factor for all users?",
        "choice",
        16,
        choices=YES_PARTLY_NO,
    ),
    Field(
        "admins",
        "Numri i administratorëve",
        "Number of administrators",
        "Përfshini edhe furnizuesit.",
        "Include suppliers.",
        "number",
        16,
    ),
    Field(
        "checked",
        "Kontrolli i fundit i aksesit",
        "Last access check",
        "Kur u pa për herë të fundit lista e përdoruesve.",
        "When the list of users was last reviewed.",
        "date",
        16,
    ),
    Field(
        "generic",
        "Llogari gjenerike",
        "Generic accounts",
        "Sa llogari që nuk janë të një personi, si “recepsioni”. Nëse nuk ka: 0.",
        "How many accounts that aren't one person's, such as “reception”. If none: 0.",
        "number",
        16,
    ),
)

BYOD = (
    Field("id", "ID", "ID", "Një numër që nuk përsëritet, p.sh. P-01.", "A number used once, e.g. P-01.", width=10),
    Field("user", "Përdoruesi", "User", "Emri dhe roli.", "Name and role.", width=24),
    Field("device", "Pajisja", "Device", PICK_SQ, PICK_EN, "choice", 12, choices=DEVICE),
    Field(
        "model",
        "Modeli dhe sistemi",
        "Model and system",
        "P.sh. telefon, Android 16.",
        "E.g. phone, Android 16.",
        width=26,
    ),
    Field(
        "systems",
        "Ku hyn me të",
        "What it opens",
        "Email, dokumente, sisteme.",
        "Email, documents, systems.",
        width=30,
    ),
    Field(
        "protected",
        "Kyçje dhe enkriptim",
        "Lock and encryption",
        "A kyçet vetë ekrani dhe a janë të enkriptuara të dhënat?",
        "Does the screen lock itself and is the data encrypted?",
        "choice",
        16,
        choices=YES_NO,
    ),
    Field("approved_by", "Miratuar nga", "Approved by", "Emri ose roli.", "Name or role.", width=20),
    Field("approved_on", "Data e miratimit", "Date approved", "dd.mm.vvvv", "dd.mm.yyyy", "date", 14),
)

MEASURE_FIELDS = (
    Field("ref", "Nr.", "No.", "Numri te vendimi 531.", "Number in decision 531.", "fixed", 8),
    Field("title", "Masa", "Measure", "Titulli te vendimi.", "Plain English title.", "fixed", 24),
    Field(
        "text",
        "Çfarë kërkohet",
        "What is asked",
        "Teksti i vendimit 531, fjalë për fjalë.",
        "A short summary. The Albanian text of the decision is the one that counts.",
        "fixed",
        58,
    ),
    Field(
        "level",
        "Niveli",
        "Level",
        "1: operatorët kritikë dhe të rëndësishëm. 2: vetëm kritikët.",
        "1: critical and important operators. 2: critical ones only.",
        "fixed",
        12,
    ),
    Field("state", "Gjendja", "State", PICK_SQ, PICK_EN, "choice", 16, choices=STATE),
    Field(
        "evidence",
        "Evidenca",
        "Evidence",
        "Ku gjendet dokumenti. Për “nuk zbatohet”, shkruani arsyen.",
        "Where the document is. For “not applicable”, write why.",
        width=36,
        required=False,
    ),
    Field("owner", "Përgjegjësi", "Owner", "Emri ose roli.", "Name or role.", width=18, required=False),
    Field(
        "date",
        "Data",
        "Date",
        "Kur u bë, ose afati.",
        "When it was done, or the deadline.",
        "date",
        13,
        required=False,
    ),
)

OPEN = (
    Field("id", "Nr.", "No.", "1, 2, 3.", "1, 2, 3.", width=8, required=False),
    Field("topic", "Ku", "Where", "Sistemi, aseti ose masa.", "System, asset or measure.", width=26),
    Field("point", "Çfarë mbetet për t’u bërë", "What is left to do", "Një fjali.", "One sentence.", width=52),
    Field("owner", "Përgjegjësi", "Owner", "Emri ose roli.", "Name or role.", width=20),
    Field("due", "Afati", "Due date", "dd.mm.vvvv", "dd.mm.yyyy", "date", 14),
    Field("state", "Gjendja", "State", PICK_SQ, PICK_EN, "choice", 14, choices=POINT_STATE),
)

TABLES = {
    "assets": ASSETS,
    "hosting": HOSTING,
    "access": ACCESS,
    "byod": BYOD,
    "measures": MEASURE_FIELDS,
    "open": OPEN,
}


# --- texts that say what the file is --------------------------------------------------------------------------

NOT_OFFICIAL = (
    "Ky është një model pune, jo formulari zyrtar i AKSK-së. Ndjek tekstin e ligjit nr. 25/2024 (nenet 20/1 "
    "dhe 20/2) dhe të vendimit nr. 531, datë 25.9.2025. Më 26 dhjetor 2026 AKSK nuk e kishte botuar ende "
    "formularin zyrtar.",
    "This is a working template, not AKSK's official form. It follows the text of Law no. 25/2024 (articles "
    "20/1 and 20/2) and of decision no. 531 of 25.9.2025. On 26 December 2026 AKSK had not yet published the "
    "official form.",
)
NOT_PROOF = (
    "Skedari tregon çfarë keni dhe çfarë mungon. Nuk është këshillë ligjore, as vlerësim i konformitetit, dhe "
    "nuk provon se ligji po zbatohet.",
    "The file shows what you have and what is missing. It is not legal advice or a conformity assessment, and "
    "it doesn't prove that the law is being followed.",
)
README = (
    ("heading", "Çfarë është ky skedar", "What this file is"),
    ("note", *NOT_OFFICIAL),
    (
        "plain",
        "Mbledh inventarin e aseteve që kërkon vendimi 531 dhe të dhënat për t’u përgatitur për vetëdeklarimin "
        "e masave (neni 20/1) dhe të hostimit (neni 20/2). Kur të botohet formulari "
        "zyrtar, ndiqni atë.",
        "It collects the asset inventory that decision 531 asks for, and the details to prepare for the "
        "self-declaration of measures (article 20/1) and of hosting (article 20/2). When the official form "
        "is published, follow that form.",
    ),
    (
        "plain",
        "Këto detyrime bien mbi operatorët e infrastrukturave kritike dhe të rëndësishme të informacionit. "
        "Subjektet e tjera të sektorëve të ligjit mund t’i zbatojnë masat që më parë.",
        "These duties fall on operators of critical and important information infrastructure. Other bodies in "
        "the sectors of the law may apply the measures in advance.",
    ),
    ("plain", *NOT_PROOF),
    (
        "note",
        "Kujdes: skedari i plotësuar tregon adresat dhe pikat e dobëta të organizatës. Ruajeni në një vend ku "
        "hyjnë vetëm ata që u duhet dhe mos e dërgoni me email të pambrojtur.",
        "Careful: the filled-in file shows the organisation's addresses and weak points. Keep it where only the "
        "people who need it can open it, and don't send it by unprotected email.",
    ),
    ("heading", "Si plotësohet", "How to fill it in"),
    (
        "plain",
        "1. Filloni me “Organizata”, pastaj “Hostimi”: një rresht për çdo sistem.",
        "1. Start with “Organisation”, then “Hosting”: one row per system.",
    ),
    (
        "plain",
        "2. Te “Asetet” dhe “Aksesi” shkruajeni emrin e sistemit njësoj si te “Hostimi”.",
        "2. In “Assets” and “Access”, write the system's name exactly as in “Hosting”.",
    ),
    (
        "plain",
        "3. Fushat me yll (*) duhen plotësuar. Kur një e dhënë nuk ekziston, shkruani “nuk ka”.",
        "3. Fields with a star (*) must be filled in. When something doesn't exist, write “none”.",
    ),
    (
        "plain",
        "4. Ku ka listë, zgjidhni nga lista. Datat shkruhen dd.mm.vvvv, p.sh. 31.12.2026.",
        "4. Where there is a list, choose from it. Dates are written dd.mm.yyyy, e.g. 31.12.2026.",
    ),
    (
        "plain",
        "5. Te “Masat” zgjidhni gjendjen e çdo mase. Për “e bërë” shkruani ku gjendet evidenca, për “nuk "
        "zbatohet” shkruani arsyen. Niveli 1 vlen për operatorët kritikë dhe të rëndësishëm, niveli 2 vetëm "
        "për ata kritikë.",
        "5. In “Measures”, choose the state of each measure. For “done”, write where the evidence is, for “not "
        "applicable”, write why. Level 1 applies to critical and important operators, level 2 only to critical "
        "ones.",
    ),
    (
        "plain",
        "6. Te “Pikat e hapura” mbani çfarë mbetet, me përgjegjës dhe afat.",
        "6. In “Open points”, keep what is left to do, with an owner and a date.",
    ),
    (
        "plain",
        "Mos i ndryshoni emrat e fletëve dhe të kolonave: kontrolli i skedarit i gjen me emër. Rishikojeni "
        "inventarin të paktën një herë në vit dhe pas çdo ndryshimi madhor (vendimi 531, masa 1.6 a).",
        "Don't rename the sheets or the columns: the check finds them by name. Review the inventory at least "
        "once a year and after every major change (decision 531, measure 1.6 a).",
    ),
)
SOURCES = (
    (
        "Ligji nr. 25/2024 “Për sigurinë kibernetike”, i përditësuar me ligjin nr. 147/2026",
        "Law no. 25/2024 on cyber security, consolidated with Law no. 147/2026",
        "https://qbz.gov.al/eli/ligj/2024/03/21/25",
    ),
    (
        "Ligji nr. 147/2026, Fletorja Zyrtare nr. 272, datë 15.12.2026",
        "Law no. 147/2026, Official Gazette no. 272 of 15.12.2026",
        "https://qbz.gov.al/eli/ligj/2026/12/10/147",
    ),
    (
        "Vendimi i Këshillit të Ministrave nr. 531, datë 25.9.2025, Fletorja Zyrtare nr. 176, datë 30.9.2025",
        "Council of Ministers decision no. 531 of 25.9.2025, Official Gazette no. 176 of 30.9.2025",
        measures.SOURCE,
    ),
    (
        "Vendimi i Këshillit të Ministrave nr. 683, datë 6.11.2024 (si identifikohen operatorët)",
        "Council of Ministers decision no. 683 of 6.11.2024 (how operators are identified)",
        "https://qbz.gov.al/eli/vendim/2024/11/06/683",
    ),
)


def sheet_name(key: str, lang: str) -> str:
    return tr(lang, *SHEET_NAMES[key])


# --- values ---------------------------------------------------------------------------------------------------

NO_VALUE = {"nuk ka", "s'ka", "ska", "none", "n/a", "-"}


def _norm(value) -> str:
    text = re.sub(r"\s+", " ", str(value)).strip().rstrip("*").strip()
    return text.replace("’", "'").replace("‘", "'").casefold()


def show(value, lang: str = "sq") -> str:
    """A value as a person writes it."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return tr(lang, "po", "yes") if value else tr(lang, "jo", "no")
    if isinstance(value, date):
        return f"{value:%d.%m.%Y}"
    return str(value).strip()


def choice_key(choices: tuple, value) -> str | None:
    wanted = _norm(show(value))
    for key, *texts in choices:
        if wanted in {_norm(text) for text in texts}:
            return key
    return None


def choice_text(choices: tuple, key: str, lang: str) -> str:
    return next(tr(lang, sq, en) for item, sq, en in choices if item == key)


def as_date(value) -> date | None:
    if isinstance(value, date):
        return value
    for pattern in ("%d.%m.%Y", "%d/%m/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(show(value), pattern).date()
        except ValueError:
            continue
    return None


def as_count(value) -> int | None:
    text = show(value)
    return int(text) if re.fullmatch(r"[0-9]{1,9}", text) else None


def _valid_year(value, today: date) -> bool:
    text = show(value)
    if re.fullmatch(r"[0-9]{4}", text):
        return 1970 <= int(text) <= today.year
    match = re.fullmatch(r"([0-9]{1,2})( ?(vjet|vit|vite|vjeç|years?))?", text.casefold())
    return bool(match)


def bad_addresses(value) -> list[str]:
    """The parts of the cell that are not an IP address, a network or a range."""
    if _norm(value) in NO_VALUE | {"dhcp"}:
        return []
    bad = []
    text = re.sub(r"\s*[-–]\s*", "-", show(value))
    for item in re.split(r"[,;\s]+", text):
        if not item or item.casefold() == "dhcp":
            continue
        try:
            ends = [ipaddress.ip_address(end) for end in item.split("-")] if "/" not in item else []
            if len(ends) > 2 or (len(ends) == 2 and (ends[0].version != ends[1].version or ends[0] > ends[1])):
                raise ValueError(item)
            if not ends:
                ipaddress.ip_network(item, strict=False)
        except ValueError:
            bad.append(item)
    return bad


# --- making the workbook --------------------------------------------------------------------------------------


def _readme_sheet(lang: str, org: str, demo: bool) -> xlsx.Sheet:
    rows = [
        [
            (
                tr(
                    lang,
                    "Inventari i aseteve dhe përgatitja për vetëdeklarimin",
                    "Asset inventory and preparation for the self-declaration",
                ),
                "title",
            )
        ],
        [(org, "heading")],
    ]
    if demo:
        rows.append([(tr(lang, "Shembull me të dhëna të sajuara.", "An example with made-up data."), "note")])
    for style, *texts in README:
        if style == "heading":
            rows.append([])
        rows.append([(tr(lang, *texts), style)])
    rows += [[], [(tr(lang, "Burimet", "Sources"), "heading")]]
    links = {}
    for sq, en, url in SOURCES:
        rows += [[(tr(lang, sq, en), "plain")], [(url, "link")]]
        links[f"A{len(rows)}"] = url
    checked = tr(lang, "Tekstet u kontrolluan më {}.", "The texts were checked on {}.")
    rows.append([(checked.format(measures.CHECKED), "plain")])
    name = sheet_name("readme", lang)
    return xlsx.Sheet(name, rows, [(90, "plain")], links=links, landscape=False)


STYLE_OF_KIND = {"date": "date", "number": "number", "year": "number", "fixed": "fixed"}


class _Lists:
    """The hidden sheet with the lists. A dropdown written inside a cell rule can't hold long lists."""

    def __init__(self, lang: str) -> None:
        self.lang = lang
        self.columns: list[tuple] = []

    def source(self, choices: tuple) -> str:
        if choices not in self.columns:
            self.columns.append(choices)
        letter = xlsx.column_name(self.columns.index(choices) + 1)
        return f"{sheet_name('lists', self.lang)}!${letter}$1:${letter}${len(choices)}"

    def sheet(self) -> xlsx.Sheet:
        depth = max(len(column) for column in self.columns)
        rows = [
            [tr(self.lang, *column[row][1:]) if row < len(column) else None for column in self.columns]
            for row in range(depth)
        ]
        columns = [(30, "plain")] * len(self.columns)
        return xlsx.Sheet(sheet_name("lists", self.lang), rows, columns, hidden=True)


def _dropdown(lists: _Lists, item: Field, cells: str) -> xlsx.Choice:
    title = tr(lists.lang, "Jo në listë", "Not in the list")
    text = tr(lists.lang, "Zgjidhni një nga vlerat e listës.", "Choose one of the values in the list.")
    return xlsx.Choice(cells, lists.source(item.choices), title, text)


def _value(item: Field, value, lang: str):
    """A canonical value, such as "high", as the text of the workbook's language."""
    if value in (None, ""):
        return None
    return choice_text(item.choices, value, lang) if item.kind == "choice" else value


def _org_sheet(lang: str, lists: _Lists, answers: dict) -> xlsx.Sheet:
    heads = tr(lang, ("Fusha", "Përgjigjja", "Ndihmë"), ("Field", "Answer", "Help"))
    rows: list[list] = [[(text, "head") for text in heads]]
    choices = []
    for item in ORG:
        value = _value(item, answers.get(item.key), lang)
        style = STYLE_OF_KIND.get(item.kind, "cell")
        rows.append([(item.header(lang), "label"), (value, style), (item.help(lang), "help")])
        if item.choices:
            choices.append(_dropdown(lists, item, f"B{len(rows)}"))
    columns = [(32, "plain"), (54, "plain"), (60, "plain")]
    return xlsx.Sheet(sheet_name("org", lang), rows, columns, frozen_rows=1, repeat_rows=1, choices=choices)


def _table_sheet(key: str, lang: str, lists: _Lists, records: list[dict]) -> xlsx.Sheet:
    fields = TABLES[key]
    rows: list[list] = [
        [(item.header(lang), "head") for item in fields],
        [(item.help(lang), "help") for item in fields],
    ]
    styles = [STYLE_OF_KIND.get(item.kind, "cell") for item in fields]
    for record in records:
        cells = [_value(item, record.get(item.key), lang) for item in fields]
        rows.append(list(zip(cells, styles, strict=True)))
    last = len(rows) if key == "measures" else LAST_ROW
    choices = [
        _dropdown(lists, item, f"{xlsx.column_name(number)}3:{xlsx.column_name(number)}{last}")
        for number, item in enumerate(fields, start=1)
        if item.choices
    ]
    # The filter buttons sit on the help row, so sorting never moves the help into the data.
    cells = f"A2:{xlsx.column_name(len(fields))}{last}"
    empty = ["plain"] * len(fields) if key == "measures" else styles
    columns = [(item.width, style) for item, style in zip(fields, empty, strict=True)]
    return xlsx.Sheet(
        sheet_name(key, lang),
        rows,
        columns,
        frozen_rows=2,
        frozen_columns=1,
        filter_cells=cells,
        repeat_rows=2,
        choices=choices,
    )


def measure_records(lang: str, answers: dict[str, dict]) -> list[dict]:
    records = []
    for ref, measure, part in measures.rows():
        records.append(
            {
                "ref": ref,
                "title": tr(lang, measure.sq, measure.en),
                "text": tr(lang, part.sq, part.en),
                "level": str(part.level) + (tr(lang, " (opsionale)", " (optional)") if part.optional else ""),
                **answers.get(ref, {}),
            }
        )
    return records


def workbook(lang: str, org: str, data: dict | None = None) -> list[xlsx.Sheet]:
    """The sheets, empty or filled with canonical values: {"org": {...}, "assets": [{...}], ...}."""
    data = data or {}
    lists = _Lists(lang)
    sheets = [_readme_sheet(lang, org, bool(data.get("made_up")))]
    sheets.append(_org_sheet(lang, lists, {"name": org, **data.get("org", {})}))
    for key in TABLES:
        records = measure_records(lang, data.get(key, {})) if key == "measures" else data.get(key, [])
        sheets.append(_table_sheet(key, lang, lists, records))
    return [*sheets, lists.sheet()]


# --- reading a filled workbook --------------------------------------------------------------------------------


@dataclass
class Row:
    number: int
    values: dict

    def text(self, key: str) -> str:
        return show(self.values.get(key))


@dataclass
class Inventory:
    lang: str
    org: dict = field(default_factory=dict)  # field key -> Row with the answer under "value"
    tables: dict[str, list[Row]] = field(default_factory=dict)
    missing_sheets: list[str] = field(default_factory=list)
    missing_columns: list[tuple[str, Field]] = field(default_factory=list)

    def choice(self, sheet: str, row: Row, key: str) -> str | None:
        item = next(item for item in TABLES[sheet] if item.key == key)
        return choice_key(item.choices, row.values.get(key))

    def org_choice(self, key: str) -> str | None:
        item = next(item for item in ORG if item.key == key)
        return choice_key(item.choices, self.org[key].values.get("value")) if key in self.org else None

    def org_text(self, key: str) -> str:
        return self.org[key].text("value") if key in self.org else ""


def _labels(fields: tuple[Field, ...]) -> dict[str, Field]:
    found = {}
    for item in fields:
        found[_norm(item.sq)] = item
        found[_norm(item.en)] = item
    return found


def _read_org(table: xlsx.Table, book: Inventory) -> None:
    labels = _labels(ORG)
    for number, cells in table.rows.items():
        item = labels.get(_norm(cells.get(1, "")))
        if item and item.key not in book.org:
            book.org[item.key] = Row(number, {"value": cells.get(2)})
    book.missing_columns += [("org", item) for item in ORG if item.key not in book.org]


def _read_table(key: str, table: xlsx.Table, book: Inventory) -> None:
    fields = TABLES[key]
    labels = _labels(fields)
    head, columns = 0, {}
    for number, cells in table.rows.items():
        if number > 20:
            break
        found = {column: labels[_norm(value)] for column, value in cells.items() if _norm(value) in labels}
        if len(found) > len(columns):
            head, columns = number, found
    present = {item.key for item in columns.values()}
    book.missing_columns += [(key, item) for item in fields if item.key not in present and item.kind != "fixed"]
    if key == "measures" and "ref" not in present:
        book.missing_columns.append((key, fields[0]))
    help_texts = {item.key: {_norm(item.help_sq), _norm(item.help_en)} for item in fields}
    rows = []
    for number, cells in table.rows.items():
        if number <= head:
            continue
        values = {item.key: cells[column] for column, item in columns.items() if show(cells.get(column))}
        same = sum(_norm(value) in help_texts[name] for name, value in values.items())
        if values and same * 2 <= len(values):
            rows.append(Row(number, values))
    book.tables[key] = rows


def load(path: str | Path) -> Inventory:
    tables = {_norm(table.name): table for table in xlsx.read(path)}
    names = {lang: sum(_norm(sheet_name(key, lang)) in tables for key in SHEET_NAMES) for lang in LANGS}
    if max(names.values()) < 2:
        raise xlsx.XlsxError("This isn't an inventory workbook: none of its sheets are there.")
    book = Inventory("sq" if names["sq"] >= names["en"] else "en")
    for key in ("org", *TABLES):
        table = tables.get(_norm(SHEET_NAMES[key][0])) or tables.get(_norm(SHEET_NAMES[key][1]))
        if table is None:
            book.missing_sheets.append(key)
            book.tables[key] = []
        elif key == "org":
            _read_org(table, book)
        else:
            _read_table(key, table, book)
    return book


# --- checking -------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Gap:
    sheet: str
    row: int | None
    name: str  # what the row is about: an ID, a system or a measure
    text: str
    required: bool = True  # False: worth a look, but nothing required is missing


MESSAGES = {
    "sheet_missing": ("Fleta mungon në skedar.", "The sheet is missing from the file."),
    "column_missing": ("Mungon kolona ose rreshti “{field}”.", "The column or row “{field}” is missing."),
    "empty": ("Fleta nuk është plotësuar.", "The sheet has not been filled in."),
    "missing": ("Mungon: {fields}.", "Missing: {fields}."),
    "not_in_list": (
        "“{value}” te “{field}” nuk është në listë. Zgjidhni një nga vlerat e listës.",
        "“{value}” in “{field}” is not in the list. Choose one of the values in the list.",
    ),
    "bad_date": (
        "“{value}” te “{field}” nuk është datë. Shkruajeni dd.mm.vvvv.",
        "“{value}” in “{field}” is not a date. Write it as dd.mm.yyyy.",
    ),
    "future": (
        "Data te “{field}” ({value}) nuk ka ardhur ende.",
        "The date in “{field}” ({value}) is in the future.",
    ),
    "bad_number": (
        "“{value}” te “{field}” nuk është numër i plotë.",
        "“{value}” in “{field}” is not a whole number.",
    ),
    "bad_year": (
        "“{value}” te “{field}” nuk është vit ose vjetërsi, p.sh. 2021 ose 4 vjet.",
        "“{value}” in “{field}” is not a year or an age, e.g. 2021 or 4 years.",
    ),
    "bad_ip": (
        "“{value}” te “{field}” nuk është adresë IP e saktë.",
        "“{value}” in “{field}” is not a valid IP address.",
    ),
    "bad_email": ("“{value}” nuk është adresë email-i.", "“{value}” is not an email address."),
    "bad_phone": ("“{value}” nuk është numër telefoni.", "“{value}” is not a phone number."),
    "nuis": (
        "NUIS “{value}” nuk e ka formën e zakonshme (shkronjë, tetë shifra, shkronjë). Kontrollojeni.",
        "NUIS “{value}” doesn't have the usual form (letter, eight digits, letter). Check it.",
    ),
    "subsector_missing": ("Për këtë sektor duhet edhe nënsektori.", "This sector also needs the subsector."),
    "subsector_other": (
        "Nënsektori “{value}” nuk i përket sektorit të zgjedhur.",
        "The subsector “{value}” doesn't belong to the chosen sector.",
    ),
    "status_unknown": (
        "Statusi si operator nuk dihet. Pyesni AKSK-në. Deri atëherë masat e nivelit 2 nuk kontrollohen.",
        "The status as an operator is not known. Ask AKSK. Until then level 2 measures are not checked.",
    ),
    "same_id": (
        "ID-ja “{value}” është përdorur edhe te rreshti {row}.",
        "The ID “{value}” is also used in row {row}.",
    ),
    "same_system": ("Sistemi “{value}” është edhe te rreshti {row}.", "The system “{value}” is also in row {row}."),
    "no_hosting": (
        "Sistemi “{value}” nuk ka rresht te fleta “{where}”.",
        "The system “{value}” has no row in the sheet “{where}”.",
    ),
    "eol": (
        "Cikli i jetës mbaroi më {date} dhe nuk ka plan për zëvendësim ose izolim (masa 1.6 c).",
        "The end-of-life date was {date} and there is no plan to replace or isolate it (measure 1.6 c).",
    ),
    "no_contract": (
        "Nuk ka kontratë ose SLA. Kërkesat e sigurisë duhen shkruar në kontratë (masa 1.4 b).",
        "There is no contract or SLA. Security requirements belong in the contract (measure 1.4 b).",
    ),
    "weak_contract": (
        "Kontrata nuk ka kërkesa sigurie (masa 1.4 b).",
        "The contract has no security requirements (measure 1.4 b).",
    ),
    "own_contract": (
        "Sistemi hostohet jashtë, por te kontrata thuhet se e mbani vetë.",
        "The system is hosted elsewhere, but the contract column says you run it yourselves.",
    ),
    "admin_mfa_no": (
        "Administratorët hyjnë pa MFA (masa 2.9 a, niveli 1).",
        "Administrators sign in without MFA (measure 2.9 a, level 1).",
    ),
    "admin_mfa_partly": (
        "Jo të gjithë administratorët hyjnë me MFA (masa 2.9 a, niveli 1).",
        "Not all administrators sign in with MFA (measure 2.9 a, level 1).",
    ),
    "user_mfa": (
        "Jo të gjithë përdoruesit hyjnë me faktor të dytë. Për një sistem kritik e kërkon masa 2.8 d, niveli 2.",
        "Not all users sign in with a second factor. For a critical system, measure 2.8 d, level 2, asks for it.",
    ),
    "cloud_mfa": (
        "Është shërbim cloud dhe jo të gjithë përdoruesit hyjnë me MFA (masa 2.14 c, niveli 1).",
        "It is a cloud service and not all users sign in with MFA (measure 2.14 c, level 1).",
    ),
    "generic": (
        "Llogari gjenerike ende të hapura: {value}. Masa 2.2 a kërkon evidencë që janë fshirë.",
        "Generic accounts still open: {value}. Measure 2.2 a asks for evidence that they were deleted.",
    ),
    "old_check": (
        "Kontrolli i fundit i aksesit është bërë më shumë se një vit më parë ({date}).",
        "The last access check was more than a year ago ({date}).",
    ),
    "byod_empty": (
        "Pajisjet personale lejohen, por nuk ka asnjë në listë (masa 1.6 d).",
        "Personal devices are allowed, but none is listed (measure 1.6 d).",
    ),
    "byod_not_allowed": (
        "Ka pajisje në listë, por te “{where}” thuhet se nuk lejohen.",
        "Devices are listed, but “{where}” says they are not allowed.",
    ),
    "byod_open": (
        "Pajisja nuk ka kyçje dhe enkriptim (masa 1.6 d).",
        "The device has no lock and encryption (measure 1.6 d).",
    ),
    "measure_gone": ("Masa {ref} mungon në fletë.", "Measure {ref} is missing from the sheet."),
    "measure_unknown": (
        "“{value}” nuk është numër mase i vendimit 531.",
        "“{value}” is not the number of a measure in decision 531.",
    ),
    "measure_twice": ("Masa është edhe te rreshti {row}.", "The measure is also in row {row}."),
    "no_state": ("Gjendja nuk është plotësuar (niveli {level}).", "The state is not filled in (level {level})."),
    "no_evidence": ("Është shënuar “e bërë”, por pa evidencë.", "Marked “done”, but without evidence."),
    "no_reason": (
        "Është shënuar “nuk zbatohet”, por pa arsye te evidenca.",
        "Marked “not applicable”, but without a reason under evidence.",
    ),
    "not_done": ("Nuk është bërë (niveli {level}). {plan}", "Not done (level {level}). {plan}"),
    "partly": ("Është bërë vetëm pjesërisht (niveli {level}). {plan}", "Only partly done (level {level}). {plan}"),
    "plan": ("Përgjegjësi: {owner}, data: {date}.", "Owner: {owner}, date: {date}."),
    "no_plan": ("Mungon përgjegjësi ose data.", "The owner or the date is missing."),
    "overdue": ("Afati kaloi më {date} dhe pika është ende e hapur.", "It was due on {date} and is still open."),
}


class _Check:
    def __init__(self, book: Inventory, today: date) -> None:
        self.book = book
        self.today = today
        self.gaps: list[Gap] = []
        self.hosted_systems = {_norm(row.text("system")) for row in book.tables["hosting"]}

    def add(self, sheet: str, row: Row | None, message: str, /, required: bool = True, **values) -> None:
        name = ""
        if row and sheet != "org":
            keys = ("topic",) if sheet == "open" else ("id", "system", "ref")
            name = next((row.text(key) for key in keys if row.text(key)), "")
        number = row.number if row else None
        self.gaps.append(Gap(sheet, number, name, self.say(message, **values), required))

    def say(self, message: str, /, **values) -> str:
        return tr(self.book.lang, *MESSAGES[message]).format(**values)

    def value(self, sheet: str, row: Row, item: Field, value) -> None:
        """One filled cell: is it the kind of value its column asks for?"""
        label, text = item.label(self.book.lang), show(value, self.book.lang)
        if item.kind == "choice" and choice_key(item.choices, value) is None:
            self.add(sheet, row, "not_in_list", value=text, field=label)
        elif item.kind == "date" and as_date(value) is None:
            self.add(sheet, row, "bad_date", value=text, field=label)
        elif item.kind == "number" and as_count(value) is None:
            self.add(sheet, row, "bad_number", value=text, field=label)
        elif item.kind == "year" and not _valid_year(value, self.today):
            self.add(sheet, row, "bad_year", value=text, field=label)
        elif item.kind == "ip":
            for bad in bad_addresses(value):
                self.add(sheet, row, "bad_ip", value=bad, field=label)
        elif item.kind == "email" and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", text):
            self.add(sheet, row, "bad_email", value=text)
        elif item.kind == "phone" and not re.fullmatch(r"\+?[0-9 ()/.-]{6,}", text):
            self.add(sheet, row, "bad_phone", value=text)
        elif item.key in ("checked", "filled_on", "approved_on") and as_date(value) > self.today:
            self.add(sheet, row, "future", value=text, field=label)

    def rows(self, sheet: str) -> list[Row]:
        """The rows of a table, after the checks every table shares."""
        fields = TABLES[sheet]
        gone = {item.key for name, item in self.book.missing_columns if name == sheet}
        for row in self.book.tables[sheet]:
            empty = [
                item.label(self.book.lang)
                for item in fields
                if item.required and item.kind != "fixed" and item.key not in gone and not row.text(item.key)
            ]
            if empty and sheet != "measures":
                self.add(sheet, row, "missing", fields=", ".join(f"“{label}”" for label in empty))
            for item in fields:
                if row.text(item.key) and item.kind != "fixed":
                    self.value(sheet, row, item, row.values[item.key])
        return self.book.tables[sheet]

    def repeated(self, sheet: str, key: str, message: str) -> None:
        first: dict[str, int] = {}
        for row in self.book.tables[sheet]:
            text = _norm(row.text(key))
            if text and text in first:
                self.add(sheet, row, message, value=row.text(key), row=first[text])
            elif text:
                first[text] = row.number

    def structure(self) -> None:
        for sheet in self.book.missing_sheets:
            self.add(sheet, None, "sheet_missing")
        for sheet, item in self.book.missing_columns:
            self.add(sheet, None, "column_missing", field=item.label(self.book.lang))
        for sheet in ("assets", "hosting", "access"):
            if sheet not in self.book.missing_sheets and not self.book.tables[sheet]:
                self.add(sheet, None, "empty")

    def org(self) -> None:
        for item in ORG:
            row = self.book.org.get(item.key)
            if row is None:
                continue
            if row.text("value"):
                self.value("org", row, item, row.values["value"])
            elif item.required:
                self.add("org", row, "missing", fields=f"“{item.label(self.book.lang)}”")
        nuis = self.book.org_text("nuis")
        if nuis and not re.fullmatch(r"[A-Za-z][0-9]{8}[A-Za-z]", nuis):
            self.add("org", self.book.org["nuis"], "nuis", required=False, value=nuis)
        if self.book.org_choice("status") == "unknown":
            self.add("org", self.book.org["status"], "status_unknown", required=False)
        allowed = SUBSECTORS_OF.get(self.book.org_choice("sector") or "", ())
        chosen = self.book.org_choice("subsector")
        if allowed and "subsector" in self.book.org and not self.book.org_text("subsector"):
            self.add("org", self.book.org["subsector"], "subsector_missing")
        elif chosen and self.book.org_choice("sector") and chosen not in allowed:
            row = self.book.org["subsector"]
            self.add("org", row, "subsector_other", value=self.book.org_text("subsector"))

    def assets(self) -> None:
        for row in self.rows("assets"):
            end = as_date(row.values.get("eol"))
            retired = self.book.choice("assets", row, "status") == "retired"
            planned = row.text("eol_plan") and _norm(row.text("eol_plan")) not in NO_VALUE
            if end and end < self.today and not planned and not retired:
                self.add("assets", row, "eol", date=show(end))
            self.hosted("assets", row)
        self.repeated("assets", "id", "same_id")

    def hosted(self, sheet: str, row: Row) -> None:
        """The system named in this row needs its own row in Hosting."""
        name = row.text("system")
        if name and "hosting" not in self.book.missing_sheets and _norm(name) not in self.hosted_systems | NO_VALUE:
            self.add(sheet, row, "no_hosting", value=name, where=sheet_name("hosting", self.book.lang))

    def hosting(self) -> None:
        signed = {_norm(row.text("system")) for row in self.book.tables["access"]}
        for row in self.rows("hosting"):
            contract = self.book.choice("hosting", row, "contract")
            kind = self.book.choice("hosting", row, "type")
            if contract in ("no", "weak"):
                self.add("hosting", row, "no_contract" if contract == "no" else "weak_contract")
            elif contract == "own" and kind not in ("own", None):
                self.add("hosting", row, "own_contract")
            name = row.text("system")
            if name and signed and _norm(name) not in signed:
                self.add("hosting", row, "no_hosting", value=name, where=sheet_name("access", self.book.lang))
        self.repeated("hosting", "system", "same_system")

    def access(self) -> None:
        cloud = {
            _norm(row.text("system"))
            for row in self.book.tables["hosting"]
            if self.book.choice("hosting", row, "type") in ("cloud", "saas")
            or self.book.choice("hosting", row, "virtual") in ("public_cloud", "hybrid_cloud")
        }
        for row in self.rows("access"):
            admins = self.book.choice("access", row, "mfa_admins")
            if admins in ("no", "partly"):
                self.add("access", row, f"admin_mfa_{admins}")
            users = self.book.choice("access", row, "mfa_users")
            if users in ("no", "partly") and _norm(row.text("system")) in cloud:
                self.add("access", row, "cloud_mfa")
            elif users in ("no", "partly") and self.book.org_choice("status") == "critical":
                self.add("access", row, "user_mfa")
            if as_count(row.values.get("generic")):
                self.add("access", row, "generic", value=as_count(row.values["generic"]))
            checked = as_date(row.values.get("checked"))
            if checked and (self.today - checked).days > 366:
                self.add("access", row, "old_check", required=False, date=show(checked))
            self.hosted("access", row)
        self.repeated("access", "system", "same_system")

    def byod(self) -> None:
        rows = self.rows("byod")
        allowed = self.book.org_choice("byod")
        if allowed == "yes" and not rows and "byod" not in self.book.missing_sheets:
            self.add("byod", None, "byod_empty")
        if allowed == "no" and rows:
            self.add("byod", None, "byod_not_allowed", where=sheet_name("org", self.book.lang))
        for row in rows:
            if self.book.choice("byod", row, "protected") == "no":
                self.add("byod", row, "byod_open")
        self.repeated("byod", "id", "same_id")

    def measures(self) -> None:
        if any(sheet == "measures" for sheet in self.book.missing_sheets):
            return
        by_ref = {_norm(ref): ref for ref in measures.BY_REF}
        seen: dict[str, int] = {}
        for row in self.rows("measures"):
            ref = by_ref.get(_norm(row.text("ref")))
            if ref is None:
                self.add("measures", row, "measure_unknown", value=row.text("ref"))
            elif ref in seen:
                self.add("measures", row, "measure_twice", row=seen[ref])
            else:
                seen[ref] = row.number
                self.measure(row, measures.BY_REF[ref][1])
        for ref, _measure, part in measures.rows():
            if ref not in seen and self.applies(part):
                self.add("measures", None, "measure_gone", ref=ref)

    def applies(self, part: measures.Part) -> bool:
        """Level 1 always, level 2 for operators of critical infrastructure, optional parts never."""
        return not part.optional and (part.level == 1 or self.book.org_choice("status") == "critical")

    def measure(self, row: Row, part: measures.Part) -> None:
        state = self.book.choice("measures", row, "state")
        if state == "done" and not row.text("evidence"):
            self.add("measures", row, "no_evidence")
        elif state == "not_applicable" and not row.text("evidence"):
            self.add("measures", row, "no_reason")
        elif not self.applies(part):
            return
        elif state in ("not_done", "partly"):
            owner, day = row.text("owner"), as_date(row.values.get("date"))
            plan = self.say("plan", owner=owner, date=show(day)) if owner and day else self.say("no_plan")
            self.add("measures", row, state, level=part.level, plan=plan)
        elif not row.text("state"):
            self.add("measures", row, "no_state", level=part.level)

    def open(self) -> None:
        for row in self.rows("open"):
            due = as_date(row.values.get("due"))
            if due and due < self.today and self.book.choice("open", row, "state") == "open":
                self.add("open", row, "overdue", date=show(due))


def check(book: Inventory, today: date | None = None) -> list[Gap]:
    """What is missing or wrong, in the order of the sheets and rows."""
    run = _Check(book, today or date.today())
    for step in (run.structure, run.org, run.assets, run.hosting, run.access, run.byod, run.measures, run.open):
        step()
    order = list(SHEET_NAMES)
    return sorted(run.gaps, key=lambda gap: (order.index(gap.sheet), gap.row or 0))


def _place(gaps: list[Gap], lang: str) -> str:
    """Where the same gap was found: "Row 5 (A-003)" or "Rows 5 (A-003), 7 (A-005)"."""
    rows = [f"{gap.row} ({_one_line(gap.name)})" if gap.name else str(gap.row) for gap in gaps if gap.row]
    if not rows:
        return ""
    return (tr(lang, "Rreshti ", "Row ") if len(rows) == 1 else tr(lang, "Rreshtat ", "Rows ")) + ", ".join(rows)


def _one_line(text: str, limit: int = 60) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _grouped(gaps: list[Gap]) -> dict[str, list[list[Gap]]]:
    """By sheet, with the same finding in several rows kept together."""
    groups: dict[str, dict[tuple, list[Gap]]] = {}
    for gap in gaps:
        groups.setdefault(gap.sheet, {}).setdefault((gap.text, gap.required), []).append(gap)
    return {sheet: list(found.values()) for sheet, found in groups.items()}


def _totals(gaps: list[Gap], lang: str) -> str:
    required = sum(gap.required for gap in gaps)
    notes = len(gaps) - required
    if not required:
        found = tr(lang, "Në skedar nuk u gjet asnjë mangësi.", "No gaps were found in the file.")
    else:
        found = tr(lang, "Mangësi gjithsej: {}.", "Gaps in total: {}.").format(required)
    if notes:
        found += tr(lang, " Shënime: {}.", " Notes: {}.").format(notes)
    return found


NOTE = ("Shënim: ", "Note: ")


def report(book: Inventory, gaps: list[Gap], name: str) -> str:
    lang = book.lang
    lines = [f"{name}: {_one_line(book.org_text('name')) or '?'}", tr(lang, *NOT_OFFICIAL), ""]
    for sheet, items in _grouped(gaps).items():
        lines.append(f"{sheet_name(sheet, lang)} ({sum(map(len, items))})")
        for same in items:
            place = _place(same, lang)
            note = "" if same[0].required else tr(lang, *NOTE)
            lines.append(f"  {place + ': ' if place else ''}{note}{' '.join(same[0].text.split())}")
        lines.append("")
    return "\n".join([*lines, _totals(gaps, lang), tr(lang, *NOT_PROOF)])


# --- the printable page ---------------------------------------------------------------------------------------

PRINT_CSS = """
@page{size:A4 landscape;margin:12mm}
main{max-width:1240px}
.draft{display:inline-block;border:2px solid var(--accent);color:var(--accent);font-weight:600;border-radius:6px;
padding:2px 10px;margin-bottom:12px}
td{overflow-wrap:anywhere}td.short,th.short{white-space:nowrap;overflow-wrap:normal}
.small{font-size:13px;color:var(--muted)}li{margin:0 0 4px}
@media print{body{font-size:11px}h1{font-size:22px}h2{font-size:16px}th,td{padding:4px 6px}th,.small{font-size:10px}
thead{display:table-header-group}}
.measures td:nth-child(4){min-width:95px}.measures td:nth-child(5),.measures td:last-child{min-width:120px}
"""


def _html_table(heads: list[str], rows: list[list[str]], short: tuple[int, ...] = ()) -> str:
    """`rows` hold ready HTML: every value has been through esc()."""

    def line(tag: str, cells: list[str]) -> str:
        inner = "".join(
            f"<{tag}{' class=short' if index in short else ''}>{cell}</{tag}>" for index, cell in enumerate(cells)
        )
        return f"<tr>{inner}</tr>"

    head = line("th", [esc(text) for text in heads])
    body = "".join(line("td", row) for row in rows)
    return f'<div class="table"><table><thead>{head}</thead><tbody>{body}</tbody></table></div>'


def _lines(*parts: str) -> str:
    """Several values in one cell, one under the other."""
    return "<br>".join(part for part in parts if part)


class _Page:
    def __init__(self, book: Inventory, gaps: list[Gap], today: date) -> None:
        self.book, self.gaps, self.today = book, gaps, today
        self.lang = book.lang

    def t(self, sq: str, en: str) -> str:
        return esc(tr(self.lang, sq, en))

    def cell(self, row: Row, key: str) -> str:
        return esc(show(row.values.get(key), self.lang)).replace("\n", "<br>")

    def heads(self, *pairs: tuple[str, str]) -> list[str]:
        return [tr(self.lang, *pair) for pair in pairs]

    def heading(self, sheet: str) -> str:
        return f"<h2>{esc(sheet_name(sheet, self.lang))}</h2>"

    def nothing(self) -> str:
        return f'<p class="muted">{self.t("Nuk është plotësuar.", "Not filled in.")}</p>'

    def org(self) -> str:
        rows = [
            [f"<b>{esc(item.label(self.lang))}</b>", self.cell(self.book.org[item.key], "value")]
            for item in ORG
            if self.book.org_text(item.key)
        ]
        table = (
            _html_table(self.heads(("Fusha", "Field"), ("Përgjigjja", "Answer")), rows) if rows else self.nothing()
        )
        return self.heading("org") + table

    def summary(self) -> str:
        counts = {level: dict.fromkeys([key for key, *_ in STATE] + [""], 0) for level in (1, 2)}
        by_ref = {_norm(ref): part for ref, _measure, part in measures.rows()}
        states = {
            _norm(row.text("ref")): self.book.choice("measures", row, "state") for row in self.book.tables["measures"]
        }
        for ref, part in by_ref.items():
            counts[part.level][states.get(ref) or ""] += 1
        heads = [tr(self.lang, "Masat", "Measures"), *(tr(self.lang, sq, en) for _key, sq, en in STATE)]
        heads.append(tr(self.lang, "pa përgjigje", "no answer"))
        rows = [
            [f"<b>{self.t('Niveli', 'Level')} {level}</b>", *(str(number) for number in counts[level].values())]
            for level in (1, 2)
        ]
        assets, systems = len(self.book.tables["assets"]), len(self.book.tables["hosting"])
        line = tr(self.lang, "Asete: {}. Sisteme: {}. ", "Assets: {}. Systems: {}. ").format(assets, systems)
        return (
            f"<h2>{self.t('Përmbledhje', 'Summary')}</h2><p>{esc(line + _totals(self.gaps, self.lang))}</p>"
            + _html_table(heads, rows)
        )

    def assets(self) -> str:
        heads = self.heads(
            ("ID", "ID"),
            ("Emri, modeli, kategoria", "Name, model, category"),
            ("Numri i serisë, IP", "Serial number, IP"),
            ("Vendndodhja", "Location"),
            ("Viti, statusi", "Year, status"),
            ("Sistemi, përgjegjësi", "System, owner"),
            ("Ndikimi C / I / A", "Impact C / I / A"),
            ("EOL dhe plani", "End of life and plan"),
        )
        rows = []
        for row in self.book.tables["assets"]:
            impact = " / ".join(self.cell(row, key) or "?" for key in ("c", "i", "a"))
            kind = " · ".join(part for part in (self.cell(row, "it_ot"), self.cell(row, "category")) if part)
            rows.append(
                [
                    f"<b>{self.cell(row, 'id')}</b>",
                    _lines(self.cell(row, "name"), self.cell(row, "model"), f'<span class="small">{kind}</span>'),
                    _lines(self.cell(row, "serial"), self.cell(row, "ip")),
                    self.cell(row, "location"),
                    _lines(self.cell(row, "year"), self.cell(row, "status")),
                    _lines(self.cell(row, "system"), self.cell(row, "owner")),
                    impact,
                    _lines(self.cell(row, "eol"), self.cell(row, "eol_plan")),
                ]
            )
        legend = self.t(
            "C: konfidencialiteti, I: integriteti, A: disponueshmëria.",
            "C: confidentiality, I: integrity, A: availability.",
        )
        body = _html_table(heads, rows, (0, 4)) + f'<p class="small">{legend}</p>' if rows else self.nothing()
        return self.heading("assets") + body

    def table(self, sheet: str, short: tuple[int, ...] = ()) -> str:
        fields, rows = TABLES[sheet], self.book.tables[sheet]
        if not rows:
            return self.heading(sheet) + self.nothing()
        cells = [[self.cell(row, item.key) for item in fields] for row in rows]
        return self.heading(sheet) + _html_table([item.label(self.lang) for item in fields], cells, short)

    def measures(self) -> str:
        """Titles and levels come from the decision, not from the file, where they may have been changed."""
        answers = {_norm(row.text("ref")): row for row in self.book.tables["measures"]}
        heads = self.heads(
            ("Nr.", "No."),
            ("Masa", "Measure"),
            ("Niveli", "Level"),
            ("Gjendja", "State"),
            ("Evidenca", "Evidence"),
            ("Përgjegjësi, data", "Owner, date"),
        )
        rows = []
        for ref, measure, part in measures.rows():
            row = answers.get(_norm(ref), Row(0, {}))
            state = self.book.choice("measures", row, "state")
            style = {"done": "good", "not_done": "bad"}.get(state or "", "")
            text = esc(tr(self.lang, part.sq, part.en)).replace("\n", "<br>")
            title = f"<b>{self.t(measure.sq, measure.en)}</b>"
            level = str(part.level) + (f"<br>{self.t('opsionale', 'optional')}" if part.optional else "")
            rows.append(
                [
                    f"<b>{esc(ref)}</b>",
                    _lines(title, text),
                    level,
                    f'<span class="{style}">{self.cell(row, "state") or "?"}</span>',
                    self.cell(row, "evidence"),
                    _lines(self.cell(row, "owner"), self.cell(row, "date")),
                ]
            )
        note = self.t(
            "Niveli 1 vlen për operatorët kritikë dhe të rëndësishëm, niveli 2 vetëm për ata kritikë.",
            "Level 1 applies to critical and important operators, level 2 only to critical ones.",
        )
        return (
            self.heading("measures")
            + f"<p>{note}</p>"
            + f'<div class="measures">{_html_table(heads, rows, (0, 2))}</div>'
        )

    def gap_list(self) -> str:
        parts = [f"<h2>{self.t('Mangësitë', 'Gaps')}</h2><p>{esc(_totals(self.gaps, self.lang))}</p>"]
        for sheet, items in _grouped(self.gaps).items():
            parts.append(f"<h3>{esc(sheet_name(sheet, self.lang))} ({sum(map(len, items))})</h3><ul>")
            for same in items:
                place = _place(same, self.lang)
                note = "" if same[0].required else self.t(*NOTE)
                parts.append(f"<li>{f'<b>{esc(place)}</b>: ' if place else ''}{note}{esc(same[0].text)}</li>")
            parts.append("</ul>")
        return "".join(parts)

    def sources(self) -> str:
        items = "".join(f"<li>{self.t(sq, en)}<br>{esc(url)}</li>" for sq, en, url in SOURCES)
        checked = self.t("Tekstet u kontrolluan më", "The texts were checked on") + f" {measures.CHECKED}."
        head = f"<h2>{self.t('Burimet', 'Sources')}</h2>"
        return f'{head}<ul class="small">{items}</ul><p class="small">{checked}</p>'

    def html(self) -> str:
        name = self.book.org_text("name") or tr(self.lang, "Organizata", "Organisation")
        title = tr(
            self.lang, "Inventari, hostimi dhe gjendja e masave", "Inventory, hosting and state of the measures"
        )
        body = [
            '<div class="draft">DRAFT</div>',
            f"<h1>{esc(title)}</h1><p><b>{esc(name)}</b>, {self.today:%d.%m.%Y}</p>",
            f'<div class="note"><p>{self.t(*NOT_OFFICIAL)}</p><p>{self.t(*NOT_PROOF)}</p></div>',
            self.summary(),
            self.org(),
            self.assets(),
            self.table("hosting"),
            self.table("access"),
            self.table("byod", (0,)),
            self.measures(),
            self.table("open", (0,)),
            self.gap_list(),
            self.sources(),
        ]
        return document(f"DRAFT: {title}, {name}", "".join(body), self.lang, PRINT_CSS)


def render(book: Inventory, gaps: list[Gap], today: date | None = None) -> str:
    return _Page(book, gaps, today or date.today()).html()


# --- a made-up clinic -----------------------------------------------------------------------------------------

# Invented data only: example.test addresses, private and documentation IP ranges, no real contact details.
# A blank line ends a record, a semicolon or a new line ends a cell, "Albanian|English" gives both languages.
DEMO_NAMES = {
    "$HIS": "Sistemi i klinikës (HIS)|Clinic system (HIS)",
    "$LIS": "Sistemi i laboratorit (LIS)|Laboratory system (LIS)",
    "$PACS": "Imazheria (PACS)|Imaging (PACS)",
    "$OFFICE": "Email-i dhe dokumentet (Microsoft 365)|Email and documents (Microsoft 365)",
    "$WEB": "Faqja dhe rezervimet online|Website and online booking",
    "$FINANCE": "Financa dhe pagat|Finance and payroll",
    "$NETWORK": "Rrjeti i brendshëm|Internal network",
    "$ROOM": "Tiranë, salla e serverëve|Tirana, server room",
    "$LAB": "Laboratori|Laboratory",
    "$LAB_ROOM": "Kati 1, laboratori|Floor 1, laboratory",
    "$RADIOLOGY": "Radiologjia|Radiology",
    "$IT": "Demo IT sh.p.k.|Demo IT Ltd",
    "$EU": "Bashkimi Evropian|European Union",
    "$NONE": "nuk ka|none",
}

DEMO = {
    "org": """
name; Klinika Demo

nuis; L00000000A

address; Rruga e Shembullit 1, Tiranë|1 Example Street, Tirana

sector; health

status; important

contact; Arta Demo, përgjegjëse e IT-së|Arta Demo, head of IT

email; siguria@klinika-demo.example.test

phone; +355 4 000 0000

ip_ranges; 203.0.113.16/29

byod; yes

filled_by; Arta Demo

filled_on; 2026-12-20
""",
    "assets": """
A-001; Serveri kryesor|Main server; it; server
Server 2U, Windows Server 2022; DEMO-SRV-0001; 10.20.0.11; $ROOM; 2022
in_use; $IT; $HIS; high; high; high; 2031-10-14

A-002; Serveri i laboratorit|Laboratory server; it; server
Server 2U, Windows Server 2016; DEMO-SRV-0002; 10.20.0.12; $ROOM; 2017
in_use; $IT; $LIS; high; high; high; 2027-01-12
Kalon te serveri i ri në shkurt 2027|Moves to the new server in February 2027

A-003; Kopjet rezervë|Backups; it; storage
NAS me 4 disqe|NAS with 4 disks; DEMO-NAS-0001; 10.20.0.20; $ROOM; 2021
in_use; $IT; $HIS; high; high; medium

A-004; Serveri i imazheve|Image server; it; server
Server 1U, Linux; DEMO-IMG-0001; 10.20.30.10; $ROOM; 2019
in_use; $RADIOLOGY; $PACS; high; high; high

A-005; Skaneri CT|CT scanner; ot; medical
Skaner CT, stacion pune me Windows 7|CT scanner, Windows 7 workstation; DEMO-CT-0001
10.20.30.21; Kati 1, radiologjia|Floor 1, radiology; 2015
in_use; $RADIOLOGY; $PACS; high; high; high; 2020-01-14

A-006; Analizuesi i biokimisë|Biochemistry analyser; ot; medical
Analizues me modul rrjeti|Analyser with network module; DEMO-LAB-0001; 10.20.30.300; $LAB_ROOM; 2020
in_use; $LAB; $LIS; high; high; high

A-007; 4 kompjuterë te recepsioni|4 reception computers; it; workstation
Desktop, Windows 10; DEMO-PC-0001–0004; DHCP
Kati 0, recepsioni|Floor 0, reception; 2018
in_use; Recepsioni|Reception; $HIS; medium; medium; high; 2025-10-14
Zëvendësohen deri në mars 2027|Replaced by March 2027

A-008; 12 kompjuterë te mjekët|12 doctors’ computers; it; workstation
Desktop, Windows 11; DEMO-PC-0005–0016; DHCP
Kati 1 dhe 2|Floors 1 and 2; 2023
in_use; $IT; $HIS; high; medium; medium

A-009; 3 laptopë të drejtorisë|3 management laptops; it; laptop
Laptop 14", Windows 11; DEMO-NB-0001–0003; DHCP
Kati 2, drejtoria|Floor 2, management; 2022
in_use; ; $OFFICE; high; medium; low

A-010; Firewall-i|Firewall; it; firewall
Firewall; DEMO-FW-0001; 203.0.113.17, 10.20.0.1; $ROOM; 2021
in_use; $IT; $NETWORK; medium; high; high

A-011; Switch-i kryesor|Main switch; it; network
Switch me 48 porta|48-port switch; ; 10.20.0.2; $ROOM; 2016
in_use; $IT; $NETWORK; low; medium; high

A-011; 6 pika Wi-Fi|6 Wi-Fi access points; it; network
Wi-Fi 6; DEMO-AP-0001–0006; 10.20.0.31-10.20.0.36
Të gjitha katet|All floors; 2020
in_use; $IT; $NETWORK; medium; medium; medium

A-013; Frigoriferët e mostrave|Sample fridges; ot; control
Kontrollues temperature|Temperature controller; DEMO-TMP-0001; 10.20.30.40
$LAB_ROOM; 2021
in_use; $LAB; $LIS; low; high; high

A-014; Microsoft 365; it; software
45 licenca|45 licences; $NONE; $NONE; $EU; 2020
in_use; $IT; $OFFICE; high; high; high
""",
    "hosting": """
$HIS; Klinika Demo, administron Demo IT sh.p.k.|Klinika Demo, administered by Demo IT Ltd; own; $ROOM; virtual
Kopje rezervë çdo natë, firewall|Nightly backups, firewall
Në sallë hyjnë vetëm tre persona|Only three people may enter the room; secure

$LIS; Klinika Demo; own; $ROOM; virtual; Kopje rezervë çdo natë|Nightly backups; ; own

$PACS; Klinika Demo, administron furnizuesi i skanerit|Klinika Demo, run by the scanner's supplier; own; $ROOM
none; Rrjet i ndarë|Separate network
Furnizuesi hyn vetëm pas kërkesës|The supplier connects only on request; weak

$OFFICE; Microsoft; saas; $EU; public_cloud
Enkriptim, MFA për administratorët|Encryption, MFA for administrators
Llogaritë hapen dhe mbyllen me formular|Accounts are opened and closed with a form; secure

$WEB; Demo Hosting sh.p.k.|Demo Hosting Ltd; provider; Tiranë, Shqipëri|Tirana, Albania; virtual
HTTPS, kopje rezervë çdo javë|HTTPS, weekly backups; Një person kontakti|One contact person; no

$FINANCE; Demo Cloud sh.p.k.|Demo Cloud Ltd; saas; $EU; public_cloud
Enkriptim, kopje rezervë, MFA|Encryption, backups, MFA
Hyn vetëm zyra e financës|Only the finance office has access; secure
""",
    "access": """
$HIS; Drejtori mjekësor|Medical director; local; no; no; no; 3; 2025-06-10; 2

$LIS; Përgjegjësi i laboratorit|Head of the laboratory; local; no; no; no; 2; ; 1

$OFFICE; Arta Demo; entra; yes; yes; partly; 2; 2026-11-15; 0

$WEB; Marketingu|Marketing; local; no; partly; no; 2; 2026-03-01; 0

$FINANCE; Drejtoresha e financës|Finance director; local; no; yes; yes; 1; 2026-09-30; 0
""",
    "byod": """
P-01; Besa Demo, mjeke|Besa Demo, doctor; phone; iPhone, iOS 26; Email-i|Email; yes; Arta Demo; 2026-05-04

P-02; Dritan Demo, mjek|Dritan Demo, doctor; phone; Android 16; Email-i|Email; yes; Arta Demo; 2026-05-04

P-03; Elira Demo, financë|Elira Demo, finance; laptop; Windows 11; $FINANCE; no
""",
    "measures": """
1.1 a; done; Politika e sigurisë, versioni 2, janar 2026|Security policy, version 2, January 2026
Arta Demo; 2026-01-20

1.2 a; not_done; ; Arta Demo; 2027-06-30

1.2 b; not_done; ; Arta Demo; 2027-06-30

1.3 a; done; Lista e roleve dhe kontakteve, 2026|List of roles and contacts, 2026; Arta Demo; 2026-02-10

1.5 b; not_done

1.6 a; partly; Ky skedar|This file; Arta Demo; 2027-03-31

1.6 c; partly; Ky skedar, fleta “Asetet”|This file, sheet “Assets”; Arta Demo; 2027-03-31

1.6 d; partly; Ky skedar, fleta “Pajisjet personale”|This file, sheet “Personal devices”; Arta Demo; 2027-03-31

1.7 a; not_done; ; Arta Demo; 2027-06-30

1.9 b; done; Pamje e konfigurimit RAID|Screenshot of the RAID setup; $IT; 2026-10-15

1.9 c; done; Procedura e kopjeve rezervë dhe testi i shtatorit|Backup procedure and the September test
$IT; 2026-09-18

2.1 a; done; Fotografi e sallës dhe lista e çelësave|Photo of the room and the list of keys; Arta Demo; 2026-10-15

2.2 a; partly; Formulari i dhënies së aksesit, ende pa politikë|Form for granting access, no policy yet
Arta Demo; 2027-03-31

2.2 ç; not_done; ; $IT; 2027-06-30

2.4 a; not_done

2.6 a; not_done

2.7 d; done; Skema e rrjetit, Wi-Fi i ndarë|Network plan, separate Wi-Fi; $IT; 2026-10-15

2.8 a; partly; Rregullat te Microsoft 365|Rules in Microsoft 365; Arta Demo; 2027-03-31

2.8 b; not_done; ; Arta Demo; 2027-06-30

2.9 a; partly; Vetëm te Microsoft 365 dhe financa|Only in Microsoft 365 and finance; Arta Demo; 2027-02-15

2.10 b; done; ; $IT; 2026-10-15

2.10 c; done; Rregullat DMARC, SPF dhe DKIM, tetor 2026|DMARC, SPF and DKIM records, October 2026; $IT; 2026-10-15

2.12 f; not_done

2.14 dh; done; ; Arta Demo; 2026-10-15
""",
    "open": """
1; $HIS; MFA për administratorët dhe mbyllja e llogarive gjenerike|MFA for administrators, no more generic accounts
Arta Demo; 2027-02-15; open

2; A-005; Vendim për skanerin CT: izolim ose zëvendësim|Decide on the CT scanner: isolate or replace
$RADIOLOGY; 2027-03-31; open

3; $WEB; Kontratë me kërkesa sigurie|A contract with security requirements; ; 2027-01-31; open

4; $OFFICE; MFA për administratorët|MFA for administrators; Arta Demo; 2026-11-15; closed
""",
}
DEMO_NO_SOFTWARE = "Nuk zhvillojmë software|We don't develop software"


def _demo_records(text: str, lang: str) -> list[list]:
    def value(cell: str):
        cell = cell.strip()
        cell = DEMO_NAMES.get(cell, cell)
        if "|" in cell:
            return cell.split("|")[LANGS.index(lang)]
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", cell):
            return date.fromisoformat(cell)
        return int(cell) if re.fullmatch(r"\d{1,4}", cell) else cell or None

    return [[value(cell) for cell in re.split(r"[;\n]", block)] for block in text.strip().split("\n\n")]


def demo_data(lang: str) -> dict:
    """The clinic as canonical values for workbook(), with the gaps a real one could have."""
    data: dict = {"made_up": True, "org": dict(_demo_records(DEMO["org"], lang))}
    for key in ("assets", "hosting", "access", "byod", "open"):
        keys = [item.key for item in TABLES[key]]
        data[key] = [dict(zip(keys, record, strict=False)) for record in _demo_records(DEMO[key], lang)]
    no_software = DEMO_NO_SOFTWARE.split("|")[LANGS.index(lang)]
    skipped = [ref for ref, measure, part in measures.rows() if measure.number == "2.11" and part.level == 1]
    data["measures"] = {ref: {"state": "not_applicable", "evidence": no_software} for ref in [*skipped, "2.10 ç"]}
    for ref, *answer in _demo_records(DEMO["measures"], lang):
        data["measures"][ref] = dict(zip(("state", "evidence", "owner", "date"), answer, strict=False))
    return data


# --- commands -------------------------------------------------------------------------------------------------


def _slug(text: str) -> str:
    plain = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", plain.lower()).strip("-") or "organisation"


def _fail(text: str) -> int:
    print(text, file=sys.stderr)
    return 2


def _old_name(path: Path) -> Path:
    """A free name beside the file: x.old.xlsx, then x.old-2.xlsx and so on."""
    old, number = path.with_name(f"{path.stem}.old{path.suffix}"), 1
    while old.exists():
        number += 1
        old = path.with_name(f"{path.stem}.old-{number}{path.suffix}")
    return old


def _save(out: Path, fill: Callable, force: bool, keep_old: bool = False) -> int:
    """Write beside the target and move the file into place only when it is complete."""
    exists = f"{out} already exists and was not changed. Use another --out, or --force to replace it."
    if out.is_dir():
        return _fail(f"{out} is a folder. Give a file name with --out.")
    if out.exists() and not force:
        return _fail(exists)
    part = old = None
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=out.parent, prefix=".part-", delete=False) as stream:
            part = Path(stream.name)
            fill(stream)
        if out.exists() and keep_old:
            old = out.rename(_old_name(out))
        if force:
            part.replace(out)
        elif out.exists():
            return _fail(exists)
        else:
            part.rename(out)
    except OSError as error:
        if old and not out.exists():
            old.rename(out)
        return _fail(f"{out} can't be written: {error.strerror or error}. Is it open in another program?")
    except ValueError as error:
        return _fail(str(error))
    finally:
        if part:
            part.unlink(missing_ok=True)
    if old:
        print(f"The earlier file was kept: {old.resolve()}")
    print(f"Written: {out.resolve()}")
    return 0


def _new(args: argparse.Namespace) -> int:
    name = (args.org or ("Klinika Demo" if args.demo else "")).strip()
    if not name:
        return _fail("Give the organisation's name with --org.")
    out = Path(args.out or OUT / f"inventory-{_slug(name)}.xlsx")
    sheets = workbook(args.lang, name, demo_data(args.lang) if args.demo else None)
    return _save(out, lambda stream: xlsx.write(stream, sheets), args.force, keep_old=True)


def _check(args: argparse.Namespace) -> int:
    book = load(args.file)
    gaps = check(book)
    print(report(book, gaps, Path(args.file).name))
    return int(any(gap.required for gap in gaps))


def _print(args: argparse.Namespace) -> int:
    source = Path(args.file)
    out = Path(args.out or OUT / f"{source.stem}.html")
    book = load(source)
    if out.exists() and out.samefile(source):
        return _fail("--out is the workbook itself. Choose another name for the page.")
    text = render(book, check(book))
    return _save(out, lambda stream: stream.write(text.encode("utf-8")), args.force)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m idpack inventory",
        description="The inventory workbook. A working template, not AKSK's official form.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    new = commands.add_parser("new", help="make the Excel workbook to fill in")
    new.add_argument("--org", help="name of the organisation")
    new.add_argument("--out", help="file to write (default: out/inventory-NAME.xlsx)")
    new.add_argument("--lang", choices=LANGS, default="en", help="language of the workbook (default: en)")
    new.add_argument("--demo", action="store_true", help="fill it with a made-up clinic")
    new.add_argument(
        "--force", action="store_true", help="replace the file; the earlier one is kept as NAME.old.xlsx"
    )
    new.set_defaults(run=_new)
    look = commands.add_parser("check", help="list the gaps in a filled workbook (exit code 0: none, 1: gaps)")
    look.add_argument("file")
    look.set_defaults(run=_check)
    page = commands.add_parser("print", help="write the workbook as a printable page, headed draft")
    page.add_argument("file")
    page.add_argument("--out", help="file to write (default: out/WORKBOOK.html)")
    page.add_argument("--force", action="store_true", help="replace the page if it exists")
    page.set_defaults(run=_print)
    return parser


def main(argv: list[str]) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except xlsx.XlsxError as error:
        return _fail(f"{args.file}: {error}")
