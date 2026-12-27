"""The security measures of Council of Ministers decision no. 531 of 25.9.2025, as data.

`sq` is the official text, copied from the gazette PDF as it stands, its misprints included, so don't
correct it. `en` is a plain English summary, not a translation. The levels were read in the original tables:
level 1 is mandatory for operators of critical and important infrastructure, level 2 only for critical ones.
"""

from collections.abc import Iterator
from dataclasses import dataclass

CHECKED = "26.12.2026"
SOURCE = "https://qbz.gov.al/eli/vendim/2025/09/25/531"


@dataclass(frozen=True)
class Part:
    letter: str
    level: int
    sq: str
    en: str
    optional: bool = False  # the decision itself marks it "Opsionale"


@dataclass(frozen=True)
class Measure:
    number: str
    code: str
    sq: str
    en: str
    parts: tuple[Part, ...]

    @property
    def levels(self) -> tuple[int, ...]:
        return tuple(sorted({part.level for part in self.parts}))


MEASURES = (
    Measure(
        "1.1",
        "MS1",
        "Politika e sigurisë",
        "Security policy",
        (
            Part(
                "a",
                1,
                (
                    "Vendosja e një politike sigurie të nivelit të lartë, e miratuar nga stafi i lartë "
                    "menaxherial i infrastrukturës, që adreson sigurinë e rrjeteve të komunikimit dhe "
                    "sistemeve kritike e të rëndësishme të informacionit dhe rishikimi në mënyrë periodike "
                    "i saj. (Minimumi 1 (një) herë në vit dhe/ose mbas çdo incidenti të sigurisë "
                    "kibernetike apo pas çdo ndryshimi madhor në infrastrukturën e OIKI-së/OIRI-së.)"
                ),
                "A top-level security policy, approved by senior management and reviewed at least once a year.",
            ),
        ),
    ),
    Measure(
        "1.2",
        "MS2",
        "Menaxhimi i rrezikut kibernetik",
        "Cyber risk management",
        (
            Part(
                "a",
                1,
                (
                    "Krijimi i një metodologjie për menaxhimin e rrezikut kibernetik. (Rishikimi minimumi "
                    "1 (një) herë në vit dhe/ose mbas çdo incidenti të sigurisë kibernetike apo pas çdo "
                    "ndryshimi madhor në infrastrukturën e OIKI-së/OIRI-së)."
                ),
                "A method for managing cyber risk, reviewed at least once a year.",
            ),
            Part(
                "b",
                1,
                (
                    "Hartimi i një liste të rreziqeve për sigurinë e rrjeteve të komunikimit dhe sistemeve "
                    "të informacionit, duke marrë në konsideratë kërcënimet kryesore për asetet kritike. "
                    "(Rishikimi minimumi 1 (një) herë në vit dhe/ose mbas çdo incidenti të sigurisë "
                    "kibernetike apo pas çdo ndryshimi madhor në infrastrukturën e OIKI-së/OIRI-së.)"
                ),
                "A list of the risks to networks and systems, reviewed at least once a year.",
            ),
            Part(
                "c",
                1,
                "Hartimi i një plani për trajtimin e rreziqeve të identifikuara.",
                "A plan for treating the risks that were found.",
            ),
        ),
    ),
    Measure(
        "1.3",
        "MS3",
        "Siguria organizative",
        "Organisation of security",
        (
            Part(
                "a",
                1,
                "Caktimi i roleve dhe përgjegjësive për menaxhimin e sigurisë së informacionit.",
                "Security roles and responsibilities are assigned.",
            ),
        ),
    ),
    Measure(
        "1.4",
        "MS4",
        "Kërkesat e sigurisë kibernetike për palët e treta",
        "Security requirements for third parties",
        (
            Part(
                "a",
                1,
                (
                    "Vendosja e një politike sigurie për furnizimet/ kontratat me palët e treta dhe "
                    "rishikimi në mënyrë periodike i saj. (Minimumi 1 (një) herë në vit dhe/ose mbas çdo "
                    "incidenti të sigurisë kibernetike apo pas çdo ndryshimi madhor në infrastrukturën e "
                    "OIKI-së/OIRI-së.)"
                ),
                ("A security policy for supplies and contracts with third parties, reviewed at least once a year."),
            ),
            Part(
                "b",
                1,
                (
                    "Përfshirja e kërkesave të sigurisë në kontratat me palët e treta, duke përfshirë "
                    "konfidencialitetin dhe transferimin e sigurt të informacionit."
                ),
                (
                    "Security requirements in contracts with third parties, including confidentiality and "
                    "safe transfer of information."
                ),
            ),
            Part(
                "c",
                2,
                (
                    "Mbajtja e gjurmëve/rekordeve të incidenteve të sigurisë kibernetike, që lidhen ose "
                    "janë të shkaktuara nga palët e treta."
                ),
                "A record of security incidents that involve or were caused by third parties.",
            ),
        ),
    ),
    Measure(
        "1.5",
        "MS5",
        "Siguria e burimeve njerëzore dhe aksesit të personave",
        "Human resources security and access of persons",
        (
            Part(
                "a",
                1,
                "Vendosja e një politike sigurie për burimet njerëzore.",
                "A security policy for human resources.",
            ),
            Part(
                "b",
                1,
                (
                    "Implementimi i një programi trajnimi për sigurinë kibernetike. (Rishikim minimumi 1 "
                    "(një) herë në vit.)"
                ),
                "A cyber security training programme, reviewed at least once a year.",
            ),
            Part(
                "c",
                1,
                (
                    "Informimi dhe trajnimi i punonjësve të rinj për politikat e procedurat në fuqi për "
                    "sigurinë kibernetike."
                ),
                "New employees are informed about and trained in the security policies and procedures.",
            ),
            Part(
                "ç",
                2,
                (
                    "Testimi i njohurive të punonjësve për sigurinë kibernetike. (Minimumi 1 (një) herë në "
                    "vit për punonjësit, të cilët përdorin sistemet kritike të informacionit në "
                    "infrastrukturë dhe/ose më shpesh në varësi të incidenteve kibernetike.)"
                ),
                "Employees' security knowledge is tested, at least once a year for users of critical systems.",
            ),
        ),
    ),
    Measure(
        "1.6",
        "MS6",
        "Menaxhimi i aseteve",
        "Asset management",
        (
            Part(
                "a",
                1,
                (
                    "Marrja e masave për identifikimin dhe menaxhimin efektiv të aseteve. (Minimumi 1 "
                    "(një) herë në vit dhe/ose apo pas çdo ndryshimi madhor në infrastrukturën e "
                    "OIKI-së/OIRI-së)."
                ),
                (
                    "Assets are identified and managed: a full inventory, at least once a year and after "
                    "every major change."
                ),
            ),
            Part(
                "b",
                1,
                "Vendosja dhe zbatimi i politikave/ procedurave për menaxhimin e aseteve.",
                "Policies and procedures for asset management.",
            ),
            Part(
                "c",
                1,
                (
                    "Marrja e masave për zëvendësimin ose izolimin e sistemeve që iu ka përfunduar cikli i "
                    "jetës (“EOL”- End of Life)."
                ),
                "Systems at the end of their life are replaced or isolated.",
            ),
            Part(
                "ç",
                1,
                (
                    "Kryerja e azhurnimeve (“patch-imeve”) automatike/manuale në sistemet fundore dhe në "
                    "të gjithë infrastrukturën e teknologjisë së informacionit (IT) dhe teknologjisë "
                    "operacionale (OT)."
                ),
                "Updates (patches) on endpoints and across the IT and OT infrastructure.",
            ),
            Part(
                "d",
                1,
                (
                    "Përcaktimi dhe zbatimi i politikave e i kontrolleve të sigurisë për pajisjet "
                    "personale të përdorura për akses në sistemet dhe të dhënat e infrastrukturës (“BYOD” "
                    "– Bring Your Own Device”), duke siguruar mbrojtjen e informacionit dhe pajtueshmërinë "
                    "me standardet e sigurisë."
                ),
                "Policies and security controls for personal devices that reach systems and data (BYOD).",
            ),
        ),
    ),
    Measure(
        "1.7",
        "MS7",
        "Menaxhimi i incidenteve të sigurisë kibernetike",
        "Management of cyber security incidents",
        (
            Part(
                "a",
                1,
                (
                    "Hartimi i planeve dhe procedurave të detajuara për menaxhimin e incidenteve të "
                    "sigurisë kibernetike. (Rishikim minimumi 1 (një) herë në vit dhe/ose mbas çdo "
                    "incidenti të sigurisë kibernetike apo pas çdo ndryshimi madhor në infrastrukturën e "
                    "OIKI-së/OIRI-së)."
                ),
                "Detailed plans and procedures for incidents, reviewed at least once a year.",
            ),
            Part(
                "b",
                1,
                "Mbajtja e rekordeve për të gjitha incidentet e sigurisë kibernetike.",
                "Records of all cyber security incidents.",
            ),
            Part(
                "c",
                1,
                (
                    "Përcaktimi dhe zbatimi i komunikimeve dhe raportimeve të incidenteve kibernetike me "
                    "autoritetet dhe njoftimi i palëve të treta dhe klientëve."
                ),
                "Incidents are reported to the authorities, and third parties and customers are notified.",
            ),
        ),
    ),
    Measure(
        "1.8",
        "MS8",
        "Menaxhimi i ndryshimeve",
        "Change management",
        (
            Part(
                "a",
                1,
                (
                    "Sigurimi se çdo ndryshim në sistemet dhe proceset e infrastrukturës së teknologjisë "
                    "së informacionit (IT) brenda infrastrukturës kritike/të rëndësishme, menaxhohet në "
                    "mënyrë të kontrolluar dhe të dokumentuar."
                ),
                "Every change to IT systems and processes is controlled and documented.",
            ),
        ),
    ),
    Measure(
        "1.9",
        "MS9",
        "Menaxhimi i vazhdimësisë së punës",
        "Business continuity management",
        (
            Part(
                "a",
                1,
                (
                    "Krijimi dhe zbatimi i një plani të vazhdimësisë së biznesit (“BCP”- Business "
                    "Continuity Plan) për të siguruar funksionimin e vazhdueshëm të proceseve kritike të "
                    "infrastrukturës në rast të incidenteve kibernetike, fatkeqësive natyrore ose "
                    "ndërprerjeve operacionale. (Rishikim minimumi 1 (një) herë në vit dhe/ose mbas çdo "
                    "incidenti të sigurisë kibernetike apo pas çdo ndryshimi madhor në infrastrukturën e "
                    "OIKI-së/OIRI-së)."
                ),
                "A business continuity plan (BCP), reviewed at least once a year.",
            ),
            Part(
                "b",
                1,
                (
                    "Shfrytëzimi i teknikave të pasqyrimit të të dhënave nëpërmjet konfigurimit redundant "
                    "të disqeve të pavarur (“RAID” – Redundant Array of Independent Disks)."
                ),
                "Data mirroring with redundant disks (RAID).",
            ),
            Part(
                "c",
                1,
                (
                    "Realizimi i një politike/procedure për kryerjen e kopjeve rezervë (backup). (Rishikim "
                    "minimumi 1 (një) herë në vit dhe/ose mbas çdo incidenti të sigurisë kibernetike apo "
                    "pas çdo ndryshimi madhor në infrastrukturën e OIKI-së/OIRI-së)."
                ),
                "A backup policy or procedure, reviewed at least once a year.",
            ),
            Part(
                "ç",
                2,
                (
                    "Realizimi i kopjeve rezervë (backup-it), duke përdorur teknika, si “Backup Lock "
                    "Retention” ose “Tape Worm”."
                ),
                "Backups that cannot be altered, for example Backup Lock Retention or Tape Worm.",
            ),
            Part(
                "d",
                2,
                (
                    "Shmangia e pikave të vetme të dështimit (Single Point of Failure) në shërbimet "
                    "kritike dhe të rëndësishme të infrastrukturës."
                ),
                "No single point of failure in critical and important services.",
            ),
            Part(
                "dh",
                2,
                (
                    "Implementimi i infrastrukturës sipas skemave të shërbimit me disponueshmëri të lartë "
                    "(“HA” – High Availability)."
                ),
                "High availability (HA) infrastructure.",
            ),
            Part(
                "e",
                2,
                (
                    "Implementimi i një ambienti të dytë për rikuperimin dhe vazhdueshmërinë e "
                    "funksionimit të sistemeve të teknologjisë së informacionit (IT) pas një incidenti "
                    "kibernetik (“DRS” – Vendi i rikuperimit nga katastrofa/Disaster Recovery Site)."
                ),
                "A second site for recovery after an incident (disaster recovery site).",
            ),
            Part(
                "ë",
                2,
                (
                    "Zbatimi i teknologjisë së rrjetit të përcaktuar nga Software (“SDN” – Software "
                    "Defined Networking) që shërbimet dhe aplikacionet kritike të kenë mundësi rikuperimi "
                    "sa më të shpejtë dhe me një ndërprerje minimale (ose pa ndërprerje) të shërbimeve në "
                    "rast katastrofash ose incidentesh."
                ),
                "Optional: software-defined networking (SDN), so that critical services recover faster.",
                optional=True,
            ),
            Part(
                "f",
                2,
                (
                    "Zbatimi i teknologjisë “Blockchain” për decentralizimin e menaxhimit të të dhënave "
                    "duke siguruar mbrojtjen e të dhënave dhe paprekshmërinë e tyre gjatë rikuperimit."
                ),
                "Optional: blockchain technology that protects data during recovery.",
                optional=True,
            ),
        ),
    ),
    Measure(
        "1.10",
        "MS10",
        "Menaxhimi i pajtueshmërisë ligjore",
        "Management of legal conformity",
        (
            Part(
                "a",
                1,
                "Monitorimi i pajtueshmërisë së standardeve me kërkesat ligjore.",
                "Monitoring that standards meet the legal requirements.",
            ),
        ),
    ),
    Measure(
        "1.11",
        "MS11",
        "Kontrolli dhe auditimi",
        "Control and audit",
        (
            Part(
                "a",
                1,
                (
                    "Politikë/procedurë për kontrollin dhe auditimin e brendshëm për sigurinë e "
                    "informacionit dhe rishikimi në mënyrë periodike. (Minimumi 1 herë në vit dhe/ose mbas "
                    "çdo incidenti të sigurisë kibernetike apo pas çdo ndryshimi madhor në infrastrukturën "
                    "e OIKI-së/OIRI-së.)"
                ),
                "A policy or procedure for internal control and audit, reviewed at least once a year.",
            ),
            Part(
                "b",
                1,
                (
                    "Kryerja e kontrolleve/auditeve të brendshme ose nga palët e treta për sigurinë e "
                    "informacionit dhe sistemeve kritike të infrastrukturës. (Minimumi 1(një) herë në vit "
                    "dhe/ose mbas çdo incidenti të sigurisë kibernetike apo pas çdo ndryshimi madhor në "
                    "infrastrukturën e OIKI-së/OIRI-së.)"
                ),
                "Internal or third-party audits of information security, at least once a year.",
            ),
        ),
    ),
    Measure(
        "2.1",
        "MS1",
        "Siguria fizike",
        "Physical security",
        (
            Part(
                "a",
                1,
                "Implementimi i masave të sigurisë fizike dhe kontrolleve mjedisore.",
                "Physical security measures and environmental controls.",
            ),
            Part(
                "b",
                1,
                "Implementimi i një politike për masat e sigurisë fizike dhe kontrollet mjedisore.",
                "A policy for physical security and environmental controls.",
            ),
        ),
    ),
    Measure(
        "2.2",
        "MS2",
        "Menaxhimi për autorizimin e aksesit",
        "Management of access authorisation",
        (
            Part(
                "a",
                1,
                (
                    "Implementimi i politikave për kontrollin dhe mbrojtjen e aksesit në rrjetet dhe "
                    "sistemet e informacionit. (Rishikim minimumi 1 (një) herë në vit dhe/ose pas çdo "
                    "ndryshimi madhor në infrastrukturën e OIKI-së/OIRI-së.)"
                ),
                (
                    "Policies for controlling and protecting access: access policy, forms for granting and "
                    "revoking access, removal of generic accounts, periodic access checks."
                ),
            ),
            Part(
                "b",
                1,
                (
                    "Aplikimi i filtrave për trafikun në rastin e aksesimit në distancë të sistemeve, si "
                    "dhe enkriptimi i trafikut me protokolle të sigurta."
                ),
                "Traffic filters for remote access, and encryption with secure protocols.",
            ),
            Part(
                "c",
                1,
                (
                    "Kontrolli nëse në murin mbrojtës digjital (firewall) ka të konfiguruar lista të "
                    "autorizuara/lista të bllokuara (“Whitelist/Blacklist”) të adresave të protokollit të "
                    "internetit (IP) të lejuara ose bllokuara."
                ),
                "Lists of allowed and blocked IP addresses on the firewall.",
            ),
            Part(
                "ç",
                1,
                (
                    "Përdorimi i politikave për menaxhimin e fjalëkalimeve rastësore për përdoruesit dhe "
                    "administratorët lokalë."
                ),
                "Random passwords for users and local administrators (LAPS or similar).",
            ),
            Part(
                "d",
                2,
                (
                    "Krijimi dhe implementimi i një zgjidhje teknologjike për menaxhimin e identiteteve "
                    "dhe aksesit të përdoruesve (“IAM” – Identity and Access Management ) për të garantuar "
                    "sigurinë, autorizimin dhe auditimin e aktiviteteve të përdoruesve në sistemet kritike."
                ),
                "A technical solution for identity and access management (IAM) on critical systems.",
            ),
            Part(
                "dh",
                2,
                (
                    "Implementimi i një zgjidhjeje teknologjike për menaxhimin e akseseve të privilegjuara "
                    "(“PAM”) – Privileged Access Management)"
                ),
                "A technical solution for privileged access management (PAM).",
            ),
            Part(
                "e",
                2,
                (
                    "Implementimi i shërbimit të sigurisë me akses në rrjet, sipas parimit me zero besim "
                    "(“ZTNA” - Zero Trust Network Access”)"
                ),
                "Network access on the zero trust principle (ZTNA).",
            ),
        ),
    ),
    Measure(
        "2.3",
        "MS3",
        "Pajisjet kriptografike",
        "Cryptographic devices",
        (
            Part(
                "a",
                1,
                (
                    "Implementimi i politikave të enkriptimit, duke përfshirë detaje rreth algoritmeve dhe "
                    "çelësave kriptografikë."
                ),
                "Encryption policies, with details of algorithms and keys.",
            ),
            Part(
                "b",
                2,
                "Kriptimi i të dhënave (në transit dhe në gjendje të qëndrueshme).",
                "Encryption of data in transit and at rest.",
            ),
        ),
    ),
    Measure(
        "2.4",
        "MS4",
        "Zbulimi i incidenteve të sigurisë kibernetike",
        "Detection of cyber security incidents",
        (
            Part(
                "a",
                1,
                (
                    "Implementimi i sistemit të automatizuar për zbulimin dhe menaxhimin e informacionit e "
                    "të incidenteve/ngjarjeve të sigurisë (“SIEM” - Security Information and Event "
                    "Management)."
                ),
                "An automated system for security information and events (SIEM).",
            ),
        ),
    ),
    Measure(
        "2.5",
        "MS5",
        "Mbledhja dhe përpunimi i informacionit për kërcënimet kibernetike",
        "Collecting and processing information on cyber threats",
        (
            Part(
                "a",
                1,
                (
                    "Monitorimi i vazhdueshëm i burimeve të jashtme të inteligjencës për kërcënimet "
                    "kibernetike “threat intelligence”."
                ),
                "Continuous monitoring of external threat intelligence sources.",
            ),
            Part(
                "b",
                2,
                (
                    "Zbatimi i programit të inteligjencës për kërcënimet kibernetike “threat "
                    "intelligence”, në të cilin të përfshihen rolet, përgjegjësitë dhe procedurat."
                ),
                "A threat intelligence programme with roles, responsibilities and procedures.",
            ),
        ),
    ),
    Measure(
        "2.6",
        "MS6",
        "Monitorimi dhe regjistrimi i ngjarjeve të sigurisë kibernetike",
        "Monitoring and logging of security events",
        (
            Part(
                "a",
                1,
                ("Implementimi i politikave për monitorimin dhe regjistrimin e ngjarjeve të sigurisë kibernetike."),
                "Policies for monitoring and logging security events.",
            ),
            Part(
                "b",
                1,
                "Vendosja e mjeteve për mbledhjen e gjurmëve dhe aktiviteteve (log-eve) të sistemeve kritike.",
                "Tools that collect the logs of critical systems.",
            ),
        ),
    ),
    Measure(
        "2.7",
        "MS7",
        "Mbrojtja e integritetit të rrjeteve të komunikimit",
        "Protection of network integrity",
        (
            Part(
                "a",
                1,
                (
                    "Instalimi i pajisjeve për të monitoruar për të kontrolluar dhe për të kufizuar "
                    "trafikun hyrës e dalës të rrjeteve kompjuterike me murin mbrojtës digjital të "
                    "gjeneratës së re (“Next Generation Firewall”)."
                ),
                "A next generation firewall that monitors, controls and limits traffic.",
            ),
            Part(
                "b",
                1,
                (
                    "Monitorimi, zbulimi dhe analiza e sjelljeve të dyshimta sjellje (behaviour) në "
                    "pajisjet fundore (endpoints), si kompjuterët, laptopët dhe serverët. Ky sistem mbledh "
                    "dhe analizon të dhëna nga pajisjet fundore për të zbuluar kërcënime të sofistikuara."
                ),
                "Detection and analysis of suspicious behaviour on endpoints.",
            ),
            Part(
                "c",
                1,
                "Ndarja e rrjetit në nënrrjete në nivel mikrosegmentimi.",
                "The network is divided into subnets, down to microsegmentation.",
            ),
            Part(
                "ç",
                1,
                (
                    "Vendosja në zona/ nënndarje të rrjetit/ rrjet lokal virtual (zone/subnet/VLAN - "
                    "Virtual Local Area Network) të ndryshme e kompjuterëve dhe serverëve me lista të "
                    "aksesit të kontrollit (Access Control List) sipas parimit të të drejtave minimale "
                    "(“least privilege”)."
                ),
                (
                    "Computers and servers in separate zones, subnets or VLANs, with access control lists "
                    "and least privilege."
                ),
            ),
            Part(
                "d",
                1,
                "Izolimi i rrjetit pa tela (“wireless”) nga pjesa tjetër e rrjetit.",
                "The wireless network is isolated from the rest of the network.",
            ),
            Part(
                "dh",
                1,
                (
                    "Përdorimi i teknikave të sigurisë së portave të switch-it (“switch port security”) "
                    "“për të kufizuar numrin e adresave unike të identifikimit të pajisjes së lidhur në "
                    "rrjet (MAC Address) në “1” për përdoruesit e thjeshtë dhe në një numër të kufizuar "
                    "për ekspertët e teknologjisë të informacionit ose sigurisë kibernetike."
                ),
                "Switch port security that limits the number of MAC addresses.",
            ),
            Part(
                "e",
                1,
                (
                    "Zbatimi i teknikave dhe standardeve për fortifikimin (“hardening”) e të gjitha "
                    "pajisjeve në rrjet."
                ),
                "Hardening of all devices in the network.",
            ),
            Part(
                "ë",
                1,
                (
                    "Izolimi logjikisht i bazës së të dhënave dhe shërbimet WEB (p.sh. në rrjet lokal "
                    "virtual/VLAN) të ndryshëm)."
                ),
                "Databases and web services are logically isolated.",
            ),
            Part(
                "f",
                1,
                "Implementimi i “DNS_SEC” për të shmangur “DNS Amplification” dhe “DNS Poisoning”.",
                "DNSSEC against DNS amplification and DNS poisoning.",
            ),
            Part(
                "g",
                2,
                "Zbatimi i mbrojtjes ndaj sulmeve DoS/DDoS.",
                "Protection against DoS and DDoS attacks.",
            ),
            Part(
                "gj",
                2,
                (
                    "Implementimi i një zgjidhjeje/sistemi për kontrollin e parametrave të sigurisë së "
                    "pajisjeve fundore (“NAC” - Network Access Control)."
                ),
                "Network access control (NAC) that checks the security settings of endpoints.",
            ),
        ),
    ),
    Measure(
        "2.8",
        "MS8",
        "Menaxhimi i aksesit të përdoruesve",
        "User access management",
        (
            Part(
                "a",
                1,
                "Implementimi i politikave për menaxhimin e fjalëkalimeve të përdoruesve.",
                "Policies for managing user passwords.",
            ),
            Part(
                "b",
                1,
                (
                    "Modelet për dhënien e aksesit të përdoruesve (kontroll diskrecional i aksesit (DAC), "
                    "kontroll i detyrueshëm i aksesit (MAC) dhe kontroll i aksesit bazuar në role (RBAC)."
                ),
                "Access given by a defined model (DAC, MAC or role-based RBAC).",
            ),
            Part(
                "c",
                1,
                "Menaxhimi i aksesit dhe privilegjeve të përdoruesve përmes shërbimit “AD”.",
                "User access and privileges managed through Active Directory (AD).",
            ),
            Part(
                "ç",
                1,
                "Sigurimi dhe mbrojtja e të dhënave dhe kufizimi i aksesit të paautorizuar në informacion.",
                (
                    "Data is protected and unauthorised access to information is limited (clean desk, "
                    "automatic screen lock)."
                ),
            ),
            Part(
                "d",
                2,
                (
                    "Implementimi i sistemeve me 2 (dy) faktorë autentifikimi (“2FA” -Two-Factor "
                    "Authentication) në nivel aplikacioni /web/ mail/ pajisje për të gjithë përdoruesit e "
                    "sistemit kritik."
                ),
                (
                    "Two-factor authentication (2FA) in applications, web, email and devices for all users "
                    "of a critical system."
                ),
            ),
        ),
    ),
    Measure(
        "2.9",
        "MS9",
        "Veprimtaria dhe autentifikimi i administratorëve",
        "Activity and authentication of administrators",
        (
            Part(
                "a",
                1,
                (
                    "Implementimi i metodës së autentifikimit me shumë faktorë (MFA), në nivel "
                    "aplikacion/web/ mail/ pajisje për administratorët."
                ),
                "Multi-factor authentication (MFA) for administrators in applications, web, email and devices.",
            ),
            Part(
                "b",
                2,
                (
                    "Përdorimi i metodës për parandalimin e humbjes së të dhënave (DLP) për identifikimin "
                    "dhe parandalimin e rrjedhjes së paautorizuar të të dhënave të ndjeshme jashtë "
                    "infrastrukturës."
                ),
                "Data loss prevention (DLP) for sensitive data.",
            ),
        ),
    ),
    Measure(
        "2.10",
        "MS10",
        "Siguria e aplikacioneve",
        "Application security",
        (
            Part(
                "a",
                1,
                (
                    "Kryerja e testimeve për vlerësimin e sigurisë së aplikacioneve e rrjeteve të "
                    "teknologjisë së informacionit për vlerësimin e dobësive (VA) dhe hartimi i planit për "
                    "trajtimin e problematikave të evidentuara. (Minimumi 1 (një) herë në vit dhe/ose mbas "
                    "çdo incidenti të sigurisë kibernetike apo pas çdo ndryshimi madhor në infrastrukturën "
                    "e OIKI-së/OIRI-së)."
                ),
                (
                    "Vulnerability assessment of applications and networks with a treatment plan, at least "
                    "once a year."
                ),
            ),
            Part(
                "b",
                1,
                ("Kontrolli nëse shërbimet web (“web services”) operojnë duke zbatuar protokollin e sigurt “https”."),
                "Web services run over HTTPS.",
            ),
            Part(
                "c",
                1,
                "Konfigurimi i “anti-spoofing”: DMARC /SPF/DKIM në sistemin e e-mail-it.",
                "Anti-spoofing for email: DMARC, SPF and DKIM.",
            ),
            Part(
                "ç",
                1,
                (
                    "Realizimi i testimeve të zhvillimit të software-ve (“staging/testing”) në ambient të "
                    "dedikuar dhe të ndarë nga ambienti i prodhimit (“production”), nëse infrastruktura ka "
                    "një departament zhvillimi."
                ),
                (
                    "Software is tested in an environment separate from production, if there is a "
                    "development department."
                ),
            ),
            Part(
                "d",
                2,
                (
                    "Implementimi i një zgjidhjeje për filtrimin, monitorimin dhe bllokimin e trafikut "
                    "keqdashës në internet, me mur mbrojtës digjital për sigurinë e aplikacioneve Web "
                    "(“WAF”- Web Application Firewall)."
                ),
                "A web application firewall (WAF).",
            ),
            Part(
                "dh",
                2,
                (
                    "Implementimi i “Reverse Proxy” në një server që qëndron midis klientëve dhe serverëve "
                    "të brendshëm “backend servers” dhe vepron si ndërmjetës për të përpunuar kërkesat nga "
                    "klientët dhe për t’i përcjellë ato te serverët e brendshëm."
                ),
                "A reverse proxy between clients and internal servers.",
            ),
            Part(
                "e",
                2,
                (
                    "Kryerja e testimeve për vlerësimin e sigurisë së aplikacioneve dhe rrjeteve "
                    "(Penetration Test – Black, Gray, White) dhe hartimi i një plani për trajtimin e "
                    "problematikave të evidentuara. (Minimumi 1 (një) herë në vit dhe/ose mbas çdo "
                    "incidenti të sigurisë kibernetike apo pas çdo ndryshimi madhor në infrastrukturën e "
                    "OIKI-së/OIRI-së)."
                ),
                "Penetration tests of applications and networks with a treatment plan, at least once a year.",
            ),
        ),
    ),
    Measure(
        "2.11",
        "MS11",
        "Siguria e prodhimit të software-ve",
        "Security of software production",
        (
            Part(
                "a",
                1,
                (
                    "Implementimi i një procedure sigurie për projektimin dhe zhvillimin e oftware-ve. "
                    "(Rishikim minimumi 1 (një) herë në vit)."
                ),
                "A security procedure for designing and developing software, reviewed at least once a year.",
            ),
            Part(
                "b",
                1,
                "Kontrolli dhe monitorimi i aksesit të zhvilluesve dhe përdoruesve të software-ve.",
                "Access of developers and users of the software is controlled and monitored.",
            ),
            Part(
                "c",
                1,
                (
                    "Ruajtja e historikut të ndryshimeve/ konfigurimeve/ aprovimit të zhvillimit të kodit "
                    "burim (source code) të software-it."
                ),
                "History of changes, configurations and approvals of the source code.",
            ),
            Part(
                "ç",
                1,
                "Analiza e rrezikut dhe sigurisë të software-it para se të dalë në prodhim (production).",
                "Risk and security analysis of the software before it goes to production.",
            ),
            Part(
                "d",
                1,
                "Trajtimi dhe dokumentimi i incidenteve të sigurisë kibernetike për zhvillimin e software-ve.",
                "Security incidents in software development are handled and documented.",
            ),
            Part(
                "dh",
                1,
                "Monitorimi i vendit të ruajtjes (repository) së kodit burim të software-it.",
                "Monitoring of the source code repository.",
            ),
            Part(
                "e",
                1,
                "Enkriptimit të kodit burim (“source code”) në ruajtje dhe në transmetim.",
                "Encryption of source code in storage and in transit.",
            ),
            Part(
                "ë",
                1,
                ("Realizimi i lidhjes së enkriptuar të aplikacionit me bazën e të dhënave (“connection string”)."),
                "Encrypted connection between the application and the database.",
            ),
            Part(
                "f",
                1,
                "Realizimi i backup-it të kodit burim dhe testimi i integritetit të backup-it.",
                "Backups of the source code, with integrity tests.",
            ),
            Part(
                "g",
                2,
                (
                    "Automatizimi nëpërmjet “pipeline” (“CI/CD” – Continuous Integration / Continuous "
                    "Delivery /Deployment) integrimit të vazhdueshëm / zhvillim/ implementimit i "
                    "vazhdueshëm të procesit të zhvillimit, testimit dhe publikimit të software-ve."
                ),
                "Automated CI/CD pipeline.",
            ),
            Part(
                "gj",
                2,
                (
                    "Implementimi i masave të sigurisë për mikroshërbimet (“microservices”), duke "
                    "përfshirë izolimin e burimeve, monitorimin e vazhdueshëm dhe aplikimin e kontrolleve "
                    "të aksesit."
                ),
                "Security measures for microservices.",
            ),
        ),
    ),
    Measure(
        "2.12",
        "MS12",
        "Siguria e sistemeve të teknologjisë operacionale (OT)",
        "Security of operational technology (OT) systems",
        (
            Part(
                "a",
                1,
                (
                    "Zbatimi i parimit të privilegjeve të aksesit minimal “Least privileges”, duke "
                    "vendosur kontroll të aksesit të bazuar në role (RBAC) për përdoruesit, Lista e "
                    "Kontrollit të aksesit (“ACL” - Access Control List”) për filtrimin e trafikut, si dhe "
                    "mbylljen e shërbimeve të panevojshme në sistemet kritike të teknologjisë operacionale "
                    "(OT)"
                ),
                (
                    "Least privilege, role-based access, access control lists and no unnecessary services "
                    "on critical OT systems."
                ),
            ),
            Part(
                "b",
                1,
                "Implementimi i TLS/SSL, VPN për protokollet (MODBUS, IEC 104/105, DNP3, OPC UA, MQTT).",
                "TLS/SSL or VPN for OT protocols.",
            ),
            Part(
                "c",
                1,
                "Implementimi i teknikave “Hot” dhe “Cold” backups, për ruajtjen e të dhënave.",
                "Hot and cold backups.",
            ),
            Part(
                "ç",
                1,
                (
                    "Implementimi i një zgjidhjeje për menaxhimin e aksesit në distancë, sipas parimit me "
                    "zero besim (ZTNA)."
                ),
                "Remote access on the zero trust principle (ZTNA).",
            ),
            Part(
                "d",
                1,
                ("Menaxhimi i kontrolluar i patch-eve dhe konfigurimeve, duke e testuar më parë në ambiente testi."),
                "Controlled patches and configurations, tested first in a test environment.",
            ),
            Part(
                "dh",
                1,
                (
                    "Implementimi i një zgjidhjeje për kontrollin e software-it në zonën e “production”, "
                    "duke përdorur teknika si “Application Whitelisting”, në mënyrë manuale apo automatike "
                    "për të lejuar vetëm aplikacionet e autorizuara të ekzekutohen."
                ),
                "Control of the software in the production zone (application whitelisting).",
            ),
            Part(
                "e",
                1,
                (
                    "Implementimi i mbrojtjes së pikave fundore, duke përfshirë mekanizmat e detektimit, "
                    "reagimit apo izolimit të sulmit në nivel “signature” dhe sjelljeje “behaviour”."
                ),
                "Endpoint protection that detects, responds to or isolates attacks.",
            ),
            Part(
                "ë",
                1,
                (
                    "Zbatimi i teknikës “Hardening” i pajisjeve të teknologjisë operacionale, si (PLC, "
                    "RTU, HMI, SCADA, BMS etj)."
                ),
                "Hardening of OT devices (PLC, RTU, HMI, SCADA, BMS and others).",
            ),
            Part(
                "f",
                1,
                (
                    "Ndarja e infrastrukturës së teknologjisë së informacionit nga teknologjia "
                    "operacionale (duke siguruar shërbime të veçanta për çdo infrastrukturë, si “Active "
                    "Directory”, “Antivirus”, mur mbrojtës i gjeneratës së re (“NextGen Firewall”) dhe "
                    "SIEM, që janë të dedikuara për teknologjinë operacionale."
                ),
                "IT infrastructure is separated from OT.",
            ),
            Part(
                "g",
                2,
                (
                    "Implementimi i monitorimit në kohë reale i veprimeve operacionale në sistemet e "
                    "teknologjisë operacionale, si dhe regjistrimi, analiza dhe njoftimi i ngjarjeve "
                    "bazuar në funksionet e rëndësinë e tyre për operacionet kritike."
                ),
                "Real-time monitoring of operations in OT systems, with logging, analysis and alerts.",
            ),
        ),
    ),
    Measure(
        "2.13",
        "MS13",
        "Siguria e sistemeve “IoT – Internet of Things”",
        "Security of IoT systems",
        (
            Part(
                "a",
                1,
                (
                    "Hartimi, miratimi, zbatimi dhe rishikimi në mënyrë periodike i procedurave për "
                    "sigurinë e pajisjeve dhe sistemeve “IoT”."
                ),
                "Procedures for the security of IoT devices and systems, reviewed periodically.",
            ),
            Part(
                "b",
                1,
                (
                    "Siguria e pajisjeve “IoT” –\n- Përcaktimi i kërkesave minimale për pajisjet "
                    "“hardware”.\n- Përdorimi i mekanizmave që garantojnë integritet (“tamper proof”) dhe "
                    "konfidencialitet (Trusted Platform Module).\n- Aplikimi i azhurnimeve/përditësimeve "
                    "të sigurta të sistemeve të operimit dhe “firmware”.\n- Garantimi i sigurisë së "
                    "çelësave të autentifikimit.\n- Kryerja e analizave të trafikut në nivel sjellje (kur "
                    "aplikohet)."
                ),
                (
                    "Security of IoT devices: minimum hardware requirements, integrity and "
                    "confidentiality, secure updates, protected keys."
                ),
            ),
            Part(
                "c",
                2,
                (
                    "Garantimi i integritetit dhe konfidencialitetit të të dhënave të transmetuara "
                    "ndërmjet pajisjeve “IoT”.\n- Përdorimi i certifikatave autentifikimi që ofrojnë "
                    "siguri (pajisjet me Hub ose Central “IoT”).\n- Garantimi i komunikimit të sigurt (TLS "
                    "1.2 e lart).\n- Sigurimi i të dhënave të “IoT” kur transmetohen dhe ruhen.\n- "
                    "Përcaktimi i qartë i kontrolleve të aksesit (“IoT hub” dhe aplikimit “IoT Central”).\n"
                    "- Realizimi i monitorimit të sigurisë së zgjidhjeve “IoT”."
                ),
                "Integrity and confidentiality of the data sent between IoT devices.",
            ),
        ),
    ),
    Measure(
        "2.14",
        "MS14",
        "Siguria në shërbimet Cloud",
        "Security in cloud services",
        (
            Part(
                "a",
                1,
                "Vendosja e një politike/procedure të qeverisjes për shërbimet në “Cloud”.",
                "A policy or procedure that governs cloud services.",
            ),
            Part(
                "b",
                1,
                (
                    "Përfshirja e kërkesave teknike, organizative dhe të sigurisë në marrëveshjet e "
                    "nivelit të shërbimit (SLA) me ofruesit e shërbimeve “Cloud”."
                ),
                (
                    "Technical, organisational and security requirements in the service level agreements "
                    "(SLA) with cloud providers."
                ),
            ),
            Part(
                "c",
                1,
                (
                    "Implementimi i autentifikimit të fuqishëm, si autentifikimi me shumë faktorë (MFA) "
                    "për aksesin e platformës së administrimit dhe shërbimeve në “Cloud”."
                ),
                "Strong authentication, such as MFA, for the cloud management platform and cloud services.",
            ),
            Part(
                "ç",
                1,
                "Implementimi i një mekanizmi enkriptimi për të dhënat në ruajtje dhe në transit.",
                "Encryption of data at rest and in transit.",
            ),
            Part(
                "d",
                1,
                (
                    "Realizimi i kopjes rezervë (backup) të rregullt të shërbimeve kritike dhe të "
                    "rëndësishme në “Cloud”."
                ),
                "Regular backups of critical and important cloud services.",
            ),
            Part(
                "dh",
                1,
                ("Realizimi i aktivizimit të log-eve dhe monitorimi i aktiviteteve të infrastrukturës në “Cloud”."),
                "Logs and monitoring of activity in the cloud infrastructure.",
            ),
            Part(
                "e",
                2,
                (
                    "Implementimi i një arkitekture të sigurisë së rrjetit që kombinon funksionet e "
                    "rrjetit dhe sigurisë së teknologjisë së informacionit në një platformë të unifikuar, "
                    "të bazuar në “Cloud”. Përdorimi i shërbimit të sigurt për aksesin në skaj të rrjetit "
                    "(“SASE” – Secure Access Service Edge)."
                ),
                "A cloud-based network security architecture (SASE).",
            ),
        ),
    ),
)


def rows() -> Iterator[tuple[str, Measure, Part]]:
    """Every part with its reference, for example ("2.9 a", measure, part)."""
    for measure in MEASURES:
        for part in measure.parts:
            yield f"{measure.number} {part.letter}", measure, part


BY_REF = {ref: (measure, part) for ref, measure, part in rows()}
