import os
import re
import shutil
import subprocess
import zipfile
from datetime import date
from io import BytesIO
from pathlib import Path

import pytest

from idpack import inventory, measures, xlsx
from idpack.__main__ import main

TODAY = date(2026, 12, 26)
LEVEL_1 = [ref for ref, _measure, part in measures.rows() if part.level == 1]


def complete() -> dict:
    """A small organisation with every required answer given."""
    done = {"state": "done", "evidence": "Dosja 1", "owner": "Arta", "date": date(2026, 10, 1)}
    return {
        "org": {
            "nuis": "L12345678A",
            "address": "Rruga 1, Tiranë",
            "sector": "health",
            "status": "important",
            "contact": "Arta Demo",
            "email": "it@klinika.example.test",
            "phone": "+355 4 000 0000",
            "ip_ranges": "203.0.113.16/29",
            "byod": "yes",
            "filled_by": "Arta Demo",
            "filled_on": date(2026, 12, 1),
        },
        "assets": [
            {
                "id": "A-001",
                "name": "Serveri kryesor",
                "it_ot": "it",
                "category": "server",
                "model": "Server 2U",
                "serial": "S-1",
                "ip": "10.0.0.5",
                "location": "Tiranë",
                "year": 2022,
                "status": "in_use",
                "owner": "Arta",
                "system": "HIS",
                "c": "high",
                "i": "high",
                "a": "medium",
                "eol": date(2030, 1, 1),
            }
        ],
        "hosting": [
            {
                "system": "HIS",
                "host": "Demo IT",
                "type": "own",
                "location": "Tiranë",
                "virtual": "virtual",
                "technical": "Firewall",
                "organisational": "Tre persona",
                "contract": "secure",
            }
        ],
        "access": [
            {
                "system": "HIS",
                "approver": "Drejtori",
                "method": "entra",
                "sso": "yes",
                "mfa_admins": "yes",
                "mfa_users": "yes",
                "admins": 2,
                "checked": date(2026, 11, 1),
                "generic": 0,
            }
        ],
        "byod": [
            {
                "id": "P-01",
                "user": "Besa",
                "device": "phone",
                "model": "iPhone",
                "systems": "Email",
                "protected": "yes",
                "approved_by": "Arta",
                "approved_on": date(2026, 5, 1),
            }
        ],
        "measures": {ref: dict(done) for ref in LEVEL_1},
        "open": [
            {"id": 1, "topic": "HIS", "point": "Test", "owner": "Arta", "due": date(2027, 1, 1), "state": "open"}
        ],
    }


@pytest.fixture
def book(tmp_path):
    """Write the data as a workbook and read it again, the way a filled-in file comes back."""

    def make(data: dict, lang: str = "sq", name: str = "filled.xlsx") -> Path:
        path = tmp_path / name
        xlsx.write(path, inventory.workbook(lang, "Klinika Test", data))
        return path

    return make


def gaps_of(path: Path) -> list[inventory.Gap]:
    return inventory.check(inventory.load(path), TODAY)


def rebuild(source: Path, target: Path, changes: dict[str, bytes | str]) -> Path:
    """The same file with some parts replaced or added."""
    with zipfile.ZipFile(source) as old, zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as new:
        for name in old.namelist():
            if name not in changes:
                new.writestr(name, old.read(name))
        for name, content in changes.items():
            new.writestr(name, content)
    return target


def simple(tmp_path: Path, sheet_data: str, extra: dict | None = None, name: str = "simple.xlsx") -> Path:
    """A one-sheet workbook whose sheet XML is written by hand."""
    blank = tmp_path / "blank.xlsx"
    xlsx.write(blank, [xlsx.Sheet("S")])
    sheet = f'<worksheet xmlns="{xlsx.MAIN_NS}"><sheetData>{sheet_data}</sheetData></worksheet>'
    return rebuild(blank, tmp_path / name, {"xl/worksheets/sheet1.xml": sheet, **(extra or {})})


# --- the measures ---------------------------------------------------------------------------------------------


def test_measures_are_complete():
    assert len(measures.MEASURES) == 25
    levels = [part.level for _ref, _measure, part in measures.rows()]
    assert (levels.count(1), levels.count(2)) == (80, 25)
    assert len(measures.BY_REF) == len(levels)
    for ref, measure, part in measures.rows():
        assert measure.sq and measure.en and part.sq and part.en, ref
    by_code = {measure.number: measure for measure in measures.MEASURES}
    assert by_code["1.6"].sq == "Menaxhimi i aseteve"
    assert by_code["2.9"].parts[0].level == 1


# --- the file format ------------------------------------------------------------------------------------------


def test_round_trip(tmp_path):
    values = ["Ëndrra ç", "=1+1", "_x0041_", "a\nb", " hapësirë ", "<b>&\"'", 7, 2.5, True, date(2026, 12, 26)]
    path = tmp_path / "t.xlsx"
    row = [(value, "date") if isinstance(value, date) else value for value in values]
    xlsx.write(path, [xlsx.Sheet("Një & dy", [row, [None, "x\x00\x1b[31my"]])])
    (table,) = xlsx.read(path)
    assert table.name == "Një & dy"
    assert list(table.rows[1].values()) == values
    assert table.rows[2] == {2: "x[31my"}


def test_formula_text_stays_text(tmp_path):
    path = tmp_path / "t.xlsx"
    xlsx.write(path, [xlsx.Sheet("S", [['=HYPERLINK("http://example.test")', "+1", "@SUM(A1)"]])])
    xml = zipfile.ZipFile(path).read("xl/worksheets/sheet1.xml").decode()
    assert "<f>" not in xml and xml.count('t="inlineStr"') == 3


def test_reads_what_excel_writes(tmp_path):
    """Shared and formatted strings, formula results, dates by style, ISO dates, cells without a reference."""
    shared = (
        f'<sst xmlns="{xlsx.MAIN_NS}"><si><t>Emri</t></si>'
        "<si><r><t>dy </t></r><r><t>pjesë</t></r><rPh sb='0' eb='1'><t>jo</t></rPh></si></sst>"
    )
    styles = (
        f'<styleSheet xmlns="{xlsx.MAIN_NS}"><numFmts count="1"><numFmt numFmtId="170" formatCode="dd/mm/yy;@"/>'
        '</numFmts><cellXfs count="3"><xf numFmtId="0"/><xf numFmtId="14"/><xf numFmtId="170"/></cellXfs>'
        "</styleSheet>"
    )
    rels = (
        f'<Relationships xmlns="{xlsx.PACKAGE_REL_NS}">'
        f'<Relationship Id="rId1" Type="{xlsx.REL_NS}/worksheet" Target="/xl/worksheets/sheet1.xml"/>'
        f'<Relationship Id="rId2" Type="{xlsx.REL_NS}/styles" Target="styles.xml"/>'
        f'<Relationship Id="rId3" Type="{xlsx.REL_NS}/sharedStrings" Target="sharedStrings.xml"/></Relationships>'
    )
    path = simple(
        tmp_path,
        '<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="s"><v>1</v></c></row>'
        '<row r="2"><c r="A2" s="1"><v>46382</v></c><c s="2"><v>46382.5</v></c>'
        '<c t="d"><v>2026-12-26T00:00:00</v></c>'
        '<c t="str"><f>A1&amp;"!"</f><v>Emri!</v></c><c t="b"><v>1</v></c><c><v>3.0</v></c>'
        '<c t="e"><v>#N/A</v></c></row>',
        {"xl/sharedStrings.xml": shared, "xl/styles.xml": styles, "xl/_rels/workbook.xml.rels": rels},
    )
    (table,) = xlsx.read(path)
    day = date(2026, 12, 26)
    assert table.rows == {
        1: {1: "Emri", 3: "dy pjesë"},
        2: {1: day, 2: day, 3: day, 4: "Emri!", 5: True, 6: 3, 7: "#N/A"},
    }


# --- hostile and broken files ---------------------------------------------------------------------------------

DOCTYPES = {
    "entities": '<!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;">]>',
    "local file": '<!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]>',
    "outside dtd": '<!DOCTYPE x SYSTEM "http://127.0.0.1:9/x.dtd">',
}


@pytest.mark.parametrize("doctype", DOCTYPES.values(), ids=DOCTYPES)
@pytest.mark.parametrize("part", ["xl/workbook.xml", "xl/worksheets/sheet1.xml", "_rels/.rels"])
def test_document_types_are_refused(tmp_path, book, doctype, part):
    source = book({})
    xml = zipfile.ZipFile(source).read(part).decode()
    head, rest = xml.split("?>", 1)
    bad = rebuild(source, tmp_path / "bad.xlsx", {part: f"{head}?>{doctype}{rest}"})
    with pytest.raises(xlsx.XlsxError, match="DTD"):
        xlsx.read(bad)


def test_zip_bomb_is_refused(tmp_path):
    path = simple(tmp_path, '<row r="1"><c r="A1"/></row>' + " " * (xlsx.MAX_PART + 1))
    assert path.stat().st_size < 1_000_000
    with pytest.raises(xlsx.XlsxError, match="unpacks"):
        xlsx.read(path)


def test_limits(tmp_path, monkeypatch):
    many = simple(tmp_path, '<row r="1">' + "<c><v>1</v></c>" * 500 + "</row>")
    monkeypatch.setattr(xlsx, "MAX_ELEMENTS", 400)
    with pytest.raises(xlsx.XlsxError, match="too many cells"):
        xlsx.read(many)
    monkeypatch.undo()
    monkeypatch.setattr(xlsx, "MAX_ENTRIES", 3)
    with pytest.raises(xlsx.XlsxError, match="too many parts"):
        xlsx.read(many)
    monkeypatch.undo()
    monkeypatch.setattr(xlsx, "MAX_FILE", 100)
    with pytest.raises(xlsx.XlsxError, match="larger"):
        xlsx.read(many)


def test_one_long_text_used_by_many_cells_is_refused(tmp_path):
    shared = f'<sst xmlns="{xlsx.MAIN_NS}"><si><t>{"x" * 1_000_000}</t></si></sst>'
    blank = tmp_path / "blank.xlsx"
    xlsx.write(blank, [xlsx.Sheet("S")])
    link = f'<Relationship Id="rId9" Type="{xlsx.REL_NS}/sharedStrings" Target="sharedStrings.xml"/></Relationships>'
    rels = zipfile.ZipFile(blank).read("xl/_rels/workbook.xml.rels").decode().replace("</Relationships>", link)
    path = simple(
        tmp_path,
        '<row r="1">' + '<c t="s"><v>0</v></c>' * 50 + "</row>",
        {"xl/sharedStrings.xml": shared, "xl/_rels/workbook.xml.rels": rels},
    )
    with pytest.raises(xlsx.XlsxError, match="more text"):
        xlsx.read(path)


def test_links_outside_the_file_are_not_followed(tmp_path, book):
    source = book({})
    secret = tmp_path / "secret.xml"
    secret.write_text(f'<worksheet xmlns="{xlsx.MAIN_NS}"><sheetData/></worksheet>', encoding="utf-8")
    name = "xl/_rels/workbook.xml.rels"
    rels = zipfile.ZipFile(source).read(name).decode()
    before = len(xlsx.read(source))
    outside = rels.replace('Target="worksheets/sheet1.xml"', f'Target="{secret.as_uri()}" TargetMode="External"')
    upward = rels.replace('Target="worksheets/sheet1.xml"', 'Target="../../secret.xml"')
    for number, changed in enumerate((outside, upward)):
        assert changed != rels
        path = rebuild(source, tmp_path / f"{number}.xlsx", {name: changed})
        assert len(xlsx.read(path)) == before - 1


@pytest.mark.parametrize(
    "cell",
    [
        '<c r="A1" t="s"><v>99</v></c>',
        '<c r="A1"><v>abc</v></c>',
        '<c r="A1" s="x"><v>1</v></c>',
        '<c r="ZZZ1"><v>1</v></c>',
        '<c r="A1" t="d"><v>nesër</v></c>',
        "<c",
    ],
)
def test_damaged_cells_give_a_clear_error(tmp_path, cell):
    with pytest.raises(xlsx.XlsxError):
        xlsx.read(simple(tmp_path, f'<row r="1">{cell}</row>'))


def test_unreadable_files_exit_2(tmp_path, capsys):
    other = tmp_path / "other.xlsx"
    xlsx.write(other, [xlsx.Sheet("Shitjet", [["a"]])])
    empty_zip = tmp_path / "zip.xlsx"
    zipfile.ZipFile(empty_zip, "w").close()
    text = tmp_path / "text.xlsx"
    text.write_text("jo")
    old = tmp_path / "old.xls"
    old.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600)
    for path in (other, empty_zip, text, old, tmp_path / "missing.xlsx", tmp_path):
        assert main(["inventory", "check", str(path)]) == 2, path
        said = capsys.readouterr()
        assert said.err.strip() and not said.out and "Traceback" not in said.err


# --- the checks -----------------------------------------------------------------------------------------------


def test_complete_file_has_no_gaps(book, capsys):
    for lang in inventory.LANGS:
        path = book(complete(), lang)
        assert gaps_of(path) == []


def test_exit_code_0_for_a_complete_file(book, monkeypatch, capsys):
    path = book(complete())
    real = inventory.check
    monkeypatch.setattr(inventory, "check", lambda data, today=None: real(data, TODAY))
    assert main(["inventory", "check", str(path)]) == 0
    assert "Në skedar nuk u gjet asnjë mangësi." in capsys.readouterr().out


# (where to change the complete data, the sheet and row that must be named, words of the gap)
ONE_GAP = {
    "missing field": (("assets", 0, "owner", None), "assets", 3, "“Përgjegjësi”"),
    "missing answer": (("org", "nuis", None), "org", 3, "“NUIS”"),
    "bad date": (("access", 0, "checked", "dje"), "access", 3, "nuk është datë"),
    "future check": (("access", 0, "checked", date(2027, 5, 1)), "access", 3, "nuk ka ardhur ende"),
    "bad number": (("access", 0, "admins", "disa"), "access", 3, "numër i plotë"),
    "bad year": (("assets", 0, "year", 1200), "assets", 3, "vit ose vjetërsi"),
    "bad ip": (("assets", 0, "ip", "10.0.0.5, 10.0.0.999"), "assets", 3, "10.0.0.999"),
    "bad email": (("org", "email", "arta"), "org", 9, "adresë email-i"),
    "asset without hosting": (("assets", 0, "system", "PACS"), "assets", 3, "te fleta “Hostimi”"),
    "end of life": (("assets", 0, "eol", date(2020, 1, 14)), "assets", 3, "14.01.2020"),
    "no contract": (("hosting", 0, "contract", "no"), "hosting", 3, "kontratë"),
    "admins without mfa": (("access", 0, "mfa_admins", "no"), "access", 3, "pa MFA"),
    "some admins without mfa": (("access", 0, "mfa_admins", "partly"), "access", 3, "Jo të gjithë"),
    "generic accounts": (("access", 0, "generic", 3), "access", 3, "gjenerike"),
    "open device": (("byod", 0, "protected", "no"), "byod", 3, "enkriptim"),
    "devices not allowed": (("org", "byod", "no"), "byod", None, "nuk lejohen"),
    "done without evidence": (("measures", "1.1 a", "evidence", None), "measures", 3, "pa evidencë"),
    "measure not done": (("measures", "1.1 a", "state", "not_done"), "measures", 3, "Nuk është bërë"),
    "measure without state": (("measures", "1.1 a", "state", None), "measures", 3, "Gjendja"),
    "overdue point": (("open", 0, "due", date(2026, 1, 1)), "open", 3, "Afati kaloi"),
    "subsector": (("org", "sector", "energy"), "org", 6, "ënsektor"),
}


@pytest.mark.parametrize("change", ONE_GAP.values(), ids=ONE_GAP)
def test_each_kind_of_gap(book, change):
    (*where, key, value), sheet, row, words = change
    data = target = complete()
    for step in where:
        target = target[step]
    target[key] = value
    (gap,) = gaps_of(book(data))
    assert (gap.sheet, gap.row, gap.required) == (sheet, row, True)
    assert words in gap.text


def test_value_outside_its_list(tmp_path):
    sheets = inventory.workbook("sq", "K", complete())
    assets = next(sheet for sheet in sheets if sheet.name == "Asetet").rows[2]
    assets[[item.key for item in inventory.ASSETS].index("c")] = ("shumë", "cell")
    path = tmp_path / "t.xlsx"
    xlsx.write(path, sheets)
    (gap,) = gaps_of(path)
    assert (gap.sheet, gap.row) == ("assets", 3) and "“shumë”" in gap.text and "nuk është në listë" in gap.text


def test_end_of_life_with_a_plan_is_no_gap(book):
    data = complete()
    data["assets"][0].update(eol=date(2020, 1, 14), eol_plan="Izolohet në VLAN më vete")
    assert gaps_of(book(data)) == []
    data["assets"][0]["eol_plan"] = "nuk ka"
    assert len(gaps_of(book(data))) == 1


def test_duplicate_ids_and_systems(book):
    data = complete()
    data["assets"].append({**data["assets"][0], "id": "a-001 "})
    data["hosting"].append(dict(data["hosting"][0]))
    found = [(gap.sheet, gap.row) for gap in gaps_of(book(data))]
    assert found == [("assets", 4), ("hosting", 4)]


def test_access_row_without_hosting(book):
    data = complete()
    data["access"].append({**data["access"][0], "system": "Financa"})
    (gap,) = gaps_of(book(data))
    assert (gap.sheet, gap.row) == ("access", 4) and "Financa" in gap.text


def test_level_2_only_for_critical_operators(book):
    data = complete()
    data["org"]["status"] = "critical"
    needed = {ref for ref, _measure, part in measures.rows() if part.level == 2 and not part.optional}
    found = gaps_of(book(data))
    assert {gap.name for gap in found} == needed and all("niveli 2" in gap.text for gap in found)


def test_unknown_status_is_a_note_not_a_gap(book):
    data = complete()
    data["org"]["status"] = "unknown"
    (note,) = gaps_of(book(data))
    assert not note.required and "AKSK" in note.text


def test_missing_sheet_column_and_measure(tmp_path):
    sheets = inventory.workbook("sq", "K", complete())
    named = {sheet.name: sheet for sheet in sheets}
    named["Asetet"].rows = [row[:-3] + row[-2:] for row in named["Asetet"].rows]
    del named["Masat"].rows[2]
    path = tmp_path / "t.xlsx"
    xlsx.write(path, [sheet for sheet in sheets if sheet.name != "Aksesi"])
    texts = {(gap.sheet, gap.text) for gap in gaps_of(path)}
    assert ("access", "Fleta mungon në skedar.") in texts
    assert ("measures", "Masa 1.1 a mungon në fletë.") in texts
    assert any(sheet == "assets" and "disponueshmëria" in text for sheet, text in texts)


def test_answers_typed_by_hand_are_understood(book):
    """Capitals, extra spaces, English words, dates and numbers typed as text."""
    data = complete()
    path = book(data)
    sheets = inventory.workbook("sq", "Klinika Test", data)
    assets = next(sheet for sheet in sheets if sheet.name == "Asetet").rows[2]
    keys = [item.key for item in inventory.ASSETS]
    for key, value in {"c": " I LARTË ", "i": "high", "eol": "1.1.2030", "year": "4 vjet", "ip": "dhcp"}.items():
        assets[keys.index(key)] = (value, "cell")
    xlsx.write(path, sheets)
    assert gaps_of(path) == []


# --- new, check, print ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("lang", inventory.LANGS)
def test_demo_workbook(tmp_path, lang, capsys):
    path = tmp_path / "demo.xlsx"
    assert main(["inventory", "new", "--demo", "--lang", lang, "--out", str(path)]) == 0
    names = [table.name for table in xlsx.read(path)]
    assert names == [inventory.sheet_name(key, lang) for key in inventory.SHEET_NAMES]
    book = inventory.load(path)
    assert book.lang == lang and not book.missing_sheets and not book.missing_columns
    assert (len(book.tables["assets"]), len(book.tables["hosting"])) == (14, 6)
    found = " ".join(gap.text for gap in gaps_of(path))
    assert "10.20.30.300" in found and "14.01.2020" in found and "MFA" in found
    assert main(["inventory", "check", str(path)]) == 1
    everything = zipfile.ZipFile(path).read("xl/worksheets/sheet1.xml").decode()
    assert inventory.tr(lang, "jo formulari zyrtar", "not AKSK") in everything


def test_workbook_has_dropdowns_filters_and_a_frozen_header(book):
    archive = zipfile.ZipFile(book({}))
    xml = archive.read("xl/worksheets/sheet3.xml").decode()
    assert xml.count("<dataValidation ") == 6
    assert '<autoFilter ref="A2:' in xml and 'ySplit="2"' in xml and 'state="frozen"' in xml
    assert 'state="hidden"' in archive.read("xl/workbook.xml").decode()


def test_existing_files_are_not_overwritten(tmp_path, capsys):
    path, page = tmp_path / "k.xlsx", tmp_path / "k.html"
    path.write_text("i plotësuar")
    new = ["inventory", "new", "--org", "K", "--out", str(path)]
    assert main(new) == 2 and path.read_text() == "i plotësuar"
    assert main([*new, "--force"]) == 0
    page.write_text("i vjetër")
    show = ["inventory", "print", str(path), "--out", str(page)]
    assert main(show) == 2 and page.read_text() == "i vjetër"
    assert main([*show, "--force"]) == 0 and "DRAFT" in page.read_text(encoding="utf-8")
    before = path.read_bytes()
    assert main(["inventory", "print", str(path), "--out", str(path), "--force"]) == 2
    assert path.read_bytes() == before


def test_force_keeps_every_earlier_workbook(tmp_path, capsys):
    path = tmp_path / "k.xlsx"
    new = ["inventory", "new", "--org", "K", "--out", str(path), "--force"]
    for text in ("i pari", "i dyti", "i treti"):
        path.write_text(text)
        assert main(new) == 0
        assert ".old" in capsys.readouterr().out
    kept = {item.name: item.read_text() for item in tmp_path.iterdir() if item != path}
    assert kept == {"k.old.xlsx": "i pari", "k.old-2.xlsx": "i dyti", "k.old-3.xlsx": "i treti"}
    assert inventory.load(path).org_text("name") == "K"


@pytest.mark.parametrize("before", [None, "i plotësuar"])
@pytest.mark.parametrize("error", [OSError("disku plot"), KeyboardInterrupt()], ids=["disk full", "stopped"])
def test_a_failed_write_changes_nothing(tmp_path, monkeypatch, capsys, before, error):
    path = tmp_path / "k.xlsx"
    if before:
        path.write_text(before)

    def broken(stream, sheets):
        stream.write(b"gjysma")
        raise error

    monkeypatch.setattr(xlsx, "write", broken)
    new = ["inventory", "new", "--org", "K", "--out", str(path), "--force"]
    if isinstance(error, OSError):
        assert main(new) == 2 and "disku plot" in capsys.readouterr().err
    else:
        with pytest.raises(KeyboardInterrupt):
            main(new)
    assert {item.name: item.read_text() for item in tmp_path.iterdir()} == ({"k.xlsx": before} if before else {})


def test_the_old_file_comes_back_when_the_move_fails(tmp_path, monkeypatch, capsys):
    path = tmp_path / "k.xlsx"
    path.write_text("i plotësuar")

    def refused(self, target):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "replace", refused)
    assert main(["inventory", "new", "--org", "K", "--out", str(path), "--force"]) == 2
    assert {item.name: item.read_text() for item in tmp_path.iterdir()} == {"k.xlsx": "i plotësuar"}


def test_files_go_to_the_out_folder_by_default(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main(["inventory", "new", "--org", "Klinika Ëndrra"]) == 0
    book = tmp_path / "out" / "inventory-klinika-endrra.xlsx"
    assert str(book) in capsys.readouterr().out and book.exists()
    filled = book.rename(tmp_path / "filled.xlsx")
    assert main(["inventory", "print", str(filled)]) == 0
    page = tmp_path / "out" / "filled.html"
    assert str(page) in capsys.readouterr().out and page.exists()
    assert main(["inventory", "new", "--org", "K", "--out", str(tmp_path / "out"), "--force"]) == 2


@pytest.mark.parametrize("lang", inventory.LANGS)
def test_no_promise_about_the_official_form(tmp_path, lang):
    path = tmp_path / "t.xlsx"
    xlsx.write(path, inventory.workbook(lang, "K"))
    text = " ".join(str(value) for row in xlsx.read(path)[0].rows.values() for value in row.values())
    told = "Kur të botohet formulari zyrtar, ndiqni atë.", "When the official form is published, follow that form."
    assert inventory.tr(lang, *told) in text
    assert "kalohen" not in text and "moved into" not in text


def test_check_and_print_leave_the_workbook_alone(book, tmp_path, capsys):
    path = book(complete())
    before, changed = path.read_bytes(), path.stat().st_mtime_ns
    main(["inventory", "check", str(path)])
    main(["inventory", "print", str(path), "--out", str(tmp_path / "p.html")])
    assert (path.read_bytes(), path.stat().st_mtime_ns) == (before, changed)
    assert sorted(item.name for item in tmp_path.iterdir()) == ["filled.xlsx", "p.html"]


def test_print_escapes_everything_from_the_workbook(book):
    attack = "<img src=x onerror=alert(1)>&"
    data = complete()
    data["org"]["address"] = attack
    data["assets"][0].update(
        id=attack, name=attack, model=attack, serial=attack, owner=attack, system=attack, ip=attack
    )
    data["hosting"][0]["technical"] = attack
    data["byod"][0]["user"] = attack
    data["measures"]["1.1 a"].update(evidence=attack, state=attack)
    data["open"][0]["point"] = attack
    path = book({**data, "measures": {}})
    sheets = inventory.workbook("sq", attack, {**data, "measures": {}})
    masat = next(sheet for sheet in sheets if sheet.name == "Masat").rows[2]
    masat[1] = masat[-4] = masat[-3] = (attack, "cell")
    xlsx.write(path, sheets)
    loaded = inventory.load(path)
    html = inventory.render(loaded, inventory.check(loaded, TODAY), TODAY)
    assert "<img" not in html and html.count("&lt;img src=x onerror=alert(1)&gt;&amp;") > 12


def test_print_shows_the_draft_and_what_it_is_not(book):
    loaded = inventory.load(book(complete()))
    html = inventory.render(loaded, [], TODAY)
    assert '<div class="draft">DRAFT</div>' in html
    assert "jo formulari zyrtar i AKSK-së" in html and "Serveri kryesor" in html
    assert not re.search(r"<(script|link|iframe)\b|src=[\"']?http", html)


# --- LibreOffice ----------------------------------------------------------------------------------------------

SOFFICE = shutil.which("soffice") or next(
    (
        str(path)
        for path in [Path(os.environ.get("ProgramFiles", "/")) / "LibreOffice/program/soffice.exe"]
        if path.exists()
    ),
    None,
)


@pytest.mark.skipif(not SOFFICE, reason="LibreOffice is not installed")
def test_file_saved_by_libreoffice(book, tmp_path):
    source, out = book(inventory.demo_data("sq")), tmp_path / "saved"
    profile = (tmp_path / "profile").as_uri()
    command = [SOFFICE, f"-env:UserInstallation={profile}", "--headless", "--convert-to", "xlsx", "--outdir"]
    subprocess.run([*command, str(out), str(source)], check=True, capture_output=True, timeout=180)
    saved = out / source.name
    assert "xl/sharedStrings.xml" in zipfile.ZipFile(BytesIO(saved.read_bytes())).namelist()
    assert gaps_of(saved) == gaps_of(source)
    assert inventory.load(saved).tables == inventory.load(source).tables


def test_a_text_too_long_for_a_cell_is_one_clear_line(tmp_path, capsys):
    out = tmp_path / "long.xlsx"
    assert inventory.main(["new", "--org", "x" * 40_000, "--out", str(out)]) != 0
    error = capsys.readouterr().err
    assert "Traceback" not in error and len(error.strip().splitlines()) == 1
    assert list(tmp_path.iterdir()) == []
