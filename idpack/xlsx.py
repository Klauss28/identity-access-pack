"""A small reader and writer for .xlsx files, standard library only.

Files to read come from outside, so the reader refuses DTDs and entities, stops at size limits before memory
fills up, never opens anything outside the file, and never runs a formula (it takes the last saved value).
"""

import posixpath
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from xml.etree import ElementTree
from xml.sax.saxutils import escape, quoteattr

MAX_FILE = 20 * 1024 * 1024
MAX_PART = 40 * 1024 * 1024
MAX_TOTAL = 80 * 1024 * 1024
MAX_ENTRIES = 2000
MAX_ELEMENTS = 1_000_000
MAX_TEXT = 40_000_000  # characters in all cells: one long shared text can be used by many cells
MAX_CELL_TEXT = 32767
MAX_COLUMN = 16384
MAX_ROW = 1048576

Value = str | int | float | bool | date


class XlsxError(Exception):
    """The file can't be read, with a reason a person understands."""


# --- writing -------------------------------------------------------------------------------------------------

DATE_FORMAT = "dd\\.mm\\.yyyy"

# name: (font, fill, border, number format, vertical alignment, wrap). The numbers point into STYLES_XML below.
STYLES = {
    "plain": (0, 0, 0, 0, "top", True),
    "title": (2, 0, 0, 0, "center", False),
    "heading": (1, 0, 0, 0, "bottom", False),
    "head": (3, 2, 1, 0, "center", True),
    "help": (4, 3, 1, 0, "top", True),
    "label": (1, 3, 1, 0, "top", True),
    "fixed": (0, 3, 1, 49, "top", True),
    "cell": (0, 0, 1, 49, "top", True),
    "number": (0, 0, 1, 1, "top", True),
    "date": (0, 0, 1, 164, "top", True),
    "link": (5, 0, 0, 0, "top", True),
    "note": (1, 4, 1, 0, "top", True),
}
STYLE_IDS = {name: index for index, name in enumerate(STYLES, start=1)}

FONT = '<name val="Calibri"/><family val="2"/>'
FILL = '<fill><patternFill patternType="solid"><fgColor rgb="FF{}"/><bgColor indexed="64"/></patternFill></fill>'
EDGE = '<{0} style="thin"><color rgb="FFD5DCE5"/></{0}>'

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PACKAGE_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
XML_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'


@dataclass
class Choice:
    """A dropdown: the cells it applies to, and where its list stands, for example "Lists!$A$1:$A$3"."""

    cells: str
    source: str
    error_title: str
    error: str


@dataclass
class Sheet:
    name: str
    # Each cell is None, a value, or (value, style name).
    rows: list[list] = field(default_factory=list)
    # (width in characters, style name of the empty cells) per column.
    columns: list[tuple[float, str]] = field(default_factory=list)
    frozen_rows: int = 0
    frozen_columns: int = 0
    filter_cells: str = ""
    repeat_rows: int = 0
    choices: list[Choice] = field(default_factory=list)
    links: dict[str, str] = field(default_factory=dict)
    hidden: bool = False
    landscape: bool = True


def column_name(number: int) -> str:
    name = ""
    while number:
        number, rest = divmod(number - 1, 26)
        name = chr(65 + rest) + name
    return name


def _clean(text: str) -> str:
    """Only characters XML and a terminal can show: control characters go, tab and newline stay."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]", "", text)


def _cell_text(text: str) -> str:
    text = _clean(text)
    if len(text) > MAX_CELL_TEXT:
        raise ValueError(f"A cell holds at most {MAX_CELL_TEXT} characters.")
    # Excel reads _x0041_ as an escaped character, so text that looks like one is escaped itself.
    return escape(re.sub(r"_(?=x[0-9A-Fa-f]{4}_)", "_x005F_", text))


def _serial(day: date) -> int:
    return (date(day.year, day.month, day.day) - date(1899, 12, 30)).days


def _cell_xml(ref: str, cell) -> str:
    value, style = cell if isinstance(cell, tuple) else (cell, "plain")
    head = f'<c r="{ref}" s="{STYLE_IDS[style]}"'
    if value is None or value == "":
        return head + "/>"
    if isinstance(value, bool):
        return f'{head} t="b"><v>{int(value)}</v></c>'
    if isinstance(value, date):
        return f"{head}><v>{_serial(value)}</v></c>"
    if isinstance(value, int | float):
        return f"{head}><v>{value}</v></c>"
    # Always a string cell, never <f>: text that starts with = stays text.
    return f'{head} t="inlineStr"><is><t xml:space="preserve">{_cell_text(str(value))}</t></is></c>'


def _sheet_xml(sheet: Sheet, links: list[str]) -> str:
    out = [XML_HEAD, f'<worksheet xmlns="{MAIN_NS}" xmlns:r="{REL_NS}">']
    out.append('<sheetPr><pageSetUpPr fitToPage="1"/></sheetPr><sheetViews><sheetView workbookViewId="0">')
    if sheet.frozen_rows or sheet.frozen_columns:
        split = f' xSplit="{sheet.frozen_columns}"' if sheet.frozen_columns else ""
        split += f' ySplit="{sheet.frozen_rows}"' if sheet.frozen_rows else ""
        corner = f"{column_name(sheet.frozen_columns + 1)}{sheet.frozen_rows + 1}"
        pane = "bottomRight" if sheet.frozen_rows and sheet.frozen_columns else "bottomLeft"
        if not sheet.frozen_rows:
            pane = "topRight"
        out.append(f'<pane{split} topLeftCell="{corner}" activePane="{pane}" state="frozen"/>')
        out.append(f'<selection pane="{pane}" activeCell="{corner}" sqref="{corner}"/>')
    out.append('</sheetView></sheetViews><sheetFormatPr defaultRowHeight="15"/>')
    if sheet.columns:
        out.append("<cols>")
        for number, (width, style) in enumerate(sheet.columns, start=1):
            out.append(
                f'<col min="{number}" max="{number}" width="{width}" style="{STYLE_IDS[style]}" customWidth="1"/>'
            )
        out.append("</cols>")
    out.append("<sheetData>")
    for row_number, row in enumerate(sheet.rows, start=1):
        cells = [
            _cell_xml(f"{column_name(number)}{row_number}", cell)
            for number, cell in enumerate(row, start=1)
            if cell is not None
        ]
        out.append(f'<row r="{row_number}">{"".join(cells)}</row>')
    out.append("</sheetData>")
    if sheet.filter_cells:
        out.append(f'<autoFilter ref="{sheet.filter_cells}"/>')
    if sheet.choices:
        out.append(f'<dataValidations count="{len(sheet.choices)}">')
        for choice in sheet.choices:
            out.append(
                '<dataValidation type="list" allowBlank="1" showInputMessage="1" showErrorMessage="1"'
                f" errorTitle={quoteattr(choice.error_title[:32])} error={quoteattr(choice.error[:255])}"
                f' sqref="{choice.cells}"><formula1>{escape(choice.source)}</formula1></dataValidation>'
            )
        out.append("</dataValidations>")
    if sheet.links:
        out.append("<hyperlinks>")
        for ref, url in sheet.links.items():
            links.append(url)
            out.append(f'<hyperlink ref="{ref}" r:id="rId{len(links)}"/>')
        out.append("</hyperlinks>")
    out.append('<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/>')
    orientation = "landscape" if sheet.landscape else "portrait"
    out.append(f'<pageSetup paperSize="9" orientation="{orientation}" fitToWidth="1" fitToHeight="0"/>')
    out.append("<headerFooter><oddFooter>&amp;L&amp;A&amp;R&amp;P / &amp;N</oddFooter></headerFooter></worksheet>")
    return "".join(out)


def _styles_xml() -> str:
    fonts = [
        f'<font><sz val="11"/>{FONT}</font>',
        f'<font><b/><sz val="11"/>{FONT}</font>',
        f'<font><b/><sz val="18"/>{FONT}</font>',
        f'<font><b/><sz val="11"/><color rgb="FFFFFFFF"/>{FONT}</font>',
        f'<font><i/><sz val="9"/><color rgb="FF526173"/>{FONT}</font>',
        f'<font><u/><sz val="11"/><color rgb="FF0B5CAD"/>{FONT}</font>',
    ]
    fills = ['<fill><patternFill patternType="none"/></fill>', '<fill><patternFill patternType="gray125"/></fill>']
    fills += [FILL.format(color) for color in ("14202E", "F3F6F9", "FFF4E5")]
    edges = "".join(EDGE.format(side) for side in ("left", "right", "top", "bottom"))
    formats = ['<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>']
    for font, fill, border, number, vertical, wrap in STYLES.values():
        formats.append(
            f'<xf numFmtId="{number}" fontId="{font}" fillId="{fill}" borderId="{border}" xfId="0"'
            ' applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">'
            f'<alignment vertical="{vertical}" horizontal="left" wrapText="{int(wrap)}"/></xf>'
        )
    return (
        f'{XML_HEAD}<styleSheet xmlns="{MAIN_NS}">'
        f'<numFmts count="1"><numFmt numFmtId="164" formatCode={quoteattr(DATE_FORMAT)}/></numFmts>'
        f'<fonts count="{len(fonts)}">{"".join(fonts)}</fonts><fills count="{len(fills)}">{"".join(fills)}</fills>'
        '<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>'
        f"<border>{edges}<diagonal/></border></borders>"
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        f'<cellXfs count="{len(formats)}">{"".join(formats)}</cellXfs>'
        '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'
    )


def _absolute(cells: str) -> str:
    return re.sub(r"([A-Z]+)(\d+)", r"$\1$\2", cells)


def _workbook_xml(sheets: list[Sheet]) -> str:
    names, defined = [], []
    for index, sheet in enumerate(sheets):
        hidden = ' state="hidden"' if sheet.hidden else ""
        names.append(f'<sheet name={quoteattr(sheet.name)} sheetId="{index + 1}"{hidden} r:id="rId{index + 1}"/>')
        quoted = escape("'" + sheet.name.replace("'", "''") + "'")
        if sheet.filter_cells:
            defined.append(
                f'<definedName name="_xlnm._FilterDatabase" localSheetId="{index}" hidden="1">'
                f"{quoted}!{_absolute(sheet.filter_cells)}</definedName>"
            )
        if sheet.repeat_rows:
            defined.append(
                f'<definedName name="_xlnm.Print_Titles" localSheetId="{index}">'
                f"{quoted}!$1:${sheet.repeat_rows}</definedName>"
            )
    return (
        f'{XML_HEAD}<workbook xmlns="{MAIN_NS}" xmlns:r="{REL_NS}"><bookViews><workbookView activeTab="0"/>'
        f"</bookViews><sheets>{''.join(names)}</sheets>"
        + (f"<definedNames>{''.join(defined)}</definedNames>" if defined else "")
        + "</workbook>"
    )


def _rels_xml(items: list[tuple[str, str, bool]]) -> str:
    rels = "".join(
        f'<Relationship Id="rId{number}" Type="{REL_NS}/{kind}" Target={quoteattr(target)}'
        + (' TargetMode="External"/>' if external else "/>")
        for number, (kind, target, external) in enumerate(items, start=1)
    )
    return f'{XML_HEAD}<Relationships xmlns="{PACKAGE_REL_NS}">{rels}</Relationships>'


def _content_types(count: int) -> str:
    kind = "application/vnd.openxmlformats-officedocument.spreadsheetml"
    parts = [f'<Override PartName="/xl/workbook.xml" ContentType="{kind}.sheet.main+xml"/>']
    parts.append(f'<Override PartName="/xl/styles.xml" ContentType="{kind}.styles+xml"/>')
    for number in range(1, count + 1):
        name = f"/xl/worksheets/sheet{number}.xml"
        parts.append(f'<Override PartName="{name}" ContentType="{kind}.worksheet+xml"/>')
    return (
        f'{XML_HEAD}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        f'<Default Extension="xml" ContentType="application/xml"/>{"".join(parts)}</Types>'
    )


def write(target, sheets: list[Sheet]) -> None:
    """Write a workbook to a path or an open binary file."""
    for sheet in sheets:
        if not 0 < len(sheet.name) <= 31 or re.search(r"[\[\]:*?/\\]", sheet.name):
            raise ValueError(f"Not a valid sheet name: {sheet.name}")
    parts = {
        "[Content_Types].xml": _content_types(len(sheets)),
        "_rels/.rels": _rels_xml([("officeDocument", "xl/workbook.xml", False)]),
        "xl/workbook.xml": _workbook_xml(sheets),
        "xl/_rels/workbook.xml.rels": _rels_xml(
            [("worksheet", f"worksheets/sheet{number}.xml", False) for number in range(1, len(sheets) + 1)]
            + [("styles", "styles.xml", False)]
        ),
        "xl/styles.xml": _styles_xml(),
    }
    for number, sheet in enumerate(sheets, start=1):
        links: list[str] = []
        parts[f"xl/worksheets/sheet{number}.xml"] = _sheet_xml(sheet, links)
        if links:
            parts[f"xl/worksheets/_rels/sheet{number}.xml.rels"] = _rels_xml(
                [("hyperlink", url, True) for url in links]
            )
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in parts.items():
            archive.writestr(name, text.encode("utf-8"))


# --- reading -------------------------------------------------------------------------------------------------


@dataclass
class Table:
    """One sheet as read: values by row and column number, both from 1. Empty cells are left out."""

    name: str
    rows: dict[int, dict[int, Value]]


class _SafeBuilder(ElementTree.TreeBuilder):
    def __init__(self) -> None:
        super().__init__()
        self.count = 0

    def doctype(self, name, public_id, system_id) -> None:
        # Called when the declaration opens, before any entity in it is read.
        raise XlsxError("The file has an XML document type (DTD). A normal workbook has none, so it was refused.")

    def start(self, tag, attributes):
        self.count += 1
        if self.count > MAX_ELEMENTS:
            raise XlsxError("The workbook has too many cells to read.")
        return super().start(tag, attributes)


class _Archive:
    def __init__(self, archive: zipfile.ZipFile) -> None:
        self.archive = archive
        self.left = MAX_TOTAL
        self.names = {info.filename: info for info in archive.infolist()}
        if len(archive.infolist()) > MAX_ENTRIES:
            raise XlsxError("The file has too many parts inside.")

    def xml(self, name: str):
        """The parsed part, or None when it isn't there. Sizes are counted while unpacking, not believed."""
        info = self.names.get(name)
        if info is None:
            return None
        builder = _SafeBuilder()
        parser = ElementTree.XMLParser(target=builder)  # noqa: S314 - _SafeBuilder refuses every DTD
        size = 0
        with self.archive.open(info) as stream:
            while chunk := stream.read(64 * 1024):
                size += len(chunk)
                if size > MAX_PART or size > self.left:
                    raise XlsxError("The file unpacks to far more data than an inventory needs, so it was refused.")
                parser.feed(chunk)
        self.left -= size
        return parser.close()

    def relations(self, part: str) -> dict[str, tuple[str, str]]:
        """Id -> (kind, path inside the file). Links that point outside the file are left out."""
        folder, name = posixpath.split(part)
        root = self.xml(posixpath.join(folder, "_rels", name + ".rels"))
        found = {}
        for item in root if root is not None else ():
            if item.get("TargetMode") == "External":
                continue
            target = item.get("Target", "")
            path = target.lstrip("/") if target.startswith("/") else posixpath.join(folder, target)
            found[item.get("Id", "")] = (item.get("Type", "").rsplit("/", 1)[-1], posixpath.normpath(path))
        return found


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(element, name: str):
    return [child for child in element if _local(child.tag) == name] if element is not None else []


def _text_of(element) -> str:
    """The text of a string item: plain or in formatted runs, without phonetic hints."""
    parts = []
    for child in element:
        if _local(child.tag) == "t":
            parts.append(child.text or "")
        elif _local(child.tag) == "r":
            parts += [item.text or "" for item in _children(child, "t")]
    return _unescape("".join(parts))


def _unescape(text: str) -> str:
    text = re.sub(r"_x([0-9A-Fa-f]{4})_", lambda match: chr(int(match[1], 16)), text)
    return _clean(text)


BUILT_IN_DATES = {*range(14, 18), 22, *range(27, 37), *range(50, 59)}


def _is_date_format(number: int, code: str | None) -> bool:
    if code is None:
        return number in BUILT_IN_DATES
    code = re.sub(r'"[^"]*"|\\.|_.|\*.|\[[^\]]*\]', "", code).lower()
    return "y" in code or "d" in code


def _date_styles(root) -> set[int]:
    codes = {}
    for group in _children(root, "numFmts"):
        for item in _children(group, "numFmt"):
            codes[int(item.get("numFmtId", "0"))] = item.get("formatCode", "")
    found = set()
    for group in _children(root, "cellXfs"):
        for index, item in enumerate(_children(group, "xf")):
            number = int(item.get("numFmtId", "0"))
            if _is_date_format(number, codes.get(number)):
                found.add(index)
    return found


def _position(ref: str | None, row: int, column: int) -> tuple[int, int]:
    match = re.fullmatch(r"\$?([A-Z]{1,3})\$?(\d{1,7})", ref or "")
    if not match:
        return row, column
    number = 0
    for letter in match[1]:
        number = number * 26 + ord(letter) - 64
    return int(match[2]), number


def _number(text: str, is_date: bool, epoch: date) -> Value:
    value = float(text)
    if is_date and 1 <= value < 2958466:
        return epoch + timedelta(days=int(value))
    if value.is_integer() and abs(value) < 1e15:
        return int(value)
    return value


def _cell_value(cell, shared: list[str], dates: set[int], epoch: date) -> Value | None:
    kind = cell.get("t", "n")
    if kind == "inlineStr":
        inline = _children(cell, "is")
        return _text_of(inline[0]) if inline else None
    saved = _children(cell, "v")
    text = (saved[0].text or "") if saved else ""
    if not text:
        return None
    if kind == "s":
        return shared[int(text)]
    if kind == "b":
        return text.strip() == "1"
    if kind == "d":
        return datetime.fromisoformat(text.strip()).date()
    if kind == "n":
        return _number(text, int(cell.get("s", "0")) in dates, epoch)
    return _unescape(text)  # str: the saved result of a formula; e: an error such as #N/A


def _read_sheet(root, name: str, shared: list[str], dates: set[int], epoch: date) -> Table:
    rows: dict[int, dict[int, Value]] = {}
    row_number = 0
    for data in _children(root, "sheetData"):
        for row in _children(data, "row"):
            row_number = int(row.get("r", row_number + 1))
            column = 0
            for cell in _children(row, "c"):
                at_row, column = _position(cell.get("r"), row_number, column + 1)
                if not (0 < at_row <= MAX_ROW and 0 < column <= MAX_COLUMN):
                    raise XlsxError("The workbook has a cell outside the sheet, so the file is damaged.")
                value = _cell_value(cell, shared, dates, epoch)
                if value is not None and value != "":
                    rows.setdefault(at_row, {})[column] = value
    return Table(name, dict(sorted(rows.items())))


def _read(archive: _Archive) -> list[Table]:
    main = next((path for kind, path in archive.relations("").values() if kind == "officeDocument"), "")
    book = archive.xml(main)
    if book is None or _local(book.tag) != "workbook":
        raise XlsxError("This isn't an Excel workbook (.xlsx).")
    relations = archive.relations(main)
    by_kind = {kind: path for kind, path in relations.values()}
    strings = archive.xml(by_kind.get("sharedStrings", ""))
    shared = [_text_of(item) for item in _children(strings, "si")]
    dates = _date_styles(archive.xml(by_kind.get("styles", "")))
    epoch = date(1899, 12, 30)
    for item in _children(book, "workbookPr"):
        if item.get("date1904") in ("1", "true"):
            epoch = date(1904, 1, 1)
    tables, size = [], 0
    for group in _children(book, "sheets"):
        for item in _children(group, "sheet"):
            link = next((value for key, value in item.attrib.items() if _local(key) == "id" and "}" in key), "")
            root = archive.xml(relations.get(link, ("", ""))[1])
            if root is not None and _local(root.tag) == "worksheet":
                tables.append(_read_sheet(root, item.get("name", ""), shared, dates, epoch))
                values = (value for row in tables[-1].rows.values() for value in row.values())
                size += sum(len(value) for value in values if isinstance(value, str))
                if size > MAX_TEXT:
                    raise XlsxError("The workbook holds far more text than an inventory needs, so it was refused.")
    return tables


def read(path: str | Path) -> list[Table]:
    """Every sheet with its values. Raises XlsxError when the file can't or shouldn't be read."""
    path = Path(path)
    try:
        if path.stat().st_size > MAX_FILE:
            raise XlsxError(f"The file is larger than {MAX_FILE // 1024 // 1024} MB.")
        with path.open("rb") as stream:
            if stream.read(8) == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                raise XlsxError("The file has a password or is an old .xls. Save it as .xlsx without a password.")
            with zipfile.ZipFile(stream) as archive:
                return _read(_Archive(archive))
    except OSError as error:
        raise XlsxError(f"The file can't be opened: {error.strerror or error}.") from error
    except zipfile.BadZipFile as error:
        raise XlsxError("This isn't an Excel workbook (.xlsx), or the file is damaged.") from error
    except (
        ElementTree.ParseError,
        zlib.error,
        EOFError,
        NotImplementedError,
        RuntimeError,
        ValueError,
        OverflowError,
        IndexError,
        LookupError,
    ) as error:
        raise XlsxError("The workbook is damaged and can't be read.") from error
