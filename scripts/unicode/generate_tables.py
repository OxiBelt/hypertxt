#!/usr/bin/env python3
"""Generate the Unicode tables of whitetext-security's PRECIS module.

The PRECIS framework (RFC 8264) and its username and password profiles
(RFC 8265) follow the current Unicode version. This script writes, in
`crates/whitetext-security/src/precis/unicode/`:

- `nfc.rs` and `nfc_data.rs`: normalisation form C;
- `property.rs`: the derived property of RFC 8264 §8 (categories §9) for
  both string classes;
- `context.rs`: the non-ASCII spaces of the OpaqueString profile (RFC 8265
  §4.2.2) and the data of the context rules (RFC 5892 Appendix A);
- `bidi.rs`: the Bidi_Class values the Bidi Rule reads (RFC 5893 §2);
- `mapping.rs`: the width mapping (RFC 8265 §3.3.1, the <wide> and
  <narrow> decompositions) and the Unicode toLowerCase() mapping (simple
  lowercase mappings and the unconditional ones of SpecialCasing.txt);
- `expected.rs` and `crates/whitetext-security/tests/fixtures/precis/
  normalization.txt`: test oracles. The form C expectations come from the
  Unicode conformance file `NormalizationTest.txt`, the profile ones from
  reference implementations over the generated data (whose form C passes
  the conformance file).

It is ported from the generator of browntls (OxiBelt/browntls,
`scripts/unicode/generate_tables.py`, Apache-2.0), without its Unicode 3.2
tables, which serve only SASLprep, and extended with the IdentifierClass,
the width and case mappings and the Bidi classes.

Usage: generate_tables.py [--cache DIR]

The Unicode Character Database files are fetched from the ICU release
below (the unicode.org server is not reachable from every build
environment) and checked against pinned SHA-256 digests.
"""

import argparse
import hashlib
import pathlib
import sys
import urllib.request

ICU_TAG = "release-79.1"
UNICODE_VERSION = "18.0.0"
ICU_BASE = (
    "https://raw.githubusercontent.com/unicode-org/icu/"
    + ICU_TAG
    + "/icu4c/source/data/unidata/"
)
SOURCES = {
    "UnicodeData.txt": "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950",
    "SpecialCasing.txt": "8538dea57c184f1ef3783885ea79677b10f6efa06423717157e63712f14d1ad2",
    "DerivedCoreProperties.txt": "5e65e031d1f986861fc1029c57e73067ead2cde62b3d25bbb4ec7ea6c8094be8",
    "DerivedNormalizationProps.txt": "a8520eb851d4eaeb7d5a97735b4b740c9af401dee4210303ee5d9f4946f902c2",
    "ppucd.txt": "65ae1bd5c81539dadc37db35d04cab353bb50ee5dcf1a9eb062597f4671f9625",
    "NormalizationTest.txt": "790fa1d646580b8e303a5d7184a54a477e59948f8ff993176f253c396635cfd9",
}

REPO = pathlib.Path(__file__).resolve().parents[2]
CRATE = REPO / "crates/whitetext-security"
OUT = CRATE / "src/precis/unicode"
FIXTURE = CRATE / "tests/fixtures/precis/normalization.txt"

MAX = 0x110000
SURROGATES = range(0xD800, 0xE000)
S_BASE, L_BASE, V_BASE, T_BASE = 0xAC00, 0x1100, 0x1161, 0x11A7
L_COUNT, V_COUNT, T_COUNT = 19, 21, 28
N_COUNT = V_COUNT * T_COUNT
S_COUNT = L_COUNT * N_COUNT


def check(condition, what):
    """Stop with an error unless `condition` holds.

    Unlike `assert`, the check stays when Python runs with `-O`.
    """
    if not condition:
        sys.exit(f"generate_tables.py: check failed: {what!r}")


def scalars():
    for cp in range(MAX):
        if cp not in SURROGATES:
            yield cp


# ------------------------------------------------------------------ sources


def fetch(cache):
    cache.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, digest in SOURCES.items():
        path = cache / name
        if not path.exists():
            with urllib.request.urlopen(ICU_BASE + name) as response:
                path.write_bytes(response.read())
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            sys.exit(f"{name}: SHA-256 {actual}, expected {digest}")
        paths[name] = path
    return paths


def data_lines(path):
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            yield [field.strip() for field in line.split(";")]


def code_range(text):
    if ".." in text:
        first, last = text.split("..")
        return range(int(first, 16), int(last, 16) + 1)
    return range(int(text, 16), int(text, 16) + 1)


def code_points(text):
    return [int(x, 16) for x in text.split()]


class Ucd:
    """The properties of the current Unicode version this script needs."""

    def __init__(self, paths):
        self.gc = ["Cn"] * MAX
        self.ccc = [0] * MAX
        self.bidi = [None] * MAX
        self.decomposition = {}
        self.simple_lower = {}
        first = None
        for fields in data_lines(paths["UnicodeData.txt"]):
            cp = int(fields[0], 16)
            name, gc = fields[1], fields[2]
            if name.endswith(", First>"):
                first = cp
                continue
            start = first if name.endswith(", Last>") else cp
            first = None
            for c in range(start, cp + 1):
                self.gc[c] = gc
                self.ccc[c] = int(fields[3])
                self.bidi[c] = fields[4]
            if fields[5]:
                self.decomposition[cp] = fields[5]
            if fields[13]:
                self.simple_lower[cp] = int(fields[13], 16)
        for name in ("DerivedCoreProperties.txt", "SpecialCasing.txt"):
            version = paths[name].read_text().splitlines()[0]
            if UNICODE_VERSION not in version:
                sys.exit(f"unexpected UCD version: {version}")
        self.special_lower = {}
        for fields in data_lines(paths["SpecialCasing.txt"]):
            # Code; Lower; Title; Upper; (Condition_List;) with the
            # trailing semicolon, so an empty fifth field when unconditional.
            if len(fields) > 5 and fields[4]:
                continue  # conditional or language-specific
            self.special_lower[int(fields[0], 16)] = code_points(fields[1])
        self.default_ignorable = self.binary(
            paths["DerivedCoreProperties.txt"], "Default_Ignorable_Code_Point"
        )
        self.composition_exclusion = self.binary(
            paths["DerivedNormalizationProps.txt"], "Full_Composition_Exclusion"
        )
        # ppucd.txt has no Hangul_Syllable_Type. The Grapheme_Cluster_Break
        # values L, V and T include its values L, V and T (UAX #29), but
        # since Unicode 16 GCB=V also covers Kirat Rai vowel signs, which
        # are not conjoining jamo. Hangul_Syllable_Type L, V and T is the
        # GCB value restricted to the Hangul Jamo blocks, checked against
        # the ranges of HangulSyllableType.txt.
        props = self.ppucd(
            paths["ppucd.txt"], ("jt", "sc", "GCB", "gc", "ccc", "bc", "lc", "slc")
        )
        self.joining_type, self.script, gcb, ppucd_gc, ppucd_ccc = props[:5]
        ppucd_bc, ppucd_lc, ppucd_slc = props[5:]
        self.hangul_type = [None] * len(gcb)
        for lo, hi in JAMO_BLOCKS:
            self.hangul_type[lo : hi + 1] = gcb[lo : hi + 1]
        jamo = {cp for cp, v in enumerate(self.hangul_type) if v in ("L", "V", "T")}
        if jamo != {cp for lo, hi in HANGUL_JAMO_LVT for cp in range(lo, hi + 1)}:
            sys.exit("Hangul_Syllable_Type L/V/T differs from the known ranges")
        # The two sources agree on the general category, the combining
        # class, the Bidi class of assigned code points and the full
        # lowercase mapping (toLowerCase).
        for cp in scalars():
            if ppucd_gc[cp] != self.gc[cp]:
                sys.exit(f"U+{cp:04X}: gc {self.gc[cp]} vs ppucd {ppucd_gc[cp]}")
            if int(ppucd_ccc[cp] or 0) != self.ccc[cp]:
                sys.exit(f"U+{cp:04X}: ccc {self.ccc[cp]} vs ppucd {ppucd_ccc[cp]}")
            if self.bidi[cp] is not None and ppucd_bc[cp] != self.bidi[cp]:
                sys.exit(f"U+{cp:04X}: bc {self.bidi[cp]} vs ppucd {ppucd_bc[cp]}")
            # ppucd.txt gives the full mapping (lc) only where it differs
            # from the simple one (slc).
            lc = ppucd_lc[cp]
            if lc in (None, "<code point>"):
                lc = ppucd_slc[cp]
            lc = [cp] if lc in (None, "<code point>") else code_points(lc)
            if lc != self.lower(cp):
                sys.exit(f"U+{cp:04X}: lc {self.lower(cp)} vs ppucd {lc}")
        # Unassigned code points take the default Bidi class that ppucd.txt
        # gives them (R or AL in right-to-left blocks).
        for cp in range(MAX):
            if self.bidi[cp] is None:
                self.bidi[cp] = ppucd_bc[cp] or "L"

    def lower(self, cp):
        """Lowercase_Mapping(cp) without the conditional mappings."""
        if cp in self.special_lower:
            return self.special_lower[cp]
        return [self.simple_lower.get(cp, cp)]

    @staticmethod
    def binary(path, name):
        out = set()
        for fields in data_lines(path):
            if len(fields) >= 2 and fields[1] == name:
                out.update(code_range(fields[0]))
        return out

    @staticmethod
    def ppucd(path, keys):
        """Resolves enumerated properties from ICU's preparsed UCD."""
        values = {key: [None] * MAX for key in keys}
        defaults = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            fields = line.split(";")
            if fields[0] not in ("defaults", "block", "cp", "unassigned"):
                continue
            span = code_range(fields[1])
            given = dict(field.partition("=")[::2] for field in fields[2:])
            if fields[0] == "defaults":
                defaults = given
            elif fields[0] == "unassigned":
                # An unassigned range takes the defaults, not its block's;
                # a property without a default has no value there.
                given = {**{key: None for key in values}, **defaults, **given}
            for key, value in given.items():
                if key in values:
                    column = values[key]
                    for cp in span:
                        column[cp] = value
        return [values[key] for key in keys]


# ------------------------------------------------------------ emit helpers

HEADER = """// @generated by scripts/unicode/generate_tables.py: do not edit.
//
// {what}
"""


def chunks(items, per_line):
    for i in range(0, len(items), per_line):
        yield items[i : i + per_line]


def emit_array(name, ty, items, per_line, doc):
    lines = [f"/// {line}".rstrip() for line in doc.split("\n")]
    lines.append("#[rustfmt::skip]")
    lines.append(f"pub(super) static {name}: &[{ty}] = &[")
    for chunk in chunks(items, per_line):
        lines.append("    " + " ".join(f"{item}," for item in chunk))
    lines.append("];")
    return "\n".join(lines) + "\n"


def ranges(predicate):
    """Sorted inclusive ranges of the scalars satisfying `predicate`."""
    out = []
    start = None
    for cp in range(MAX + 1):
        inside = cp < MAX and cp not in SURROGATES and predicate(cp)
        if cp in SURROGATES:
            continue
        if inside and start is None:
            start = cp
        elif not inside and start is not None:
            out.append((start, cp - 1))
            start = None
    return out


def valued_ranges(value_of):
    """Maximal runs of scalars with the same value other than None."""
    out = []
    current = None
    for cp in range(MAX + 1):
        if cp in SURROGATES:
            continue
        value = value_of(cp) if cp < MAX else None
        if current and value == current[2] and cp == current[1] + 1:
            current[1] = cp
            continue
        if current:
            out.append(tuple(current))
        current = [cp, cp, value] if value is not None else None
    return out


def runs(value_of):
    """The first code point of each run of equal values, with the value,
    over every code point (surrogates included): the value of a code point
    is that of the last run starting at or before it."""
    out = []
    for cp in range(MAX):
        value = value_of(cp)
        if not out or out[-1][1] != value:
            out.append((cp, value))
    return out


def hexes(values):
    return [f"0x{v:04X}" for v in values]


def range_items(rs):
    return [f"(0x{a:04X}, 0x{b:04X})" for a, b in rs]


def write(name, text):
    (OUT / name).write_text(text.rstrip("\n") + "\n")


def emit_normalization(what, decomposition, ccc, composition):
    """Decomposition: cp -> full decomposition; ccc: cp -> class (nonzero);
    composition: (a, b) -> composite."""
    index = []
    data = []
    for cp in sorted(decomposition):
        seq = decomposition[cp]
        check(len(seq) < 32, "len(seq) < 32")
        index.append(f"(0x{cp:04X}, {len(data) << 5 | len(seq)})")
        data.extend(seq)
    classes = valued_ranges(lambda cp: ccc.get(cp))
    pairs = sorted(composition.items())
    text = HEADER.format(what=what)
    text += "\n"
    text += emit_array(
        "DECOMPOSITION",
        "(u32, u32)",
        index,
        8,
        "Code points with a decomposition: the code point, then the\n"
        "offset of its full decomposition in `DECOMPOSITION_DATA`\n"
        "shifted left by five bits, ORed with its length. Hangul\n"
        "syllables are decomposed arithmetically instead.",
    )
    text += "\n"
    text += emit_array(
        "COMBINING_CLASS",
        "(u32, u32, u8)",
        [f"(0x{a:04X}, 0x{b:04X}, {v})" for a, b, v in classes],
        6,
        "Ranges of code points with a nonzero canonical combining class.",
    )
    text += "\n"
    text += emit_array(
        "COMPOSITION",
        "(u32, u32, u32)",
        [f"(0x{a:04X}, 0x{b:04X}, 0x{c:04X})" for (a, b), c in pairs],
        5,
        "Primary composites other than Hangul syllables, by the pair\n"
        "they compose from.",
    )
    data_text = HEADER.format(what=what) + "\n" + emit_array(
        "DECOMPOSITION_DATA", "u32", hexes(data), 14, "The full decompositions."
    )
    return text, data_text


# ------------------------------------------------------------ normalisation


def full_canonical(ucd, cp, memo):
    if cp in memo:
        return memo[cp]
    if S_BASE <= cp < S_BASE + S_COUNT:
        index = cp - S_BASE
        out = [L_BASE + index // N_COUNT, V_BASE + index % N_COUNT // T_COUNT]
        if index % T_COUNT:
            out.append(T_BASE + index % T_COUNT)
        memo[cp] = out
        return out
    text = ucd.decomposition.get(cp)
    if not text or text.startswith("<"):
        memo[cp] = [cp]
        return memo[cp]
    out = []
    for part in text.split():
        out.extend(full_canonical(ucd, int(part, 16), memo))
    memo[cp] = out
    return out


def nfc_tables(ucd):
    memo = {}
    decomposition = {}
    composition = {}
    for cp in scalars():
        if S_BASE <= cp < S_BASE + S_COUNT:
            continue
        full = full_canonical(ucd, cp, memo)
        if full != [cp]:
            decomposition[cp] = full
        text = ucd.decomposition.get(cp)
        if text and not text.startswith("<"):
            parts = [int(x, 16) for x in text.split()]
            if len(parts) == 2 and cp not in ucd.composition_exclusion:
                composition[tuple(parts)] = cp
    ccc = {cp: ucd.ccc[cp] for cp in scalars() if ucd.ccc[cp]}
    return decomposition, ccc, composition


class Nfc:
    """A reference normaliser over the generated tables, for the profile
    oracles (checked against NormalizationTest.txt)."""

    def __init__(self, decomposition, ccc, composition):
        self.decomposition = decomposition
        self.ccc = ccc
        self.composition = composition

    def __call__(self, s):
        out = []
        for c in s:
            cp = ord(c)
            if S_BASE <= cp < S_BASE + S_COUNT:
                index = cp - S_BASE
                out.append(L_BASE + index // N_COUNT)
                out.append(V_BASE + index % N_COUNT // T_COUNT)
                if index % T_COUNT:
                    out.append(T_BASE + index % T_COUNT)
            else:
                out.extend(self.decomposition.get(cp, [cp]))
        # Canonical ordering.
        i = 0
        while i < len(out):
            j = i
            while j < len(out) and self.ccc.get(out[j], 0):
                j += 1
            if j > i:
                out[i:j] = sorted(out[i:j], key=lambda x: self.ccc[x])
                i = j
            else:
                i += 1
        # Composition.
        result = []
        starter = None
        last = None
        for cp in out:
            cc = self.ccc.get(cp, 0)
            if starter is not None and (last is None or (last != 0 and last < cc)):
                composite = self.compose(result[starter], cp)
                if composite is not None:
                    result[starter] = composite
                    continue
            if cc == 0:
                starter = len(result)
                last = None
            else:
                last = cc
            result.append(cp)
        return "".join(chr(c) for c in result)

    def compose(self, a, b):
        if L_BASE <= a < L_BASE + L_COUNT and V_BASE <= b < V_BASE + V_COUNT:
            return S_BASE + ((a - L_BASE) * V_COUNT + b - V_BASE) * T_COUNT
        if (
            S_BASE <= a < S_BASE + S_COUNT
            and (a - S_BASE) % T_COUNT == 0
            and T_BASE < b < T_BASE + T_COUNT
        ):
            return a + b - T_BASE
        return self.composition.get((a, b))


# ------------------------------------------------------- derived property

# RFC 5892 §2.6 exceptions, as RFC 8264 §9.6 takes them.
EXCEPTIONS = {
    0x00DF: "PVALID", 0x03C2: "PVALID", 0x06FD: "PVALID", 0x06FE: "PVALID",
    0x0F0B: "PVALID", 0x3007: "PVALID",
    0x00B7: "CONTEXTO", 0x0375: "CONTEXTO", 0x05F3: "CONTEXTO",
    0x05F4: "CONTEXTO", 0x30FB: "CONTEXTO",
    0x0640: "DISALLOWED", 0x07FA: "DISALLOWED", 0x302E: "DISALLOWED",
    0x302F: "DISALLOWED", 0x3031: "DISALLOWED", 0x3032: "DISALLOWED",
    0x3033: "DISALLOWED", 0x3034: "DISALLOWED", 0x3035: "DISALLOWED",
    0x303B: "DISALLOWED",
}
for _cp in list(range(0x0660, 0x066A)) + list(range(0x06F0, 0x06FA)):
    EXCEPTIONS[_cp] = "CONTEXTO"

NONCHARACTER = set(range(0xFDD0, 0xFDF0)) | {
    plane << 16 | low for plane in range(17) for low in (0xFFFE, 0xFFFF)
}
JOIN_CONTROL = {0x200C, 0x200D}

# The Hangul Jamo, Hangul Jamo Extended-A and Hangul Jamo Extended-B blocks.
JAMO_BLOCKS = ((0x1100, 0x11FF), (0xA960, 0xA97F), (0xD7B0, 0xD7FF))
# HangulSyllableType.txt (unchanged since Unicode 5.2): L, V and T.
HANGUL_JAMO_LVT = (
    (0x1100, 0x115F),
    (0xA960, 0xA97C),
    (0x1160, 0x11A7),
    (0xD7B0, 0xD7C6),
    (0x11A8, 0x11FF),
    (0xD7CB, 0xD7FB),
)


def derived_property(ucd, cp, has_compat):
    """The derived property of RFC 8264 §8, in the order given there:
    FREE_PVAL stands for "ID_DIS or FREE_PVAL" (§8); BackwardCompatible
    (§9.7) is empty."""
    if cp in EXCEPTIONS:
        return EXCEPTIONS[cp]
    gc = ucd.gc[cp]
    if gc == "Cn" and cp not in NONCHARACTER:
        return "UNASSIGNED"
    if 0x21 <= cp <= 0x7E:
        return "PVALID"
    if cp in JOIN_CONTROL:
        return "CONTEXTJ"
    if ucd.hangul_type[cp] in ("L", "V", "T"):
        return "DISALLOWED"
    if cp in ucd.default_ignorable or cp in NONCHARACTER:
        return "DISALLOWED"
    if gc == "Cc":
        return "DISALLOWED"
    if has_compat(cp):
        return "FREE_PVAL"
    if gc in ("Ll", "Lu", "Lo", "Nd", "Lm", "Mn", "Mc"):
        return "PVALID"
    if gc in ("Lt", "Nl", "No", "Me"):
        return "FREE_PVAL"
    if gc in ("Zs", "Sm", "Sc", "Sk", "So", "Pc", "Pd", "Ps", "Pe", "Pi", "Pf", "Po"):
        return "FREE_PVAL"
    return "DISALLOWED"


def has_compat_fn(ucd, nfc_tables_):
    """HasCompat (RFC 8264 §9.17): NFKC(cp) != cp. A code point whose
    canonical decomposition differs is not HasCompat by itself, but its
    compatibility decomposition (recursive) differs if any compatibility
    mapping is involved; NFKC(cp) != cp also holds for canonical
    singletons, which never recompose."""
    memo = {}

    def full_compat(cp):
        if cp in memo:
            return memo[cp]
        if S_BASE <= cp < S_BASE + S_COUNT:
            memo[cp] = full_canonical(ucd, cp, {})
            return memo[cp]
        text = ucd.decomposition.get(cp)
        if not text:
            memo[cp] = [cp]
            return memo[cp]
        parts = text.split()
        if parts[0].startswith("<"):
            parts = parts[1:]
        out = []
        for part in parts:
            out.extend(full_compat(int(part, 16)))
        memo[cp] = out
        return out

    decomposition, ccc, composition = nfc_tables_
    compat = dict(decomposition)
    for cp in scalars():
        full = full_compat(cp)
        if full != [cp] and not (S_BASE <= cp < S_BASE + S_COUNT):
            compat[cp] = full
    nfkc = Nfc(compat, ccc, composition)
    return lambda cp: nfkc(chr(cp)) != chr(cp)


PROPERTIES = {
    "PVALID": "Pvalid",
    "FREE_PVAL": "FreePval",
    "CONTEXTJ": "ContextJ",
    "CONTEXTO": "ContextO",
    "DISALLOWED": "Disallowed",
    "UNASSIGNED": "Unassigned",
}
SCRIPTS = {"Grek": "GREEK", "Hebr": "HEBREW", "Hira": "HIRAGANA", "Kana": "KATAKANA", "Hani": "HAN"}
# The Bidi classes the Bidi Rule names (RFC 5893 §2); the others are Other.
BIDI_CLASSES = {
    "L": "L", "R": "R", "AL": "Al", "AN": "An", "EN": "En", "ES": "Es",
    "CS": "Cs", "ET": "Et", "ON": "On", "BN": "Bn", "NSM": "Nsm",
}
SOURCE = f"Unicode {UNICODE_VERSION} (ICU {ICU_TAG})"


def write_tables(ucd):
    tables = nfc_tables(ucd)
    text, data = emit_normalization(
        f"Normalisation form C of {SOURCE}, from\n// UnicodeData.txt and"
        " DerivedNormalizationProps.txt (RFC 8264 §5.2.4).",
        *tables,
    )
    write("nfc.rs", text)
    write("nfc_data.rs", data)

    has_compat = has_compat_fn(ucd, tables)
    properties = [derived_property(ucd, cp, has_compat) for cp in range(MAX)]
    text = HEADER.format(
        what=f"The derived property of PRECIS (RFC 8264 §8, §9),\n// {SOURCE}."
    )
    text += "\nuse super::Property;\n\n"
    text += emit_array(
        "PROPERTIES",
        "(u32, Property)",
        [
            f"(0x{cp:04X}, Property::{PROPERTIES[v]})"
            for cp, v in runs(lambda cp: properties[cp])
        ],
        4,
        "The derived property by runs: the first code point of each run\n"
        "and its value, which `FreePval` gives for \"ID_DIS or FREE_PVAL\".",
    )
    write("property.rs", text)

    spaces = ranges(lambda cp: ucd.gc[cp] == "Zs" and cp != 0x20)
    joining = valued_ranges(
        lambda cp: {"L": "L", "D": "D", "R": "R", "T": "T"}.get(ucd.joining_type[cp])
    )
    scripts = valued_ranges(lambda cp: SCRIPTS.get(ucd.script[cp]))
    text = HEADER.format(
        what="The non-ASCII spaces of the OpaqueString profile (RFC 8265"
        " §4.2.2) and the\n// data of the context rules (RFC 5892 Appendix"
        f" A),\n// {SOURCE}."
    )
    text += "\nuse super::{JoiningType, Script};\n\n"
    text += emit_array(
        "NON_ASCII_SPACES",
        "(u32, u32)",
        range_items(spaces),
        6,
        "General category Zs, other than U+0020 (RFC 8265 §4.2.2).",
    )
    text += "\n"
    text += emit_array(
        "JOINING_TYPES",
        "(u32, u32, JoiningType)",
        [f"(0x{a:04X}, 0x{b:04X}, JoiningType::{v})" for a, b, v in joining],
        3,
        "Joining types L, D, R and T (RFC 5892 Appendix A.1).",
    )
    text += "\n"
    text += emit_array(
        "SCRIPTS",
        "(u32, u32, Script)",
        [f"(0x{a:04X}, 0x{b:04X}, Script::{v.capitalize()})" for a, b, v in scripts],
        3,
        "The scripts the context rules name (RFC 5892 Appendix A.4 to A.7).",
    )
    write("context.rs", text)

    text = HEADER.format(what=f"The Bidi classes of the Bidi Rule (RFC 5893 §2),\n// {SOURCE}.")
    text += "\nuse super::BidiClass;\n\n"
    text += emit_array(
        "BIDI_CLASSES",
        "(u32, BidiClass)",
        [
            f"(0x{cp:04X}, BidiClass::{v})"
            for cp, v in runs(lambda cp: BIDI_CLASSES.get(ucd.bidi[cp], "Other"))
        ],
        6,
        "Bidi_Class by runs: the first code point of each run and its\n"
        "value; unassigned code points have their default Bidi class.",
    )
    write("bidi.rs", text)

    width = {}
    for cp, text in ucd.decomposition.items():
        if text.startswith(("<wide>", "<narrow>")):
            parts = text.split()[1:]
            check(len(parts) == 1, hex(cp))
            width[cp] = int(parts[0], 16)
    lower = {}
    lower_full = {}
    for cp in scalars():
        mapped = ucd.lower(cp)
        if len(mapped) > 1:
            lower_full[cp] = mapped
        elif mapped != [cp]:
            lower[cp] = mapped[0]
    full_data = []
    full_index = []
    for cp, seq in sorted(lower_full.items()):
        check(len(seq) < 32, "len(seq) < 32")
        full_index.append(f"(0x{cp:04X}, {len(full_data) << 5 | len(seq)})")
        full_data.extend(seq)
    text = HEADER.format(
        what="The width mapping (RFC 8265 §3.3.1) and the toLowerCase()"
        f" mapping (RFC\n// 8265 §3.3.1, RFC 8264 §5.2.3), {SOURCE}."
    )
    text += "\n"
    text += emit_array(
        "WIDTH",
        "(u32, u32)",
        [f"(0x{a:04X}, 0x{b:04X})" for a, b in sorted(width.items())],
        8,
        "Code points with a <wide> or <narrow> decomposition mapping (UAX\n"
        "#11), with that mapping.",
    )
    text += "\n"
    text += emit_array(
        "LOWERCASE",
        "(u32, u32)",
        [f"(0x{a:04X}, 0x{b:04X})" for a, b in sorted(lower.items())],
        8,
        "Code points whose lowercase mapping is one other code point: the\n"
        "simple lowercase mapping of UnicodeData.txt, or an unconditional\n"
        "mapping of SpecialCasing.txt.",
    )
    text += "\n"
    text += emit_array(
        "LOWERCASE_FULL",
        "(u32, u32)",
        full_index,
        8,
        "Code points whose lowercase mapping (unconditional, in\n"
        "SpecialCasing.txt) has several code points: the code point, then\n"
        "the offset of the mapping in `LOWERCASE_FULL_DATA` shifted left\n"
        "by five bits, ORed with its length.",
    )
    text += "\n"
    text += emit_array(
        "LOWERCASE_FULL_DATA", "u32", hexes(full_data), 14, "The multi-code-point lowercase mappings."
    )
    write("mapping.rs", text)
    return tables, properties, width


# ------------------------------------------------------------- the oracles


class Reference:
    """The RFC 8265 profiles over the generated data, written from the RFC
    text independently of the Rust code."""

    def __init__(self, ucd, nfc, properties, width):
        self.ucd = ucd
        self.nfc = nfc
        self.properties = properties
        self.width = width

    def property(self, c, identifier):
        value = self.properties[ord(c)]
        if value == "FREE_PVAL" and identifier:
            return "ID_DIS"
        return value

    def prepare(self, s, profile):
        if profile != "opaque":
            s = "".join(chr(self.width.get(ord(c), ord(c))) for c in s)
        identifier = profile != "opaque"
        for c in s:
            if self.property(c, identifier) in ("UNASSIGNED", "DISALLOWED", "ID_DIS"):
                return None
        return s

    def enforce_once(self, s, profile):
        s = self.prepare(s, profile)
        if s is None:
            return None
        if profile == "opaque":
            s = "".join(
                " " if self.ucd.gc[ord(c)] == "Zs" else c for c in s
            )
        if profile == "mapped":
            s = "".join(
                "".join(chr(x) for x in self.ucd.lower(ord(c))) for c in s
            )
        s = self.nfc(s)
        if profile != "opaque" and not self.bidi_rule(s):
            return None
        identifier = profile != "opaque"
        for i, c in enumerate(s):
            value = self.property(c, identifier)
            if value in ("UNASSIGNED", "DISALLOWED", "ID_DIS"):
                return None
            if value == "CONTEXTJ" and not self.contextj(s, i):
                return None
            if value == "CONTEXTO" and not self.contexto(s, i):
                return None
        if not s:
            return None
        return s

    def enforce(self, s, profile):
        """RFC 8264 §7: reapplied until stable, at most three more times."""
        s = self.enforce_once(s, profile)
        for _ in range(3):
            if s is None:
                return None
            again = self.enforce_once(s, profile)
            if again == s:
                return s
            s = again
        return None

    def bidi_rule(self, s):
        classes = [self.ucd.bidi[ord(c)] for c in s]
        if not any(b in ("R", "AL", "AN") for b in classes):
            return True
        if classes[0] in ("R", "AL"):
            allowed = ("R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM")
            ends = ("R", "AL", "EN", "AN")
            if "EN" in classes and "AN" in classes:
                return False
        elif classes[0] == "L":
            allowed = ("L", "EN", "ES", "CS", "ET", "ON", "BN", "NSM")
            ends = ("L", "EN")
        else:
            return False
        if any(b not in allowed for b in classes):
            return False
        end = len(classes) - 1
        while end > 0 and classes[end] == "NSM":
            end -= 1
        return classes[end] in ends

    def contextj(self, s, i):
        ucd = self.ucd
        if i > 0 and ucd.ccc[ord(s[i - 1])] == 9:
            return True
        if ord(s[i]) != 0x200C:
            return False
        j = i - 1
        while j >= 0 and ucd.joining_type[ord(s[j])] == "T":
            j -= 1
        if j < 0 or ucd.joining_type[ord(s[j])] not in ("L", "D"):
            return False
        k = i + 1
        while k < len(s) and ucd.joining_type[ord(s[k])] == "T":
            k += 1
        return k < len(s) and ucd.joining_type[ord(s[k])] in ("R", "D")

    def contexto(self, s, i):
        ucd = self.ucd
        cp = ord(s[i])
        if cp == 0x00B7:
            return 0 < i < len(s) - 1 and s[i - 1] == "l" and s[i + 1] == "l"
        if cp == 0x0375:
            return i + 1 < len(s) and ucd.script[ord(s[i + 1])] == "Grek"
        if cp in (0x05F3, 0x05F4):
            return i > 0 and ucd.script[ord(s[i - 1])] == "Hebr"
        if cp == 0x30FB:
            return any(ucd.script[ord(c)] in ("Hira", "Kana", "Hani") for c in s)
        if 0x0660 <= cp <= 0x0669:
            return not any(0x06F0 <= ord(c) <= 0x06F9 for c in s)
        if 0x06F0 <= cp <= 0x06F9:
            return not any(0x0660 <= ord(c) <= 0x0669 for c in s)
        return False


def digest(results):
    """SHA-256 over each input's code points (UTF-8) and its result: 0xFF
    for an error, else its length (u32, big-endian) and UTF-8 bytes."""
    h = hashlib.sha256()
    for source, result in results:
        h.update(source.encode("utf-8"))
        if result is None:
            h.update(b"\xff")
        else:
            data = result.encode("utf-8")
            h.update(len(data).to_bytes(4, "big"))
            h.update(data)
    return h.hexdigest()


def normalization_test(path):
    """Parts 0 and 2 to 5 (sequences) and the code points of Part 1, with
    their NFC (column 2)."""
    part = None
    sequences = []
    single = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.startswith("@Part"):
            part = int(raw[5])
            continue
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        columns = [
            "".join(chr(int(x, 16)) for x in col.split()) for col in line.split(";")[:5]
        ]
        if part == 1:
            single[ord(columns[0])] = columns[1]
        else:
            sequences.append((columns[0], columns[1]))
    return sequences, single


def write_oracles(paths, ucd, nfc_tables_, properties, width):
    sequences, single = normalization_test(paths["NormalizationTest.txt"])
    nfc = Nfc(*nfc_tables_)
    # The reference normaliser agrees with the conformance file.
    for source, expected in sequences:
        check(nfc(source) == expected, source)
    for cp in scalars():
        check(nfc(chr(cp)) == single.get(cp, chr(cp)), hex(cp))

    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Normalisation test sequences: Parts 0 and 2 to 5 of the Unicode"
        f" {UNICODE_VERSION}",
        f"# NormalizationTest.txt (ICU {ICU_TAG}). Columns: source; NFC.",
        "# @generated by scripts/unicode/generate_tables.py: do not edit.",
    ]
    for source, expected in sequences:
        lines.append(
            ";".join(" ".join(f"{ord(c):04X}" for c in col) for col in (source, expected))
        )
    FIXTURE.write_text("\n".join(lines) + "\n")

    reference = Reference(ucd, nfc, properties, width)
    every = [chr(cp) for cp in scalars()]
    oracles = [
        ("NFC_ALL", digest((c, single.get(ord(c), c)) for c in every),
         "NFC of every scalar value, from NormalizationTest.txt."),
    ]
    for name, profile in (
        ("USERNAME_CASE_MAPPED_ALL", "mapped"),
        ("USERNAME_CASE_PRESERVED_ALL", "preserved"),
        ("OPAQUE_STRING_ALL", "opaque"),
    ):
        title = name.removesuffix("_ALL").title().replace("_", "")
        oracles.append(
            (name, digest((c, reference.enforce(c, profile)) for c in every),
             f"{title} enforcement of every scalar value.")
        )

    text = HEADER.format(what="Digests of the test oracles; see the generator.")
    text += "\n"
    for name, value, doc in oracles:
        # As rustfmt lays it out (max_width 100).
        line = f'pub(crate) const {name}: &str = "{value}";'
        if len(line) > 100:
            line = f'pub(crate) const {name}: &str =\n    "{value}";'
        text += f"/// {doc}\n{line}\n"
    write("expected.rs", text)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--cache", default="/tmp/whitetext-ucd")
    args = parser.parse_args()
    paths = fetch(pathlib.Path(args.cache))
    ucd = Ucd(paths)
    OUT.mkdir(parents=True, exist_ok=True)
    nfc_tables_, properties, width = write_tables(ucd)
    write_oracles(paths, ucd, nfc_tables_, properties, width)


if __name__ == "__main__":
    main()
