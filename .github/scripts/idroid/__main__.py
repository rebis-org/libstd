#!/usr/bin/env python3
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess  # ruff: ignore[suspicious-subprocess-import]
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from functools import reduce
from itertools import repeat
from operator import attrgetter
from pathlib import Path, PurePosixPath
from typing import Final, Never, NotRequired, Protocol, Self, TypedDict, cast

FORMULAS: Final[tuple[str, ...]] = (
    "cmake",
    "make",
    "autoconf",
    "automake",
    "libtool",
    "gettext",
    "bison",
    "pkgconf",
    "perl",
    "boost",
    "fmt",
    "utf8cpp",
    "nlohmann-json",
    "libarchive",
    "xxhash",
    "zstd",
    "lz4",
    "lzo",
    "xz",
    "brotli",
    "openssl@3",
    "llvm",
)

TAG_PREFERENCE: Final[tuple[str, ...]] = (
    "arm64_golden_gate",
    "arm64_tahoe",
    "arm64_sequoia",
    "arm64_sonoma",
    "all",
)


@dataclass(frozen=True, slots=True)
class Placeholder:
    token: bytes
    text: bytes
    macho: bytes
    alias: tuple[str, str] | None = None


PLACEHOLDERS: Final[tuple[Placeholder, ...]] = (
    Placeholder(b"@@HOMEBREW_PREFIX@@", b"/opt/homebrew", b"/opt/homebrew"),
    Placeholder(
        b"@@HOMEBREW_CELLAR@@",
        b"/opt/homebrew/Cellar",
        b"/opt/homebrew/C",
        ("C", "Cellar"),
    ),
    Placeholder(
        b"@@HOMEBREW_REPOSITORY@@",
        b"/opt/homebrew",
        b"/opt/homebrew",
    ),
    Placeholder(
        b"@@HOMEBREW_PERL@@",
        b"/opt/homebrew/opt/perl/bin/perl",
        b"/opt/homebrew/p",
        ("p", "opt/perl"),
    ),
    Placeholder(
        b"@@HOMEBREW_JAVA@@",
        b"/opt/homebrew/opt/openjdk/bin/java",
        b"/opt/homebrew/j",
        ("j", "opt/openjdk"),
    ),
)

TEXT_REPLACEMENTS: Final[tuple[tuple[bytes, bytes], ...]] = tuple(
    (placeholder.token, placeholder.text) for placeholder in PLACEHOLDERS
)
MACHO_REPLACEMENTS: Final[tuple[tuple[bytes, bytes], ...]] = tuple(
    (placeholder.token, placeholder.macho) for placeholder in PLACEHOLDERS
)

MACHO_MAGICS: Final[frozenset[bytes]] = frozenset({
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
})
PATCHABLE_MAGICS: Final[frozenset[bytes]] = frozenset({
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
})
LOAD_STRING_COMMANDS: Final[frozenset[int]] = frozenset({
    0x0C,
    0x0D,
    0x0E,
    0x20,
    0x27,
    0x80000018,
    0x8000001C,
    0x8000001F,
    0x80000023,
})
BINARY_SUFFIXES: Final[frozenset[str]] = frozenset({".dylib", ".a", ".o", ".so"})
LINKED_DIRECTORIES: Final[tuple[str, ...]] = (
    "bin",
    "sbin",
    "lib",
    "include",
    "share",
    "etc",
)
GUEST_DIRS: Final[tuple[str, ...]] = (
    "opt",
    "usr/local/bin",
    "work/zig-global-cache",
    "private/tmp",
)
CLANG_SHIMS: Final[tuple[tuple[str, str], ...]] = (
    ("cc", "clang"),
    ("c++", "clang++"),
    ("gcc", "clang"),
    ("g++", "clang++"),
)

HOMEBREW_REL: Final = "opt/homebrew"
RCODESIGN_REL: Final = "opt/idroid-bin/rcodesign"
READY_MARKER: Final = ".idroid-ready"
XCODE_BIN: Final = "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin"

PLACEHOLDER_RE: Final = re.compile(rb"@@HOMEBREW_[A-Z0-9_]+@@")
GHCR_RE: Final = re.compile(r"^https://ghcr\.io/v2/(.+)/blobs/")
INVALID_NAME_RE: Final = re.compile(r"[^A-Za-z0-9._-]")

WORKERS: Final = 4
OPEN_ATTEMPTS: Final = 4
REQUEST_TIMEOUT: Final = 120
SHA_BLOCK_SIZE: Final = 1 << 20
BINARY_SNIFF_BYTES: Final = 8192
MIN_MAGIC_LEN: Final = 4
COMMAND_HEADER_SIZE: Final = 8
MIN_STRING_OFFSET: Final = 12
NCMDS_OFFSET: Final = 16
SIZEOFCMDS_OFFSET: Final = 20
STRING_OFFSET_FIELD: Final = 8
MACHO_64_MAGIC: Final = 0xFEEDFACF
MACHO_32_MAGIC: Final = 0xFEEDFACE
FAT_MAGIC: Final = 0xCAFEBABE
MACHO_HEADER_SIZES: Final[dict[int, int]] = {
    MACHO_64_MAGIC: 32,
    MACHO_32_MAGIC: 28,
}
FAT_COUNT_OFFSET: Final = 4
FAT_HEADER_BYTES: Final = 8
FAT_ARCH_BYTES: Final = 20
FAT_OFFSET_FIELD: Final = 8
ARCHIVE_MAGIC: Final = b"!<arch>\n"
PLACEHOLDER_PREFIX: Final = b"@@HOMEBREW_"
EXECUTABLE_MODE: Final = 0o755
STATUS_OK: Final = 0
STATUS_FAILURE: Final = 1

UINT32_LE: Final = struct.Struct("<I")
UINT32_BE: Final = struct.Struct(">I")
UINT32_PAIR_LE: Final = struct.Struct("<II")
UINT32_PAIR_BE: Final = struct.Struct(">II")


class RawBottleFile(TypedDict):
    url: str
    sha256: str


class RawBottleStable(TypedDict):
    files: dict[str, RawBottleFile]


class RawBottle(TypedDict):
    stable: RawBottleStable


class RawFormula(TypedDict):
    name: str
    bottle: RawBottle
    dependencies: NotRequired[list[str]]
    keg_only: NotRequired[bool]


@dataclass(frozen=True, slots=True)
class BottleFile:
    url: str
    sha256: str


@dataclass(frozen=True, slots=True)
class FormulaRecord:
    name: str
    dependencies: tuple[str, ...]
    keg_only: bool
    bottles: tuple[tuple[str, BottleFile], ...]


@dataclass(frozen=True, slots=True)
class BottleSource:
    name: str
    tag: str
    url: str
    sha256: str
    keg_only: bool


@dataclass(frozen=True, slots=True)
class Tool:
    name: str
    url: str
    sha256: str
    destination: str
    member: str | None


@dataclass(frozen=True, slots=True)
class Relocated:
    payload: bytes
    sign: bool


TOOLS: Final[tuple[Tool, ...]] = (
    Tool(
        name="zig",
        url="https://ziglang.org/download/0.17.1/zig-aarch64-macos-0.17.1.tar.xz",
        sha256="75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d",
        destination="opt/zig",
        member=None,
    ),
    Tool(
        name="rcodesign",
        url=(
            "https://github.com/indygreg/apple-platform-rs/releases/download/"
            "apple-codesign/0.29.0/apple-codesign-0.29.0-aarch64-unknown-linux-musl.tar.gz"
        ),
        sha256="4af92c87ddf52f5f2d1258a3b4e56c7dcb8f1b2468df744976c5f139e031961f",
        destination=RCODESIGN_REL,
        member="rcodesign",
    ),
)


class Response(Protocol):
    def __enter__(self) -> Self: ...

    def __exit__(
        self,
        exc_type: object,
        exc_value: object,
        traceback: object,
    ) -> None: ...

    def read(self, amount: int = ..., /) -> bytes: ...


class ProvisionError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)


def fail(message: str) -> Never:
    raise ProvisionError(message)


def log(message: str) -> None:
    sys.stdout.write(f"{message}\n")
    sys.stdout.flush()


def request(url: str, headers: dict[str, str]) -> urllib.request.Request:
    return urllib.request.Request(url, headers=headers)  # ruff: ignore[suspicious-url-open-usage]


def open_url(url: str, headers: dict[str, str] | None) -> Response:
    response = urllib.request.urlopen(  # ruff: ignore[suspicious-url-open-usage]
        request(url, headers or {}), timeout=REQUEST_TIMEOUT
    )
    return cast("Response", response)


def open_urls(url: str, headers: dict[str, str] | None = None) -> Response:
    for _ in range(OPEN_ATTEMPTS - 1):
        try:
            return open_url(url, headers)
        except OSError:
            continue
    return open_url(url, headers)


def ghcr_headers(url: str) -> dict[str, str]:
    if (match := GHCR_RE.match(url)) is None:
        return {}
    repository = match.group(1)
    token_url = (
        f"https://ghcr.io/token?service=ghcr.io&scope=repository:{repository}:pull"
    )
    with open_urls(token_url) as response:
        body = cast("dict[str, str]", json.load(response))
    return {"Authorization": f"Bearer {body['token']}"}


def fetch_archive(url: str, sha256: str, destination: Path) -> None:
    digest = hashlib.sha256()
    with open_urls(url, ghcr_headers(url)) as response, destination.open("wb") as output:
        while chunk := response.read(SHA_BLOCK_SIZE):
            output.write(chunk)
            digest.update(chunk)
    if digest.hexdigest() != sha256:
        fail(f"checksum mismatch for {url}")


def parse_formula(raw: RawFormula) -> FormulaRecord:
    files = raw["bottle"]["stable"]["files"]
    return FormulaRecord(
        name=raw["name"],
        dependencies=tuple(raw.get("dependencies", ())),
        keg_only=bool(raw.get("keg_only")),
        bottles=tuple(
            (tag, BottleFile(url=entry["url"], sha256=entry["sha256"]))
            for tag, entry in files.items()
        ),
    )


def fetch_formula(name: str) -> FormulaRecord:
    quoted = urllib.parse.quote(name, safe="")
    url = f"https://formulae.brew.sh/api/formula/{quoted}.json"
    with open_urls(url) as response:
        return parse_formula(cast("RawFormula", json.load(response)))


def resolve_formulas(seeds: tuple[str, ...]) -> tuple[FormulaRecord, ...]:
    seen: dict[str, FormulaRecord] = {}
    pending = deque(seeds)
    while pending:
        name = pending.popleft()
        if name in seen:
            continue
        record = fetch_formula(name)
        seen[name] = record
        pending.extend(
            dependency for dependency in record.dependencies if dependency not in seen
        )
    return tuple(seen.values())


def bottle_source(record: FormulaRecord) -> BottleSource:
    bottles = dict(record.bottles)
    for tag in TAG_PREFERENCE:
        if (entry := bottles.get(tag)) is not None:
            return BottleSource(
                name=record.name,
                tag=tag,
                url=entry.url,
                sha256=entry.sha256,
                keg_only=record.keg_only,
            )
    fail(f"no bottle for {record.name}: {sorted(bottles)}")


def plan_bottles(records: tuple[FormulaRecord, ...]) -> tuple[BottleSource, ...]:
    return tuple(map(bottle_source, sorted(records, key=attrgetter("name"))))


def replace_placeholders(
    payload: bytes,
    replacements: tuple[tuple[bytes, bytes], ...],
) -> bytes:
    return reduce(
        lambda current, replacement: current.replace(*replacement),
        replacements,
        payload,
    )


def is_binary(data: bytes, suffix: str) -> bool:
    return (
        data[:MIN_MAGIC_LEN] in MACHO_MAGICS
        or data.startswith(ARCHIVE_MAGIC)
        or suffix in BINARY_SUFFIXES
        or b"\x00" in data[:BINARY_SNIFF_BYTES]
    )


def patch_command_string(data: bytearray, offset: int, size: int) -> bool:
    string_offset = UINT32_LE.unpack_from(data, offset + STRING_OFFSET_FIELD)[0]
    if string_offset < MIN_STRING_OFFSET or string_offset >= size:
        fail("invalid Mach-O string command")
    start = offset + string_offset
    stop = start
    while stop < offset + size and data[stop] != 0:
        stop += 1
    raw = bytes(data[start:stop])
    if PLACEHOLDER_PREFIX not in raw:
        return False
    updated = replace_placeholders(raw, MACHO_REPLACEMENTS)
    if remaining := PLACEHOLDER_RE.findall(updated):
        fail(f"unresolved Mach-O placeholders {sorted(set(remaining))}")
    available = offset + size - start
    if len(updated) + 1 > available:
        fail(f"relocated Mach-O path does not fit its load command: {raw!r}")
    data[start : start + available] = updated + b"\x00" * (available - len(updated))
    return True


def patch_macho_slice(data: bytearray, base: int, end_limit: int) -> int:
    magic = UINT32_LE.unpack_from(data, base)[0]
    header_size = MACHO_HEADER_SIZES.get(magic)
    if header_size is None:
        return 0
    command_count = UINT32_LE.unpack_from(data, base + NCMDS_OFFSET)[0]
    command_size = UINT32_LE.unpack_from(data, base + SIZEOFCMDS_OFFSET)[0]
    limit = base + header_size + command_size
    if limit > end_limit:
        fail("Mach-O load commands exceed slice")
    offset = base + header_size
    patched = 0
    for _ in range(command_count):
        cmd, size = UINT32_PAIR_LE.unpack_from(data, offset)
        if size < COMMAND_HEADER_SIZE or offset + size > limit:
            fail("invalid Mach-O load command")
        if cmd in LOAD_STRING_COMMANDS and patch_command_string(data, offset, size):
            patched += 1
        offset += size
    if offset != limit:
        fail("Mach-O load command size mismatch")
    return patched


def patch_macho(data: bytearray) -> int:
    if len(data) < MIN_MAGIC_LEN:
        return 0
    magic = UINT32_LE.unpack_from(data, 0)[0]
    if magic in MACHO_HEADER_SIZES:
        return patch_macho_slice(data, 0, len(data))
    if UINT32_BE.unpack_from(data, 0)[0] != FAT_MAGIC:
        return 0
    count = UINT32_BE.unpack_from(data, FAT_COUNT_OFFSET)[0]
    total = 0
    for index in range(count):
        entry_offset = FAT_HEADER_BYTES + index * FAT_ARCH_BYTES + FAT_OFFSET_FIELD
        offset, size = UINT32_PAIR_BE.unpack_from(data, entry_offset)
        if offset + size > len(data):
            fail("invalid fat Mach-O slice")
        total += patch_macho_slice(data, offset, offset + size)
    return total


def relocate_macho_payload(data: bytes) -> Relocated | None:
    first = data[:MIN_MAGIC_LEN]
    if first not in PATCHABLE_MAGICS:
        return None
    patched = bytearray(data)
    if patch_macho(patched) == 0:
        return None
    return Relocated(payload=bytes(patched), sign=True)


def relocate_text_payload(data: bytes) -> Relocated | None:
    updated = replace_placeholders(data, TEXT_REPLACEMENTS)
    if remaining := PLACEHOLDER_RE.findall(updated):
        fail(f"unresolved placeholders {sorted(set(remaining))}")
    if updated == data:
        return None
    return Relocated(payload=updated, sign=False)


def relocate_payload(data: bytes, suffix: str) -> Relocated | None:
    if PLACEHOLDER_PREFIX not in data:
        return None
    if data[:MIN_MAGIC_LEN] in MACHO_MAGICS:
        return relocate_macho_payload(data)
    if is_binary(data, suffix):
        return None
    return relocate_text_payload(data)


def overwrite(path: Path, data: bytes | bytearray) -> None:
    mode = path.stat().st_mode
    path.chmod(mode | stat.S_IWUSR)
    try:
        path.write_bytes(data)
    finally:
        path.chmod(mode)


def rewrite_file(path: Path) -> bool:
    if not (outcome := relocate_payload(path.read_bytes(), path.suffix)):
        return False
    overwrite(path, outcome.payload)
    return outcome.sign


def sign_file(path: Path, rcodesign: str) -> None:
    mode = path.stat().st_mode
    path.chmod(mode | stat.S_IWUSR)
    try:
        result = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true]
            [rcodesign, "sign", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        path.chmod(mode)
    if result.returncode != STATUS_OK:
        fail(f"rcodesign failed for {path}: {result.stderr}")


def relocate_homebrew(cellar: Path, rcodesign: str) -> None:
    signed = [
        path
        for path in cellar.rglob("*")
        if not path.is_symlink() and path.is_file() and rewrite_file(path)
    ]
    if not signed:
        return
    if not rcodesign:
        fail("rcodesign is required to sign relocated Mach-O files")
    with ThreadPoolExecutor(max_workers=WORKERS) as executor:
        list(executor.map(sign_file, signed, repeat(rcodesign)))
    log(f"signed {len(signed)} relocated Mach-O files")


def extract_tree(archive: Path, destination: Path) -> None:
    with tempfile.TemporaryDirectory() as temporary:
        unpacked = Path(temporary) / "unpacked"
        unpacked.mkdir()
        with tarfile.open(archive) as bundle:
            members = []
            for member in bundle.getmembers():
                if parts := PurePosixPath(member.name).parts[1:]:
                    member.name = str(PurePosixPath(*parts))
                    members.append(member)
            bundle.extractall(unpacked, members=members, filter="data")
        if destination.exists():
            shutil.rmtree(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(unpacked), str(destination))


def extract_member(archive: Path, name: str, destination: Path) -> None:
    with tarfile.open(archive) as bundle:
        if (
            member := next(
                (
                    candidate
                    for candidate in bundle.getmembers()
                    if candidate.isfile() and PurePosixPath(candidate.name).name == name
                ),
                None,
            )
        ) is None:
            fail(f"archive lacks member {name}")
        source = bundle.extractfile(member)
        if source is None:
            fail(f"archive member {name} is unreadable")
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = destination.with_name(f".{destination.name}.tmp")
        with source:
            temporary.write_bytes(source.read())
        temporary.chmod(EXECUTABLE_MODE)
        temporary.replace(destination)


def tool_ready(root: Path, tool: Tool) -> bool:
    candidate = root / tool.destination
    if tool.member is None:
        candidate /= tool.name
    return candidate.is_file() and os.access(candidate, os.X_OK)


def install_tool(root: Path, tool: Tool) -> None:
    if tool_ready(root, tool):
        return
    with tempfile.TemporaryDirectory() as temporary:
        archive = Path(temporary) / "archive"
        fetch_archive(tool.url, tool.sha256, archive)
        destination = root / tool.destination
        if tool.member is None:
            extract_tree(archive, destination)
        else:
            extract_member(archive, tool.member, destination)


def validate_members(bundle: tarfile.TarFile) -> None:
    unsafe = [
        member.name
        for member in bundle.getmembers()
        if (path := PurePosixPath(member.name)).is_absolute() or ".." in path.parts
    ]
    if unsafe:
        fail(f"unsafe bottle member paths: {unsafe}")


def extract_bottle(archive: Path, name: str, prefix: Path, tmp_root: Path) -> str:
    with tempfile.TemporaryDirectory(dir=tmp_root) as temporary:
        work = Path(temporary)
        with tarfile.open(archive) as bundle:
            validate_members(bundle)
            bundle.extractall(work, filter="fully_trusted")  # ruff: ignore[tarfile-unsafe-members]
        if not (top := [entry for entry in work.iterdir() if entry.is_dir()]):
            fail(f"empty bottle for {name}")
        formula_dir = next((entry for entry in top if entry.name == name), top[0])
        if not (
            versions := [entry for entry in formula_dir.iterdir() if entry.is_dir()]
        ):
            fail(f"no version directory in bottle for {name}")
        version_dir = next(
            (entry for entry in versions if (entry / ".brew").exists()), versions[0]
        )
        target = prefix / "Cellar" / name / version_dir.name
        if target.exists():
            shutil.rmtree(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(version_dir), str(target))
        return version_dir.name


def fetch_bottles(
    sources: tuple[BottleSource, ...], destination: Path
) -> dict[str, Path]:
    paths = {
        source.name: destination
        / f"{INVALID_NAME_RE.sub('_', source.name)}.bottle.tar.gz"
        for source in sources
    }
    with ThreadPoolExecutor(max_workers=WORKERS) as executor:
        futures = {
            executor.submit(
                fetch_archive, source.url, source.sha256, paths[source.name]
            ): source
            for source in sources
        }
        for future in as_completed(futures):
            source = futures[future]
            future.result()
            log(f"downloaded {source.name} ({source.tag})")
    return paths


def extract_bottles(
    sources: tuple[BottleSource, ...],
    archives: dict[str, Path],
    prefix: Path,
    tmp_root: Path,
) -> dict[str, str]:
    return {
        source.name: extract_bottle(
            archives[source.name], source.name, prefix, tmp_root
        )
        for source in sources
    }


def unlink_entry(path: Path) -> bool:
    try:
        path.unlink()
    except FileNotFoundError:
        return True
    except OSError:
        if path.is_symlink() or not path.is_dir():
            raise
        return False
    return True


def symlink(target: Path | str, link: Path) -> None:
    if not unlink_entry(link):
        shutil.rmtree(link)
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(target)


def link_tree(source: Path, destination: Path, *, replace: bool) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    for entry in source.iterdir():
        target = destination / entry.name
        if entry.is_dir() and not entry.is_symlink():
            link_tree(entry, target, replace=replace)
            continue
        if replace and not unlink_entry(target):
            continue
        try:
            target.symlink_to(os.path.relpath(entry, target.parent))
        except FileExistsError:
            continue


def link_formula(prefix: Path, source: BottleSource, version: str) -> None:
    formula_root = prefix / "Cellar" / source.name / version
    symlink(
        Path("..") / "Cellar" / source.name / version,
        prefix / "opt" / source.name,
    )
    if source.keg_only:
        return
    for subdirectory in LINKED_DIRECTORIES:
        source_directory = formula_root / subdirectory
        if source_directory.is_dir():
            link_tree(source_directory, prefix / subdirectory, replace=True)
    gnubin = formula_root / "libexec" / "gnubin"
    if gnubin.is_dir():
        link_tree(gnubin, prefix / "bin", replace=False)


def link_bottles(
    prefix: Path, sources: tuple[BottleSource, ...], versions: dict[str, str]
) -> None:
    for source in sources:
        version = versions[source.name]
        link_formula(prefix, source, version)
        suffix = " (keg-only)" if source.keg_only else ""
        log(f"linked {source.name} {version}{suffix}")


def link_aliases(prefix: Path) -> None:
    aliases = (
        alias
        for placeholder in PLACEHOLDERS
        if (alias := placeholder.alias) is not None
    )
    for name, target in aliases:
        symlink(target, prefix / name)


def link_guest_binaries(root: Path) -> None:
    bin_root = root / "usr/local/bin"
    for name, target in CLANG_SHIMS:
        symlink(f"{XCODE_BIN}/{target}", bin_root / name)


def revision(formulas: tuple[str, ...]) -> str:
    return hashlib.sha256(
        Path(__file__).read_bytes() + json.dumps(list(formulas)).encode()
    ).hexdigest()


def is_ready(prefix: Path, expected: str) -> bool:
    try:
        return (prefix / READY_MARKER).read_text().strip() == expected
    except FileNotFoundError:
        return False


def install_homebrew(prefix: Path, formulas: tuple[str, ...], rcodesign: str) -> None:
    expected = revision(formulas)
    if is_ready(prefix, expected):
        log(f"Homebrew prefix is up to date at {prefix}")
        return
    prefix.parent.mkdir(parents=True, exist_ok=True)
    stage = prefix.with_name(f".{prefix.name}.staging")
    if stage.exists():
        shutil.rmtree(stage)
    (stage / "Cellar").mkdir(parents=True)
    (stage / "bin").mkdir(parents=True)
    try:
        records = resolve_formulas(formulas)
        sources = plan_bottles(records)
        log(f"installing {len(sources)} Homebrew formula bottles into {prefix}")
        with tempfile.TemporaryDirectory() as temporary:
            tmp_root = Path(temporary)
            archives = fetch_bottles(sources, tmp_root)
            versions = extract_bottles(sources, archives, stage, tmp_root)
        relocate_homebrew(stage / "Cellar", rcodesign)
        link_bottles(stage, sources, versions)
        (stage / READY_MARKER).write_text(f"{expected}\n")
        if prefix.exists():
            shutil.rmtree(prefix)
        stage.replace(prefix)
    finally:
        if stage.exists():
            shutil.rmtree(stage, ignore_errors=True)
    log(f"Homebrew prefix ready at {prefix}")


def provision(root: Path) -> None:
    for relative in GUEST_DIRS:
        (root / relative).mkdir(parents=True, exist_ok=True)
    for tool in TOOLS:
        install_tool(root, tool)
    prefix = root / HOMEBREW_REL
    rcodesign = root / RCODESIGN_REL
    install_homebrew(prefix, FORMULAS, str(rcodesign))
    link_aliases(prefix)
    link_guest_binaries(root)
    log(f"iDroid guest tools ready under {root / 'opt'}")


def main() -> int:
    if not (root := os.environ.get("IDROID_ROOT", "")):
        fail("IDROID_ROOT is required")
    provision(Path(root))
    return STATUS_OK


def entrypoint() -> int:
    try:
        return main()
    except ProvisionError as error:
        sys.stderr.write(f"idroid: {error}\n")
        return STATUS_FAILURE


if __name__ == "__main__":
    sys.exit(entrypoint())
