"""Functional tests of the leanSPHINCS app under Speculos with Ragger (doc/DESIGN.md 12.3).

    pytest tests/standalone --device nanosp                          the default build, as Ragger finds it
                                                                     (ledger-app/build/nanos2/bin/app.elf)
    pytest tests/standalone --device nanosp --elf <app.elf>          another ELF of the default build
    pytest tests/standalone --device nanosp --elf <app.elf> --lsf-build flash_seed      the flash-seed build's row
    pytest tests/standalone --device nanosp --elf <app.elf> --lsf-build no_precompute   the row of that build
    ... --golden_run                                                 writes the golden snapshots instead of comparing

Every test starts its own Speculos (Ragger's backend, function scope) in a directory of its own under pytest's
temporary path, where Speculos reads and writes main_nvram.bin. The ticker is paused for the whole test: every tick
the app sees is sent by the test or by Ragger's navigator (tests/application_client/leansphincs_navigation.py).
The key of a build is made once per session (fixture `key_image`) and loaded by the tests that need a key.

Each test is marked with the builds it applies to (`@pytest.mark.builds(...)`, default: the default build only); a
test of another build is skipped.
"""

import os
import shutil
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import pytest
from ragger.conftest import configuration as conf

# One Speculos per test (the tests start theirs through the fixture `emu`, with arguments of their own: an NVM image,
# a recovery phrase); Ragger's own `backend` fixture, if a test used it, would be per test too. Set before Ragger's
# conftest is imported (pytest_plugins below), which reads it.
conf.OPTIONAL.BACKEND_SCOPE = "function"

pytest_plugins = ("ragger.conftest.base_conftest",)


def _find_project_root_dir(origin):
    """Ragger looks for the first parent whose .git is a directory (ragger/utils/misc.py); in a git worktree .git
    is a file. Any .git will do (doc/DESIGN.md 12.3; harmless in a plain checkout)."""
    d = Path(origin).resolve()
    while d != d.parent and not (d / ".git").exists():
        d = d.parent
    if d == d.parent:
        raise ValueError("Could not find project top directory")
    return d


from ledgered.devices import Device  # noqa: E402
from ragger.backend import SpeculosBackend  # noqa: E402
from ragger.backend.interface import RaisePolicy  # noqa: E402
from ragger.navigator import NanoNavigator  # noqa: E402
from ragger.utils import find_application  # noqa: E402

from application_client.leansphincs_command_sender import Errors, LeanSphincsCommandSender  # noqa: E402
from application_client.leansphincs_seed import expected_public_key  # noqa: E402

from .utils import generate_key_on_screen  # noqa: E402

BUILDS = ("default", "flash_seed", "no_precompute")
NVRAM = "main_nvram.bin"


def pytest_addoption(parser):
    parser.addoption("--elf", action="store", default=None,
                     help="the app's ELF (default: the one Ragger finds from ledger_app.toml)")
    parser.addoption("--lsf-build", action="store", default="default", choices=BUILDS,
                     help="which build the ELF is: the tests of the others are skipped")


def pytest_configure(config):
    import ragger.conftest.base_conftest as base
    base.find_project_root_dir = _find_project_root_dir
    config.addinivalue_line("markers", "builds(*names): the builds a test applies to (default: 'default')")


@pytest.fixture(scope="session")
def lsf_build(pytestconfig) -> str:
    return pytestconfig.getoption("lsf_build")


@pytest.fixture(scope="session")
def app_elf(pytestconfig) -> Path:
    elf = pytestconfig.getoption("elf")
    if elf:
        return Path(elf).resolve()
    root = _find_project_root_dir(Path(pytestconfig.rootpath))
    return Path(find_application(root / "ledger-app", "nanos2", "c"))


@pytest.fixture(autouse=True)
def _only_on_its_builds(request, lsf_build):
    marker = request.node.get_closest_marker("builds")
    builds = marker.args if marker else ("default",)
    if lsf_build not in builds:
        pytest.skip(f"for the build(s) {', '.join(builds)}; this run is of the {lsf_build} build")


@dataclass
class Emu:
    """One Speculos: Ragger's backend (ticker paused, raise policy RAISE_NOTHING), its navigator, the client, and
    the directory where its NVM image is."""
    backend: SpeculosBackend
    navigator: NanoNavigator
    client: LeanSphincsCommandSender
    run_dir: Path

    @property
    def nvram(self) -> Path:
        return self.run_dir / NVRAM

    def nvram_bytes(self) -> bytes | None:
        return self.nvram.read_bytes() if self.nvram.exists() else None


class EmuFactory:
    def __init__(self, elf: Path, device: Device, root: Path, golden_run: bool):
        self.elf, self.device, self.root, self.golden_run = elf, device, root, golden_run
        self.started = 0

    @contextmanager
    def start(self, nvram: Path | bytes | None = None, save: bool = True, seed: str | None = None,
              extra: tuple[str, ...] = ()) -> Generator[Emu, None, None]:
        """Speculos on the app, in a new directory: with `nvram` (a file or its bytes) loaded, `save` to write the NVM
        image back (--save-nvram), `seed` a recovery phrase or "hex:<64 bytes>" (Speculos' --seed)."""
        self.started += 1
        run_dir = self.root / f"speculos-{self.started}"
        run_dir.mkdir(parents=True)
        args = list(extra)
        if nvram is not None:
            if isinstance(nvram, bytes):
                (run_dir / NVRAM).write_bytes(nvram)
            else:
                shutil.copyfile(nvram, run_dir / NVRAM)
            args.append("--load-nvram")
        if save:
            args.append("--save-nvram")
        if seed is not None:
            args += ["--seed", seed]
        backend = SpeculosBackend(self.elf, self.device, args=args)
        backend.raise_policy = RaisePolicy.RAISE_NOTHING
        cwd = os.getcwd()
        os.chdir(run_dir)          # Speculos reads and writes main_nvram.bin in its working directory
        try:
            backend.__enter__()
        finally:
            os.chdir(cwd)
        try:
            backend.pause_ticker()  # for the whole run: every tick is the test's or the navigator's
            yield Emu(backend, NanoNavigator(backend, self.device, self.golden_run),
                      LeanSphincsCommandSender(backend), run_dir)
        finally:
            backend.__exit__(None, None, None)


@pytest.fixture
def emu(app_elf: Path, device: Device, golden_run: bool, tmp_path: Path) -> EmuFactory:
    return EmuFactory(app_elf, device, tmp_path, golden_run)


@pytest.fixture
def snapshots_path(default_screenshot_path: Path) -> Path:
    return default_screenshot_path


@dataclass(frozen=True)
class KeyImage:
    nvram: bytes        # the NVM image right after the key generation
    public_key: bytes   # P || root as the device answered
    ticks: int          # the ticks the key generation took after the consent


@pytest.fixture(scope="session")
def key_image(app_elf: Path, device: Device, lsf_build: str, tmp_path_factory) -> KeyImage:
    """The key of the build for Speculos' default phrase, made once per session through the consent screen; the
    tests that need a key start Speculos on a copy of its NVM image. In the builds that derive the seed from the
    recovery phrase the key must be expected_public_key()."""
    factory = EmuFactory(app_elf, device, tmp_path_factory.mktemp("key-image"), golden_run=False)
    with factory.start() as e:
        assert e.client.key_info().state == 0
        sw, data, ticks = generate_key_on_screen(e)
        assert sw == Errors.SWO_SUCCESS, f"{sw:#06x}"
        if lsf_build != "flash_seed":
            assert data == expected_public_key(), data.hex()
        image = e.nvram_bytes()
    assert image is not None
    return KeyImage(image, data, ticks)


_REPORT: list[str] = []


@pytest.fixture
def report(request):
    """report(text): a line for the summary at the end of the run (results the hand-off must quote)."""
    def add(text: str) -> None:
        _REPORT.append(f"{request.node.name}: {text}")
    return add


def pytest_terminal_summary(terminalreporter, exitstatus, config):
    if _REPORT:
        terminalreporter.write_sep("=", "leanSPHINCS: what the tests saw")
        for line in _REPORT:
            terminalreporter.write_line(line)
