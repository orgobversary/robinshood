from __future__ import annotations

import subprocess
from pathlib import Path


def test_installer_passes_pinned_versions_to_package_managers(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "calls"
    for command in ("go", "pipx"):
        stub = bin_dir / command
        stub.write_text('#!/bin/bash\nprintf "%s\\n" "$*" >> "$ROBINSHOOD_TEST_CALLS"\n')
        stub.chmod(0o700)
    env = {
        "PATH": str(bin_dir),
        "HOME": str(tmp_path),
        "ROBINSHOOD_TEST_CALLS": str(calls),
    }
    script = Path(__file__).resolve().parents[1] / "scripts" / "install-cli-tools.sh"
    subprocess.run(
        [
            "/bin/bash",
            str(script),
            "sherlock",
            "maigret",
            "subfinder",
            "amass",
            "gau",
            "httpx",
        ],
        env=env,
        check=True,
        capture_output=True,
    )
    assert calls.read_text().splitlines() == [
        "install sherlock-project==0.16.2",
        "install maigret==0.6.7",
        "install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.15.0",
        "install -v github.com/owasp-amass/amass/v4/...@v4.2.0",
        "install github.com/lc/gau/v2/cmd/gau@v2.2.4",
        "install github.com/projectdiscovery/httpx/cmd/httpx@v1.6.10",
    ]


def test_photon_installer_fetches_and_checks_out_fixed_commit(tmp_path):
    import shutil

    stubs = tmp_path / "stubs"
    stubs.mkdir()
    for utility in ("cat", "chmod", "mkdir"):
        executable = shutil.which(utility)
        assert executable
        (stubs / utility).symlink_to(executable)
    (stubs / "python3").symlink_to("/bin/true")

    rev = "c8d2566841d69a268b244609921143d84b72b0c6"
    git = stubs / "git"
    git.write_text(
        "#!/bin/bash\n"
        'printf "%s\\n" "$*" >> "$ROBINSHOOD_TEST_CALLS"\n'
        'if [[ "$*" == *"rev-parse FETCH_HEAD" ]]; then\n'
        f'  printf "%s\\n" "{rev}"\n'
        "fi\n"
    )
    git.chmod(0o700)
    checkout = tmp_path / "photon"
    (checkout / ".git").mkdir(parents=True)
    (checkout / ".venv" / "bin").mkdir(parents=True)
    (checkout / ".venv" / "bin" / "pip").symlink_to("/bin/true")
    calls = tmp_path / "calls"
    script = Path(__file__).resolve().parents[1] / "scripts" / "install-cli-tools.sh"
    subprocess.run(
        ["/bin/bash", str(script), "photon"],
        env={
            "PATH": str(stubs),
            "HOME": str(tmp_path),
            "PHOTON_DIR": str(checkout),
            "ROBINSHOOD_TEST_CALLS": str(calls),
        },
        check=True,
        capture_output=True,
    )
    commands = calls.read_text()
    assert f"fetch --depth 1 https://github.com/s0md3v/Photon.git {rev}" in commands
    assert f"checkout --detach {rev}" in commands
