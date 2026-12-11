from pathlib import Path

import pytest

from certipy.commands.parse import ParseReg

TEMPLATE_CACHE = (
    r"HKEY_USERS\.DEFAULT\Software\Microsoft\Cryptography\CertificateTemplateCache"
)


@pytest.mark.parametrize(
    "ignored_key",
    [r"HKEY_USERS\.DEFAULT\Software\Other", TEMPLATE_CACHE + r"\First\Metadata"],
)
def test_registry_values_stay_in_their_template_section(
    tmp_path: Path, ignored_key: str
) -> None:
    registry_file = tmp_path / "templates.reg"
    registry_file.write_text(
        "Windows Registry Editor Version 5.00\n\n"
        f"[{TEMPLATE_CACHE}\\First]\n"
        '"DisplayName"="First Template"\n\n'
        f"[{ignored_key}]\n"
        '"DisplayName"="Not a template"\n\n'
        f"[{TEMPLATE_CACHE}\\Second]\n"
        '"DisplayName"="Second Template"\n',
        encoding="utf-16",
        newline="\r\n",
    )
    parser = ParseReg()
    parser.file = str(registry_file)

    templates = parser.get_certificate_templates()

    assert [(entry.get("name"), entry.get("displayName")) for entry in templates] == [
        ("First", "First Template"),
        ("Second", "Second Template"),
    ]
