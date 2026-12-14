"""Write the software bill of materials of a release (v0.18):

    python3 scripts/make-sbom.py vX.Y.Z OUT.spdx.json [--buildinfo FILE]

SPDX 2.3, JSON. It lists what goes into the firmware (the project's own
code and the vendored Monocypher, with a checksum of every vendored file),
the tools that build it (from the release's buildinfo file, when given),
and the Python packages the host client needs. The output depends only on
the repository and the buildinfo: the same inputs give the same file.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/denizkapici/firmware-signer-lab"
VENDOR = ROOT / "firmware" / "vendor" / "monocypher"


def git(*arguments):
    return subprocess.run(["git", *arguments], cwd=ROOT, check=True, capture_output=True,
                          text=True).stdout.strip()


def upstream(field):
    match = re.search(rf"^{field}: (\S+)$", (VENDOR / "UPSTREAM.md").read_text(), re.M)
    if match is None:
        raise SystemExit(f"firmware/vendor/monocypher/UPSTREAM.md has no {field}.")
    return match.group(1)


def spdx_id(text):
    return "SPDXRef-" + re.sub(r"[^A-Za-z0-9.-]", "-", text)


def file_entry(path):
    data = path.read_bytes()
    return {
        "SPDXID": spdx_id("File-" + path.relative_to(ROOT).as_posix()),
        "fileName": "./" + path.relative_to(ROOT).as_posix(),
        "checksums": [
            {"algorithm": "SHA1", "checksumValue": hashlib.sha1(data).hexdigest()},
            {"algorithm": "SHA256", "checksumValue": hashlib.sha256(data).hexdigest()},
        ],
        "licenseConcluded": "BSD-2-Clause OR CC0-1.0",
        "copyrightText": "NOASSERTION",
    }


def requirements(path):
    pins = []
    for line in path.read_text().splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)", line)
        if match is None:
            raise SystemExit(f"{path.name}: not pinned with ==: {line}")
        pins.append((match.group(1).lower(), match.group(2)))
    return pins


def tools(buildinfo):
    """name -> version line, from 'tool: version' lines of the buildinfo."""
    found = {}
    if buildinfo is not None:
        for line in Path(buildinfo).read_text().splitlines():
            name, separator, value = line.partition(": ")
            # (cryptography is listed from requirements/host.txt instead)
            if separator and name in ("arm-none-eabi-gcc", "arm-none-eabi-ld", "python3",
                                      "minisign"):
                found[name] = value.strip()
    return found


def build(tag, buildinfo):
    commit = git("rev-parse", "HEAD")
    created = datetime.fromtimestamp(
        int(os.environ.get("SOURCE_DATE_EPOCH") or git("log", "-1", "--format=%ct")),
        tz=timezone.utc,
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    version = tag.removeprefix("v")
    firmware = "SPDXRef-Package-signer-lab-firmware"
    host = "SPDXRef-Package-signer-lab-host"
    monocypher = "SPDXRef-Package-Monocypher"

    packages = [
        {
            "SPDXID": firmware,
            "name": "signer-lab-firmware",
            "versionInfo": version,
            "supplier": "Person: denizkapici",
            "downloadLocation": f"git+{REPOSITORY}@{commit}",
            "filesAnalyzed": False,
            "licenseConcluded": "MIT",
            "licenseDeclared": "MIT",
            "copyrightText": "Copyright (c) 2026 denizkapici",
            "primaryPackagePurpose": "FIRMWARE",
            "comment": "Bootloader, signer MCU application and secure element firmware.",
        },
        {
            "SPDXID": host,
            "name": "signer-lab",
            "versionInfo": version,
            "supplier": "Person: denizkapici",
            "downloadLocation": f"git+{REPOSITORY}@{commit}#host",
            "filesAnalyzed": False,
            "licenseConcluded": "MIT",
            "licenseDeclared": "MIT",
            "copyrightText": "Copyright (c) 2026 denizkapici",
            "primaryPackagePurpose": "APPLICATION",
            "comment": "Host client (Python).",
        },
        {
            "SPDXID": monocypher,
            "name": "Monocypher",
            "versionInfo": upstream("Version"),
            "supplier": "Person: Loup Vaillant",
            "downloadLocation": f"git+{upstream('Source')}@{upstream('Commit')}",
            "filesAnalyzed": True,
            "packageVerificationCode": {"packageVerificationCodeValue": ""},
            "licenseConcluded": "BSD-2-Clause OR CC0-1.0",
            "licenseDeclared": "BSD-2-Clause OR CC0-1.0",
            "licenseInfoFromFiles": ["NOASSERTION"],
            "copyrightText": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:github/LoupVaillant/Monocypher@{upstream('Version')}",
            }],
            "comment": "Vendored unmodified in firmware/vendor/monocypher.",
        },
    ]
    files = [file_entry(path) for path in sorted(VENDOR.glob("monocypher*.[ch]"))]
    # SPDX package verification code: SHA-1 over the sorted file SHA-1s.
    sha1s = sorted(f["checksums"][0]["checksumValue"] for f in files)
    packages[2]["packageVerificationCode"]["packageVerificationCodeValue"] = (
        hashlib.sha1("".join(sha1s).encode()).hexdigest()
    )
    relationships = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
         "relatedSpdxElement": firmware},
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
         "relatedSpdxElement": host},
        {"spdxElementId": firmware, "relationshipType": "CONTAINS",
         "relatedSpdxElement": monocypher},
    ]
    relationships += [
        {"spdxElementId": monocypher, "relationshipType": "CONTAINS",
         "relatedSpdxElement": f["SPDXID"]} for f in files
    ]

    for name, pinned in requirements(ROOT / "requirements" / "host.txt"):
        identifier = spdx_id(f"Package-pypi-{name}")
        packages.append({
            "SPDXID": identifier,
            "name": name,
            "versionInfo": pinned,
            "downloadLocation": f"https://pypi.org/project/{name}/{pinned}/",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:pypi/{name}@{pinned}",
            }],
        })
        relationships.append({"spdxElementId": host, "relationshipType": "DEPENDS_ON",
                              "relatedSpdxElement": identifier})

    for name, value in sorted(tools(buildinfo).items()):
        identifier = spdx_id(f"Package-tool-{name}")
        packages.append({
            "SPDXID": identifier,
            "name": name,
            "versionInfo": value,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "primaryPackagePurpose": "APPLICATION",
            "comment": "Used to build and sign the release (from its buildinfo).",
        })
        relationships.append({"spdxElementId": identifier, "relationshipType": "BUILD_TOOL_OF",
                              "relatedSpdxElement": firmware})

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"signer-lab-{tag}",
        "documentNamespace": f"{REPOSITORY}/releases/{tag}/sbom-{commit}",
        "creationInfo": {"created": created,
                         "creators": ["Tool: firmware-signer-lab scripts/make-sbom.py"]},
        "packages": packages,
        "files": files,
        "relationships": relationships,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tag")
    parser.add_argument("out", type=Path)
    parser.add_argument("--buildinfo", type=Path, help="the release's buildinfo file")
    args = parser.parse_args()
    if re.fullmatch(r"v\d+\.\d+\.\d+", args.tag) is None:
        raise SystemExit(f"tag must look like v1.2.3: {args.tag}")
    document = build(args.tag, args.buildinfo)
    args.out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"SBOM: {len(document['packages'])} packages, {len(document['files'])} files "
          f"-> {args.out}")


if __name__ == "__main__":
    main()
