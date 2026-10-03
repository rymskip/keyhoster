"""Generate throwaway mTLS identities for the live Cosmian probe."""

import argparse
import os
from pathlib import Path
import subprocess


def run(*arguments: str) -> None:
    subprocess.run(["openssl", *arguments], check=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args().directory
    if not directory.parent.is_dir():
        raise SystemExit("Certificate parent directory must exist")
    if directory.exists():
        raise SystemExit("Refusing to replace existing certificate directory")
    os.umask(0o077)
    directory.mkdir()
    run("req", "-x509", "-newkey", "rsa:3072", "-noenc", "-days", "2",
        "-subj", "/CN=Keyhoster Test CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-keyout", str(directory / "ca.key"), "-out", str(directory / "ca.crt"))
    for identity in ("server", "operator", "keyhoster", "outsider"):
        request = directory / f"{identity}.csr"
        run("req", "-new", "-newkey", "rsa:3072", "-noenc", "-subj", f"/CN={identity}",
            "-keyout", str(directory / f"{identity}.key"), "-out", str(request))
        extensions = directory / f"{identity}.ext"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            + ("extendedKeyUsage=serverAuth\nsubjectAltName=DNS:kms,DNS:localhost,IP:127.0.0.1\n"
               if identity == "server" else "extendedKeyUsage=clientAuth\n"),
            encoding="utf-8",
        )
        run("x509", "-req", "-in", str(request), "-CA", str(directory / "ca.crt"),
            "-CAkey", str(directory / "ca.key"), "-CAcreateserial", "-days", "2",
            "-extfile", str(extensions), "-out", str(directory / f"{identity}.crt"))
        request.unlink()
        extensions.unlink()
    print(f"Throwaway certificates generated in {directory}")


if __name__ == "__main__":
    main()
