"""Generate the mTLS identities a Keyhoster deployment and its Cosmian KMS present."""

import argparse
import os
from pathlib import Path
import subprocess

CLIENTS = ("operator", "keyhoster", "outsider")


def run(*arguments: str) -> None:
    subprocess.run(["openssl", *arguments], check=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--days", type=int, default=825,
                        help="validity of the CA and every certificate it signs")
    parser.add_argument("--client", action="append", choices=CLIENTS, dest="clients",
                        help="a client identity to issue, repeatable; the default is operator "
                        "and keyhoster, and outsider is the probe's ungranted one")
    arguments = parser.parse_args()
    directory = arguments.directory
    days = str(arguments.days)
    if not directory.parent.is_dir():
        raise SystemExit("Certificate parent directory must exist")
    if directory.exists():
        raise SystemExit("Refusing to replace existing certificate directory")
    os.umask(0o077)
    directory.mkdir()
    run("req", "-x509", "-newkey", "rsa:3072", "-noenc", "-days", days,
        "-subj", "/CN=Keyhoster CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-keyout", str(directory / "ca.key"), "-out", str(directory / "ca.crt"))
    for identity in ("server", *(arguments.clients or ("operator", "keyhoster"))):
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
            "-CAkey", str(directory / "ca.key"), "-CAcreateserial", "-days", days,
            "-extfile", str(extensions), "-out", str(directory / f"{identity}.crt"))
        request.unlink()
        extensions.unlink()
    print(f"Certificates generated in {directory}")


if __name__ == "__main__":
    main()
