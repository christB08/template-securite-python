"""Independent, loopback-only TLS exercise with a fixed message.

This module deliberately has no connection to the console or its commands.
It exchanges one predefined message and an acknowledgement, then closes.
"""

import datetime
import logging
import socket
import ssl
import tempfile
from pathlib import Path
from threading import Thread

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

logger = logging.getLogger(__name__)

HELLO = b"LAB-HELLO/1"
ACK = b"LAB-ACK/1"


def make_certificate(directory: Path) -> tuple[Path, Path]:
    """Generate an ephemeral localhost identity for this exercise."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "localhost.pem"
    key_path = directory / "localhost-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def run_demo(message: bytes = HELLO) -> tuple[str, bytes]:
    """Perform one local TLS exchange with a certificate pinned for this run.

    No remote hosts, commands, real files or arbitrary data are supported.
    """
    if message != HELLO:
        raise ValueError("Le seul message autorisé est LAB-HELLO/1.")
    with tempfile.TemporaryDirectory(prefix="tls-lab-") as directory:
        cert, key = make_certificate(Path(directory))
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.minimum_version = ssl.TLSVersion.TLSv1_2
        server_context.load_cert_chain(cert, key)
        client_context = ssl.create_default_context(cafile=str(cert))
        client_context.minimum_version = ssl.TLSVersion.TLSv1_2
        errors: list[Exception] = []
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)
            port = listener.getsockname()[1]

            def receive_once() -> None:
                try:
                    raw, _ = listener.accept()
                    with raw:
                        raw.settimeout(5)
                        with server_context.wrap_socket(raw, server_side=True) as secure:
                            with secure.makefile("rb") as stream:
                                incoming = stream.read(len(HELLO))
                            if incoming != HELLO:
                                raise ValueError("Message de test invalide.")
                            secure.sendall(ACK)
                except (OSError, ValueError) as exc:
                    errors.append(exc)

            worker = Thread(target=receive_once)
            worker.start()
            try:
                with (
                    socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
                    client_context.wrap_socket(raw, server_hostname="localhost") as secure,
                ):
                    protocol = secure.version() or "unknown"
                    secure.sendall(HELLO)
                    with secure.makefile("rb") as stream:
                        reply = stream.read(len(ACK))
            finally:
                worker.join(timeout=6)
            if worker.is_alive():
                raise RuntimeError("Le serveur de test ne s'est pas arrêté.")
            if errors:
                raise RuntimeError("Échec du serveur de test.") from errors[0]
            if reply != ACK:
                raise RuntimeError("Accusé de réception invalide.")
            return protocol, reply


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    protocol, reply = run_demo()
    logger.info("Connexion locale chiffrée : %s", protocol)
    logger.info("Message fixe reçu : %s", reply.decode("ascii"))


if __name__ == "__main__":
    main()
