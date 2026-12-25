"""End-to-end Know Your Agent (KYA) A2A trust handshake & attenuation demo."""

from __future__ import annotations

from kya_protocol.cli import cmd_handshake_demo
import argparse


def main() -> None:
    cmd_handshake_demo(argparse.Namespace())


if __name__ == "__main__":
    main()
