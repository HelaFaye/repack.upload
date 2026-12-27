"""Command-line entry point for repack-upload."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="repack-upload")
    sub = parser.add_subparsers(dest="command", required=True)

    broker = sub.add_parser("broker", help="run the local OIDC-authenticated broker")
    broker.add_argument("--config", required=True, help="path to the local broker JSON config")

    keygen = sub.add_parser("keygen", help="create the local broker control-encryption key")
    keygen.add_argument("--private-key", required=True, help="new private-key file (created mode 0600)")

    preflight = sub.add_parser("preflight", help="validate local broker configuration without starting transfers")
    preflight.add_argument("--config", required=True, help="path to the local broker JSON config")
    preflight.add_argument("--payload-id", help="validate one registered payload; otherwise inspect approved entries")
    preflight.add_argument("--check-tunnel", action="store_true", help="also make an HTTPS GET to the configured tunnel /healthz endpoint")

    receive = sub.add_parser("receive", help="request and receive an encrypted CI payload")
    receive.add_argument("--broker-url", default=os.environ.get("REPACK_UPLOAD_BROKER_URL"))
    receive.add_argument("--payload-id", required=True)
    receive.add_argument("--output-dir", required=True)
    receive.add_argument("--oidc-audience", default="repack-upload-broker")
    receive.add_argument("--mailbox-relay", default="wss://relay.magic-wormhole.io/v1")
    receive.add_argument("--transit-relay", default="tcp:transit.magic-wormhole.io:4001")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    if args.command == "broker":
        from .broker_server import run_broker
        run_broker(args.config)
        return 0

    if args.command == "keygen":
        from .control_crypto import generate_control_keypair
        public_key = generate_control_keypair(args.private_key)
        print(public_key)
        return 0

    if args.command == "preflight":
        from .preflight import run_preflight
        checks = run_preflight(
            args.config,
            payload_id=args.payload_id,
            check_tunnel=args.check_tunnel,
        )
        for check in checks:
            print(f"{check.status:4} {check.name}: {check.detail}")
        return 1 if any(check.status == "FAIL" for check in checks) else 0

    if not args.broker_url:
        parser.error("--broker-url or REPACK_UPLOAD_BROKER_URL is required")

    from .runner import RunnerError, receive_from_broker

    try:
        result = receive_from_broker(
            broker_url=args.broker_url,
            payload_id=args.payload_id,
            output_directory=args.output_dir,
            audience=args.oidc_audience,
            mailbox_relay=args.mailbox_relay,
            transit_relay=args.transit_relay,
        )
    except RunnerError as exc:
        print(f"repack-upload: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print("repack-upload: encrypted payload transfer failed", file=sys.stderr)
        return 1

    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
