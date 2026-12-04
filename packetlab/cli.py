"""packetlab list | show <id> | pcap <id> | serve

Exit codes: 0 success, 2 bad scenario id or unusable arguments. Scripts can use
`show --json` and get the same structure the viewer receives.
"""

from __future__ import annotations

import argparse
import json
import sys
import textwrap

from . import __version__, pcap, scenarios
from .bytes_ import hexdump
from .decode import decode
from .scenario import Scenario


def _render(scen: Scenario, dump_hex: bool = True) -> str:
    lines = [scen.title, "", textwrap.fill(scen.summary, 84), "", "Actors"]
    width = max(len(a.id) for a in scen.actors)
    for actor in scen.actors:
        detail = f"  {actor.detail}" if actor.detail else ""
        lines.append(f"  {actor.id.ljust(width)}  {actor.name}{detail}")

    lines += ["", "Steps"]
    for number, step in enumerate(scen.steps, 1):
        target = "every host (broadcast)" if step.dst == "broadcast" else step.dst
        lines.append(f"  {number}. [{step.t:.6f}s] {step.src} -> {target}")
        lines.append(textwrap.indent(textwrap.fill(step.label, 76), "     "))
        if step.note:
            lines += ["", textwrap.indent(textwrap.fill(step.note, 76), "     "), ""]
        if not step.raw:
            continue
        lines.append(f"     {len(step.raw)} bytes on the wire")
        for layer in decode(step.raw):
            lines.append(f"       {layer.name}  ({layer.length} bytes)")
            field_width = max((len(f.name) for f in layer.fields), default=0)
            for item in layer.fields:
                lines.append(f"         {item.name.ljust(field_width)}  {item.value}")
            if layer.note:
                lines.append(textwrap.indent(textwrap.fill(layer.note, 74), "         "))
        if dump_hex:
            lines.append("")
            lines += ["       " + line for line in hexdump(step.raw)]
        lines.append("")

    if scen.hints:
        lines.append("Things to notice")
        for hint in scen.hints:
            lines.append(textwrap.fill(hint, 78, initial_indent="  * ",
                                       subsequent_indent="    "))
    return "\n".join(lines)


def cmd_list(args: argparse.Namespace) -> int:
    for scen in scenarios.all_scenarios():
        print(f"  {scen.id:<14}  {scen.title}")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    scen = scenarios.get(args.scenario)
    if args.json:
        print(json.dumps(scen.to_dict(), indent=2))
    else:
        print(_render(scen, dump_hex=not args.no_hex))
    return 0


def cmd_pcap(args: argparse.Namespace) -> int:
    scen = scenarios.get(args.scenario)
    path = pcap.write(args.output, scen.frames())
    print(f"wrote {path} ({len(scen.frames())} frames, {path.stat().st_size} bytes)")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .viewer import serve  # imported here so `list`/`show` stay instant
    serve(port=args.port, open_browser=not args.no_browser)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packetlab",
        description="Build packets byte by byte, then watch them cross a wire.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="list the scenarios")
    p_list.set_defaults(func=cmd_list)

    p_show = sub.add_parser("show", help="walk through one scenario")
    p_show.add_argument("scenario")
    p_show.add_argument("--json", action="store_true", help="machine-readable output")
    p_show.add_argument("--no-hex", action="store_true", help="skip the hexdump")
    p_show.set_defaults(func=cmd_show)

    p_pcap = sub.add_parser("pcap", help="export a scenario as a .pcap file")
    p_pcap.add_argument("scenario")
    p_pcap.add_argument("-o", "--output", default="out/capture.pcap")
    p_pcap.set_defaults(func=cmd_pcap)

    p_serve = sub.add_parser("serve", help="open the viewer in a browser")
    p_serve.add_argument("--port", type=int, default=8790)
    p_serve.add_argument("--no-browser", action="store_true",
                         help="print the URL instead of opening a browser")
    p_serve.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyError as exc:
        print(f"packetlab: {exc.args[0]}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"packetlab: {exc}", file=sys.stderr)
        return 2
