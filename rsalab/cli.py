"""Command line: python -m rsalab.cli challenge --data FILE."""

import argparse
import sys

from rsalab.triage import DEFAULT_TIMEOUT, TriageReport, load_challenges, triage

SEPARATOR = "=" * 72


def format_report(report: TriageReport) -> str:
    """Human-readable report: the winning attack, the key, and every failure."""
    challenge = report.challenge
    lines = [
        SEPARATOR,
        f"Cible : {challenge.name}",
        f"  n ({challenge.n.bit_length()} bits) = {challenge.n}",
        f"  e ({challenge.e.bit_length()} bits) = {challenge.e}",
    ]
    if challenge.c is not None:
        lines.append(f"  c = {challenge.c}")
    if challenge.others:
        lines.append(f"  {len(challenge.others)} autres modules fournis")
    lines.append("")
    lines.append("Attaques essayées (de la moins chère à la plus chère) :")
    for attempt in report.attempts:
        result = attempt.result
        mark = "OK " if result.success else "ECHEC"
        lines.append(
            f"  [{mark:5}] {attempt.attack:26} {result.iterations:>12} itérations"
            f"  {result.elapsed:7.3f} s  {result.reason}"
        )
        lines.append(f"            exploite : {attempt.note}")
    lines.append("")
    if not report.succeeded:
        lines += [
            "Aucune attaque n'a abouti dans le budget imparti.",
            "La clé résiste à toutes les faiblesses testées : augmenter le délai",
            "(--timeout) ou chercher une faiblesse hors de ce catalogue.",
            SEPARATOR,
        ]
        return "\n".join(lines)
    lines.append(f"REUSSITE via : {report.winner}")
    if report.key is not None:
        key = report.key
        lines += [
            f"  p = {key.p}",
            f"  q = {key.q}",
            f"  d = {key.d}",
            "  (clé privée vérifiée : chiffrer puis déchiffrer redonne le message test)",
        ]
    else:
        lines.append("  (pas de factorisation : le message est retrouvé directement)")
    if report.plaintext is not None:
        lines.append(f"  message déchiffré (entier) = {report.plaintext}")
        if report.text is not None:
            lines.append(f"  message déchiffré (texte)  = {report.text}")
    lines.append(SEPARATOR)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    # The reports are in French: force UTF-8 so Windows consoles do not mangle them.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(prog="rsalab", description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    challenge = subcommands.add_parser("challenge", help="attack the keys of a file")
    challenge.add_argument("--data", required=True, help="JSON or CSV file")
    challenge.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT,
        help=f"seconds per attack (default {DEFAULT_TIMEOUT})",
    )
    sample = subcommands.add_parser("sample", help="write a sample challenge file")
    sample.add_argument("--out", default="data/sample_challenge.json")
    sample.add_argument("--seed", type=int, default=2026)
    arguments = parser.parse_args(argv)
    if arguments.command == "sample":
        from rsalab.samples import write_sample

        path = write_sample(arguments.out, arguments.seed)
        print(f"Fichier d'exemple écrit : {path}")
        return 0
    try:
        challenges = load_challenges(arguments.data)
    except (OSError, ValueError) as error:
        print(f"Fichier illisible : {error}", file=sys.stderr)
        return 2
    broken = 0
    for item in challenges:
        report = triage(item, arguments.timeout)
        print(format_report(report))
        broken += report.succeeded
    if len(challenges) > 1:
        print(f"\n{broken}/{len(challenges)} clés cassées.")
    return 0 if broken else 1


if __name__ == "__main__":
    sys.exit(main())
