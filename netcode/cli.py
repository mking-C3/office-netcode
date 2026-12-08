"""netcode command line: validate, render, diff, export-matrix."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from netcode.inventory import Inventory, InventoryError, load_inventory
from netcode.policy import lint

app = typer.Typer(
    help="Office network config as code for FortiGate and FortiSwitch (FortiOS 7.6).",
    no_args_is_help=True,
    add_completion=False,
)

RootOpt = Annotated[
    Path,
    typer.Option("--root", help="Repo root that holds inventory/, templates/, and rendered/."),
]


def _load(root: Path) -> Inventory:
    try:
        return load_inventory(root)
    except InventoryError as exc:
        typer.secho(f"Inventory is invalid ({len(exc.problems)} problem(s)):", fg="red", err=True)
        for problem in exc.problems:
            typer.echo(f"  - {problem}", err=True)
        raise typer.Exit(code=1) from None


@app.command()
def validate(root: RootOpt = Path(".")) -> None:
    """Validate every inventory file and the policy matrix design rules."""
    inv = _load(root)
    problems = lint(inv.policy)
    if problems:
        typer.secho(f"Policy matrix breaks {len(problems)} design rule(s):", fg="red", err=True)
        for problem in problems:
            typer.echo(f"  - {problem}", err=True)
        raise typer.Exit(code=1)
    typer.secho(
        f"OK: {len(inv.policy.zones)} zones, {len(inv.policy.rules)} rules, "
        f"{len(inv.sites)} sites ({', '.join(sorted(inv.sites))})",
        fg="green",
    )


@app.command("export-matrix")
def export_matrix(
    root: RootOpt = Path("."),
    out: Annotated[
        Path | None, typer.Option("--out", help="Write here instead of rendered/zones.json.")
    ] = None,
) -> None:
    """Export the policy matrix as JSON for the website's interactive matrix."""
    from netcode.export import matrix_json

    inv = _load(root)
    target = out or (inv.root / "rendered" / "zones.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(matrix_json(inv), indent=2) + "\n", encoding="utf-8", newline="\n")
    typer.echo(f"wrote {target}")


if __name__ == "__main__":
    app()
