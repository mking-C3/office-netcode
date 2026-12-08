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


SiteOpt = Annotated[str | None, typer.Option("--site", help="Site name, such as HQ-01.")]
AllOpt = Annotated[bool, typer.Option("--all", help="Every site, plus the matrix JSON.")]


def _sites(inv: Inventory, site: str | None, all_sites: bool) -> list[str]:
    if all_sites:
        return sorted(inv.sites)
    if not site:
        typer.secho("Give --site NAME or --all.", fg="red", err=True)
        raise typer.Exit(code=2)
    try:
        inv.site(site)
    except InventoryError as exc:
        typer.secho(exc.problems[0], fg="red", err=True)
        raise typer.Exit(code=2) from None
    return [site]


@app.command()
def render(
    site: SiteOpt = None,
    all_sites: AllOpt = False,
    root: RootOpt = Path("."),
    out: Annotated[
        Path | None, typer.Option("--out", help="Output folder. Defaults to rendered/ in the repo.")
    ] = None,
    stdout: Annotated[bool, typer.Option("--stdout", help="Print instead of writing files.")] = False,
) -> None:
    """Render FortiGate and FortiSwitch CLI for one site, or every site with --all."""
    from netcode.render import render_matrix, render_site, write_site

    inv = _load(root)
    names = _sites(inv, site, all_sites)
    if stdout:
        for name in names:
            for text in render_site(inv, name).values():
                typer.echo(text, nl=False)
        return
    out_dir = out or (inv.root / "rendered")
    for name in names:
        for path in write_site(inv, name, out_dir):
            typer.echo(f"wrote {path}")
    if all_sites:
        path = out_dir / "zones.json"
        path.write_text(render_matrix(inv), encoding="utf-8", newline="\n")
        typer.echo(f"wrote {path}")


@app.command()
def diff(
    site: SiteOpt = None,
    all_sites: AllOpt = False,
    root: RootOpt = Path("."),
    markdown: Annotated[
        bool, typer.Option("--markdown", help="Format for a GitHub Actions job summary.")
    ] = False,
) -> None:
    """Diff freshly rendered config against the committed golden files in rendered/.

    Exits 1 when anything differs, so CI fails if someone edits the inventory or a
    template without re-rendering and committing the result.
    """
    from netcode.render import diff_matrix, diff_site

    inv = _load(root)
    results = []
    for name in _sites(inv, site, all_sites):
        results += diff_site(inv, name)
    if all_sites:
        results.append(diff_matrix(inv))

    changed = [r for r in results if r.diff]
    if markdown:
        typer.echo("## netcode diff\n")
        if not changed:
            typer.echo(f"All {len(results)} rendered files match the committed golden files.")
        for r in changed:
            typer.echo(f"### `{r.path}`\n\n```diff\n{r.diff.rstrip()}\n```\n")
    else:
        for r in results:
            status = "changed" if r.diff else "matches"
            typer.echo(f"{r.path}: {status}")
        for r in changed:
            typer.echo("")
            typer.echo(r.diff, nl=False)
    if changed:
        if not markdown:
            typer.secho(
                f"\n{len(changed)} file(s) differ. Run 'netcode render --all' and commit rendered/.",
                fg="red",
                err=True,
            )
        raise typer.Exit(code=1)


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


@app.command("export-vars")
def export_vars(
    site: Annotated[str, typer.Option("--site", help="Site name, such as HQ-01.")],
    out: Annotated[Path, typer.Option("--out", help="JSON file for ansible include_vars.")],
    root: RootOpt = Path("."),
) -> None:
    """Export one site as variables for the Ansible playbook in deploy/."""
    from netcode.ansible import site_vars

    inv = _load(root)
    names = _sites(inv, site, False)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(site_vars(inv, names[0]), indent=2) + "\n", encoding="utf-8", newline="\n")
    typer.echo(f"wrote {out}")


if __name__ == "__main__":
    app()
