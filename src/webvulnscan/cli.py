"""Command-line interface for WebVulnScan."""

from __future__ import annotations

import sys
from pathlib import Path

import click
from colorama import init as colorama_init
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.table import Table

from webvulnscan import __version__
from webvulnscan.config.settings import load_config
from webvulnscan.core.engine import ScanEngine
from webvulnscan.core.finding import Severity
from webvulnscan.core.target import normalize_targets
from webvulnscan.reporters.manager import ReportManager
from webvulnscan.utils.logger import setup_logging

colorama_init()
console = Console()

BANNER = r"""
 __      __        _    ___  ____             ____   _                    
 \ \    / / _   _ | |__|_ _|/ ___|  ___ __ _ / ___| | |__    ___  _ __  ___ 
  \ \ /\ / /| | | || '_ \| | \___ \ / __/ _` \___ \ | '_ \  / _ \| '__|/ _ \
   \ V  V / | |_| || | | | |  ___) | (_| (_| |___) || | | ||  __/| |  |  __/
    \_/\_/   \__,_||_| |_|___||____/ \___\__,_|____/ |_| |_| \___||_|   \___|
"""


@click.group(invoke_without_command=True)
@click.version_option(__version__, prog_name="WebVulnScan")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """WebVulnScan - Production-grade web vulnerability scanner."""
    if ctx.invoked_subcommand is None:
        console.print(BANNER, style="bold cyan")
        console.print("Use [bold]webvulnscan scan --help[/bold] for scan options.\n")


@cli.command()
@click.option("-u", "--url", multiple=True, help="Target URL (repeatable)")
@click.option("-d", "--domain", help="Target domain (https assumed)")
@click.option("-f", "--file", type=click.Path(exists=True), help="File with URLs (one per line)")
@click.option("-c", "--config", type=click.Path(exists=True), help="Custom config YAML")
@click.option("--format", "formats", multiple=True, type=click.Choice(["html", "json", "pdf", "siem"]))
@click.option("-o", "--output", type=click.Path(), help="Output directory")
@click.option("--threads", type=int, help="Max concurrent threads")
@click.option("--timeout", type=float, help="Request timeout seconds")
@click.option("--no-crawl", is_flag=True, help="Disable spider/crawler")
@click.option("--verbose", "-v", is_flag=True, help="Verbose/debug logging")
@click.option("--no-ssl-verify", is_flag=True, help="Disable SSL certificate verification")
@click.option("--auth-user", help="HTTP basic auth username")
@click.option("--auth-pass", help="HTTP basic auth password")
@click.option("--cookie", help="Session cookie header value")
@click.option("--skip", multiple=True, help="Skip scanner modules by name")
def scan(
    url: tuple[str, ...],
    domain: str | None,
    file: str | None,
    config: str | None,
    formats: tuple[str, ...],
    output: str | None,
    threads: int | None,
    timeout: float | None,
    no_crawl: bool,
    verbose: bool,
    no_ssl_verify: bool,
    auth_user: str | None,
    auth_pass: str | None,
    cookie: str | None,
    skip: tuple[str, ...],
) -> None:
    """Run a vulnerability scan against authorized target(s)."""
    console.print(BANNER, style="bold cyan")
    console.print(
        Panel(
            "[yellow]WARNING:[/yellow] Only scan systems you own or have explicit written authorization to test.",
            border_style="yellow",
        )
    )

    try:
        cfg = load_config(config)
    except Exception as exc:
        console.print(f"[red]Config error:[/red] {exc}")
        sys.exit(1)

    if verbose:
        cfg.logging.verbose = True
        cfg.logging.level = "DEBUG"
    if output:
        cfg.reporting.output_dir = str(output)
    if threads:
        cfg.scan.max_threads = threads
    if timeout:
        cfg.scan.request_timeout = timeout
    if no_crawl:
        cfg.modules.crawl = False
    if no_ssl_verify:
        cfg.scan.verify_ssl = False
    if auth_user:
        cfg.auth.username = auth_user
    if auth_pass:
        cfg.auth.password = auth_pass
    if cookie:
        cfg.auth.cookie = cookie
    if formats:
        cfg.reporting.formats = list(formats)

    for mod in skip:
        if hasattr(cfg.modules, mod):
            setattr(cfg.modules, mod, False)

    setup_logging(cfg.logging.level, cfg.logging.file, cfg.logging.verbose)

    try:
        targets = normalize_targets(urls=list(url) if url else None, domain=domain, file_path=file)
    except ValueError as exc:
        console.print(f"[red]Target error:[/red] {exc}")
        sys.exit(1)

    console.print(f"[green]Targets:[/green] {', '.join(t.base_url for t in targets)}")

    progress_state = {"msg": "Initializing", "pct": 0.0}

    def on_progress(msg: str, pct: float) -> None:
        progress_state["msg"] = msg
        progress_state["pct"] = pct

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
    ) as progress:
        task = progress.add_task(progress_state["msg"], total=100)

        def tick() -> None:
            progress.update(task, completed=min(99, int(progress_state["pct"])), description=progress_state["msg"])

        engine = ScanEngine(cfg, progress_callback=lambda m, p: (on_progress(m, p), tick()))
        result = engine.run(targets)
        progress.update(task, completed=100, description="Scan complete")

    _print_dashboard(result)
    paths = ReportManager(cfg).save(result, list(formats) if formats else None)
    console.print("\n[bold green]Reports saved:[/bold green]")
    for fmt, p in paths.items():
        console.print(f"  {fmt}: {p}")


@cli.command("history")
@click.option("--limit", default=10, help="Number of history entries to show")
def history(limit: int) -> None:
    """List recent scan history."""
    cfg = load_config()
    hist_dir = Path(cfg.reporting.history_dir)
    if not hist_dir.exists():
        console.print("[yellow]No scan history found.[/yellow]")
        return
    files = sorted(hist_dir.glob("scan_*.json"), reverse=True)[:limit]
    table = Table(title="Scan History")
    table.add_column("File")
    table.add_column("Modified")
    for f in files:
        table.add_row(f.name, f.stat().st_mtime.__str__())
    console.print(table)


@cli.command()
@click.option("--host", default="127.0.0.1")
@click.option("--port", default=8080, type=int)
def serve(host: str, port: int) -> None:
    """Start REST API server."""
    import uvicorn

    console.print(f"[cyan]Starting API on http://{host}:{port}[/cyan]")
    uvicorn.run("webvulnscan.api.server:app", host=host, port=port, reload=False)


@cli.command()
@click.option("--host", default="127.0.0.1")
@click.option("--port", default=5000, type=int)
def dashboard(host: str, port: int) -> None:
    """Start lightweight web dashboard."""
    import uvicorn

    console.print(f"[cyan]Dashboard: http://{host}:{port}[/cyan]")
    uvicorn.run("webvulnscan.dashboard.app:app", host=host, port=port, reload=False)


def _print_dashboard(result) -> None:
    rs = result.risk_summary
    if not rs:
        return
    table = Table(title="Risk Summary Dashboard", show_header=True)
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        count = getattr(rs, sev.value)
        style = {"critical": "red", "high": "orange3", "medium": "yellow"}.get(sev.value, "white")
        table.add_row(f"[{style}]{sev.value.upper()}[/{style}]", str(count))
    table.add_row("Risk Score", f"{rs.risk_score}/100")
    table.add_row("Max CVSS", str(rs.max_cvss))
    console.print(table)
    console.print(f"\n[bold]Total findings:[/bold] {rs.total_findings}")


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
