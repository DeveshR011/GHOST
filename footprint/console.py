from __future__ import annotations

import json
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .redact import redact_data, redact_text

console = Console()


def print_info(title: str, body: str) -> None:
    console.print(Panel(redact_text(body), title=f"[bold cyan]{title}[/bold cyan]", border_style="cyan"))


def print_json(data: Any, title: str | None = None) -> None:
    payload = json.dumps(redact_data(data), indent=2, sort_keys=True, default=str)
    if title:
        console.print(Panel(payload, title=f"[bold cyan]{title}[/bold cyan]", border_style="cyan"))
    else:
        console.print(payload)


def records_table(records: list[dict[str, Any]], title: str = "Records") -> None:
    table = Table(title=title, box=box.SIMPLE_HEAVY, header_style="bold cyan")
    for column in ["id", "type", "risk", "category", "status", "next step"]:
        table.add_column(column)
    for record in records:
        risk = f"{record.get('risk_level', 'low')}:{record.get('risk_score', 0)}"
        style = "bold red" if str(record.get("risk_level")) == "critical" else "yellow" if str(record.get("risk_level")) == "high" else "green"
        table.add_row(
            str(record.get("id", "")),
            str(record.get("type", "")),
            risk,
            str(record.get("category", "")),
            str(record.get("status", "")),
            redact_text(str(record.get("next_step", "")))[:80],
            style=style,
        )
    console.print(table)


def tasks_table(tasks: list[dict[str, Any]], title: str = "Task Queue") -> None:
    table = Table(title=title, box=box.SIMPLE_HEAVY, header_style="bold magenta")
    for column in ["id", "priority", "status", "task", "due", "source"]:
        table.add_column(column)
    for task in tasks:
        priority = int(task.get("priority", 0))
        style = "bold red" if priority >= 90 else "yellow" if priority >= 60 else "green"
        table.add_row(
            str(task.get("id", "")),
            str(priority),
            str(task.get("status", "")),
            redact_text(str(task.get("title", "")))[:70],
            str(task.get("due_at") or ""),
            str(task.get("source_id") or ""),
            style=style,
        )
    console.print(table)
