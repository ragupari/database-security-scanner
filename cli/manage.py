# cli/manage.py

import typer
import asyncio
from rich.console import Console
from rich.table import Table

from classes.ConcreteDBMSs.PostgresSQLDatabaseManagementSystem import PostgresSQLDatabaseManagementSystem

app = typer.Typer(help="Database Audit Management CLI")

SUPPORTED_ENGINES = {
    "postgresql": PostgresSQLDatabaseManagementSystem,
    # "mysql": MySQLDatabaseManagementSystem,
    # "mssql": MSSQLDatabaseManagementSystem,
}

console = Console()

@app.command("collectnormalgrants")
def collect_normal_grants_cmd(
    database_engine: str = typer.Argument(..., help="Database engine name (e.g., postgresql)"),
    output_file: str = typer.Option("normal_grants.json", help="Output file for baseline grants")
):
    """
    Collect default (baseline) grants from the given database engine and save as JSON.
    """

    # ✅ Validate engine
    engine = database_engine.lower()
    if engine not in SUPPORTED_ENGINES:
        typer.echo(f"❌ Unsupported database engine: {database_engine}")
        typer.echo(f"✅ Supported engines: {', '.join(SUPPORTED_ENGINES.keys())}")
        raise typer.Exit(code=1)

    async def run():
        # Instantiate and connect
        db_class = SUPPORTED_ENGINES[engine]
        dbms = db_class()

        # Need to load connection info from env vars or config in the future
        from schemas.requests import ConnectionIn
        conn_info = ConnectionIn(
            user="vulnuser",
            password="12345",
            host="localhost",
            port=5433,
            database="vuln_db"
        )

        try:
            await dbms.connect_with_password(**conn_info.__dict__)
            await dbms.collect_normal_grants(output_file)
        except Exception as e:
            typer.echo(f"❌ Error during baseline collection: {e}")
        finally:
            await dbms.close_connection()

    asyncio.run(run())

@app.command("contributors")
def contributors():
    """
    Display the contributors of this audit tool project.
    Optionally filter by the related database engine.
    """

    contributors_list = [
        {"name": "Parishith Ragumar", "role": "Core Developer"},
        {"name": "Varun Poobalaraja", "role": "Core Developer"},
        {"name": "Ganamoorthy Suriya", "role": "Core Developer"},
    ]

    table = Table(title=f"Project Contributors")

    table.add_column("Name", style="cyan", no_wrap=True)
    table.add_column("Role", style="magenta")

    for contributor in contributors_list:
        table.add_row(contributor["name"], contributor["role"])

    console.print(table)

    console.print(f"\n✨ [bold yellow]Project active since[/bold yellow] [bold cyan]{2025}[/bold cyan]")

if __name__ == "__main__":
    app()
