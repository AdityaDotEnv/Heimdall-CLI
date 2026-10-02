#!/usr/bin/env python3
"""
Wazuh Alert Simulator
Simulates a live Wazuh manager by tailing a real alerts.json, replaying a fixture,
generating synthetic alerts randomly, or allowing interactive manual generation.
"""

import argparse
import json
import logging
import random
import time
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

try:
    from rich.console import Console
    from rich.prompt import Prompt
    console = Console()
except ImportError:
    print("Error: 'rich' library is required. Run 'pip install rich'")
    sys.exit(1)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

SEVERITIES = ["critical", "high", "medium", "low", "informational"]
CATEGORIES = ["brute-force", "port-scan", "exfil", "malware", "lateral-movement", "policy-violation"]

def generate_alert(category: str, severity: str) -> dict:
    return {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule": {
            "id": str(random.randint(1000, 9999)),
            "level": {"critical": 12, "high": 9, "medium": 5, "low": 3, "informational": 1}[severity],
            "description": f"Simulated {category} alert",
            "mitre": {
                "tactic": ["Simulated Tactic"],
                "id": ["T1110"]
            }
        },
        "agent": {
            "id": "001",
            "name": "simulated-agent"
        },
        "manager": {
            "name": "simulated-manager"
        },
        "data": {
            "srcip": f"192.168.1.{random.randint(10, 250)}",
            "dstip": f"10.0.0.{random.randint(10, 250)}",
            "dstuser": f"user{random.randint(1, 10)}"
        },
        "decoder": {
            "name": "json"
        },
        "location": "simulated-location",
        "full_log": "Simulated raw log payload"
    }

def tail_file(source: Path, output: Path, rate: float):
    if not source.exists():
        console.print(f"[red]Source file {source} not found[/red]")
        sys.exit(1)
    with source.open('r') as src, output.open('a') as dest:
        src.seek(0, 2)
        console.print(f"[green]Tailing {source}...[/green]")
        while True:
            line = src.readline()
            if not line:
                time.sleep(1 / rate if rate > 0 else 0.1)
                continue
            dest.write(line)
            dest.flush()
            console.print(f"[dim]Copied 1 line to {output}[/dim]")

def replay_file(source: Path, output: Path, rate: float):
    if not source.exists():
        console.print(f"[red]Source file {source} not found[/red]")
        sys.exit(1)
        
    with source.open('r') as src, output.open('a') as dest:
        try:
            data = json.load(src)
            if isinstance(data, dict) and "alerts" in data:
                data = data["alerts"]
        except json.JSONDecodeError:
            # Maybe it's a JSONL file?
            src.seek(0)
            data = [json.loads(line) for line in src if line.strip()]
            
        for idx, item in enumerate(data):
            dest.write(json.dumps(item) + "\n")
            dest.flush()
            console.print(f"[green]Replayed alert {idx+1}/{len(data)}[/green]")
            if rate > 0:
                time.sleep(1 / rate)

def interactive_mode(output: Path):
    console.print("[bold cyan]Interactive Alert Simulator[/bold cyan]")
    
    # Try to use questionary if available, otherwise rich prompt
    try:
        import questionary
        use_questionary = True
    except ImportError:
        use_questionary = False

    while True:
        try:
            if use_questionary:
                cat = questionary.select("Select category", choices=CATEGORIES + ["quit"]).ask()
                if cat == "quit" or cat is None:
                    break
                sev = questionary.select("Select severity", choices=SEVERITIES, default="high").ask()
                if sev is None:
                    break
                count_str = questionary.text("Count", default="1").ask()
                if count_str is None:
                    break
            else:
                cat = Prompt.ask("Select category", choices=CATEGORIES + ["quit"])
                if cat == "quit":
                    break
                sev = Prompt.ask("Select severity", choices=SEVERITIES, default="high")
                count_str = Prompt.ask("Count", default="1")
            
            try:
                count = int(count_str)
            except ValueError:
                console.print("[red]Invalid count[/red]")
                continue
                
            with output.open('a') as dest:
                for _ in range(count):
                    alert = generate_alert(cat, sev)
                    dest.write(json.dumps(alert) + "\n")
                console.print(f"[green]Appended {count} {sev} {cat} alert(s) to {output}[/green]")
        except (KeyboardInterrupt, EOFError):
            break

def synthetic_mode(output: Path, rate: float):
    console.print(f"[bold cyan]Synthetic continuous mode[/bold cyan] (rate={rate}/s)")
    try:
        with output.open('a') as dest:
            while True:
                cat = random.choice(CATEGORIES)
                sev = random.choices(SEVERITIES, weights=[5, 10, 20, 30, 35])[0]
                alert = generate_alert(cat, sev)
                dest.write(json.dumps(alert) + "\n")
                dest.flush()
                console.print(f"[dim]Generated {sev} {cat} alert[/dim]")
                if rate > 0:
                    time.sleep(1 / rate)
    except KeyboardInterrupt:
        console.print("\n[dim]Stopping synthetic generation[/dim]")

def main():
    parser = argparse.ArgumentParser(description="Wazuh Alert Simulator")
    parser.add_argument("--output", type=Path, default=Path("/tmp/alerts.json"), help="Output file path")
    parser.add_argument("--rate", type=float, default=1.0, help="Alerts per second (for synthetic/replay)")
    
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--live", type=Path, help="Tail an existing Wazuh alerts.json")
    group.add_argument("--replay", type=Path, help="Replay alerts from a fixture JSON file")
    group.add_argument("--interactive", action="store_true", help="Interactive TUI menu")
    group.add_argument("--synthetic", action="store_true", help="Random continuous generation")
    
    args = parser.parse_args()
    
    args.output.parent.mkdir(parents=True, exist_ok=True)
    console.print(f"[bold]Outputting to:[/bold] {args.output}")
    
    if args.live:
        tail_file(args.live, args.output, args.rate)
    elif args.replay:
        replay_file(args.replay, args.output, args.rate)
    elif args.interactive:
        interactive_mode(args.output)
    elif args.synthetic:
        synthetic_mode(args.output, args.rate)

if __name__ == "__main__":
    main()
