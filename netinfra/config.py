import os
import yaml
from dataclasses import dataclass, field
from typing import List


@dataclass
class Config:
    subnets: List[str] = field(default_factory=list)
    output_dir: str = "output"
    history_dir: str = "history"
    nmap_args: str = "-T4 -F"
    nmap_path: str = "nmap"
    arp_timeout: int = 3
    max_workers: int = 20
    arp_only: bool = False
    oui_file: str = ""

    use_snmp: bool = False
    snmp_targets: List[str] = field(default_factory=list)
    snmp_communities: List[str] = field(default_factory=lambda: ["public"])
    use_ssh: bool = False
    ssh_devices: List[dict] = field(default_factory=list)

    notify_webhook: str = ""
    notify_telegram_bot: str = ""
    notify_telegram_chat: str = ""

    webapp_port: int = 8080
    verbose: bool = False


def load_config(path: str = "config.yaml") -> Config:
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        known = {k for k in Config.__dataclass_fields__}
        data = {k: v for k, v in data.items() if k in known}
        return Config(**data)
    return Config()