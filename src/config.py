"""Central configuration: loads all process settings from the environment (via .env)."""
import os
from dotenv import load_dotenv

load_dotenv()

API_KEY: str = os.environ["API_KEY"]
DB_PATH: str = os.environ.get("DB_PATH", "honeypot.db")
SSH_PORT: int = int(os.environ.get("SSH_PORT", "2222"))
DASHBOARD_HOST: str = os.environ.get("DASHBOARD_HOST", "127.0.0.1")
DASHBOARD_PORT: int = int(os.environ.get("DASHBOARD_PORT", "8000"))
