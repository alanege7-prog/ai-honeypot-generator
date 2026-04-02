"""FastAPI dependency: provides a shared EventReader singleton keyed by db_path."""
from functools import lru_cache
from src.logger.reader import EventReader


@lru_cache(maxsize=1)
def get_reader(db_path: str) -> EventReader:
    return EventReader(db_path)
