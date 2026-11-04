"""ASGI entry point for a single process/container; secrets come from its environment."""
from .app import create_app

app = create_app()
