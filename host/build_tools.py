"""Offline build inputs supplied by the caller or the host tool search path."""
import os
from pathlib import Path
import shutil


def directory(variable):
    value = os.environ.get(variable)
    return Path(value) if value else None


def tool(name, variable=None, folder=None):
    value = os.environ.get(variable or name.upper().replace('.', '_'))
    if not value and folder:
        value = str(Path(folder) / (name + ('.exe' if os.name == 'nt' else '')))
    value = shutil.which(value or name)
    if not value:
        raise ValueError('Required offline build tool unavailable: ' + name)
    return str(Path(value))
