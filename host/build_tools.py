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


def entry_at_text_zero(symbols, name):
    """Read GNU objdump rows, including flags, section and size columns."""
    entries = [fields for line in symbols.splitlines()
               if (fields := line.split()) and fields[-1] in (name, '_' + name)]
    return (len(entries) == 1 and entries[0][0] == '00000000'
            and '.text' in entries[0][1:-1])
