"""Pinned native tmux3.8 semantic adapter; CPU addresses are never payload data."""
from .exporter import export_owned
from .constructor import construct_owned
from .importer import import_owned
from .validation import validate, validate_rows
from .memory import TmuxStateError

ADAPTER_ID = 'tmux-3.8'
SCHEMA_VERSION = 1
CAPABILITIES = {
    'sessions_windows_panes': True,
    'ordinary_layouts': True,
    'all_allocated_grid_cells': True,
    'scrollback_and_saved_screens': True,
    'options_and_environments': True,
    'key_bindings_and_paste_buffers': True,
    'active_clients': False,
    'active_pane_modes': False,
    'floating_zoomed_linked_grouped_windows': False,
    'hyperlinks_and_images': False,
    'pending_terminal_io_and_requests': False,
    'active_timers_or_external_jobs': False,
    'monitored_hooks': False,
    'marked_panes': False,
    'source_inferior_calls': False,
    'target_activation': False,
}

__all__ = ['ADAPTER_ID', 'SCHEMA_VERSION', 'CAPABILITIES', 'export_owned', 'construct_owned',
           'import_owned', 'validate', 'validate_rows', 'TmuxStateError']
