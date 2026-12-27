"""Reviewed teammate algorithms, kept beside (not inside) the baseline modules.

The v6.2 tree keeps its algorithms flat under ``agentguard/core/``. This package
holds only the selectively migrated teammate-2 candidate; the baseline
``existing-v5`` reviewer and everything it imports stay where they are and are
not re-exported here. Importing this package registers nothing: registration is
an explicit act of a trusted composition root (see ``agentguard.core.team_algorithms``).
"""
