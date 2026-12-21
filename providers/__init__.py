"""
Directory providers: one module per kind of directory, all following the
contract in base.py. registry.py lists them. integrations.py turns a stored
integration into a provider object.
"""
from .base import (Cap, ConnectionResult, DirectoryGroup, DirectoryOU, DirectoryProvider,  # noqa: F401
                   DirectoryUser, ProviderError, UnsupportedOperation)
