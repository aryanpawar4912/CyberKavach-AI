import os
# Append the backend/machine_learning directory (relative to repo root) to this package's search path.
backend_ml_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend", "machine_learning"))
if backend_ml_path not in __path__:
    __path__.append(backend_ml_path)