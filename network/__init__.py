# Wrapper package to expose backend.network as top-level 'network' package
import os, sys
backend_path = os.path.abspath(os.path.join(os.path.dirname(__file__), 'backend', 'network'))
if backend_path not in sys.path:
    sys.path.append(backend_path)
