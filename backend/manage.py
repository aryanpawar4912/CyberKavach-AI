#!/usr/bin/env python
import os
import sys

def main():
    # Ensure backend_dir is strictly first so Django apps take precedence over root wrappers
    import types
    backend_dir = os.path.dirname(os.path.abspath(__file__))
    project_root = os.path.dirname(backend_dir)
    if backend_dir in sys.path:
        sys.path.remove(backend_dir)
    sys.path.insert(0, backend_dir)
    if project_root not in sys.path:
        sys.path.append(project_root)

    # Alias backend package so both 'network' and 'backend.network' resolve to backend_dir
    backend_pkg = types.ModuleType('backend')
    backend_pkg.__path__ = [backend_dir]
    backend_pkg.__file__ = os.path.join(backend_dir, '__init__.py')
    sys.modules['backend'] = backend_pkg

    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
    try:
        from django.core.management import execute_from_command_line
    except ImportError as exc:
        raise ImportError(
            "Couldn't import Django. Are you sure it's installed and "
            "available on your PYTHONPATH environment variable? Did you "
            "forget to activate a virtual environment?"
        ) from exc
    execute_from_command_line(sys.argv)

if __name__ == '__main__':
    main()
