# Getting started

Use Python 3.11 or later on a POSIX system. From the repository root:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
```

Run the severity example. It prints `HIGH`.

```sh
python src/severity_example.py
```

Run the checks:

```sh
ruff check cli src tests
mypy --strict cli src
python -m pytest
bandit -r cli -s B404,B603
```

See the [README](../README.md) for scanner requirements and CLI examples.
