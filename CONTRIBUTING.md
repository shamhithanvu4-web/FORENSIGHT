# Contributing to FORENSIGHT

Thank you for helping improve FORENSIGHT. Please keep contributions grounded in verifiable forensic accuracy, bounded parsing safety, and clean modular separation.

## Development Setup

```bash
git clone <repo-url>
cd forensight
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
pre-commit install
```

## Engineering & Review Gates

Before opening a pull request, all checks must pass locally:

1. **Formatting & Linting:**
   ```bash
   ruff format --check src tests scripts
   ruff check src tests scripts
   ```
2. **Static Type Checking:**
   ```bash
   python -m mypy src
   ```
3. **Tests & Branch Coverage (>= 85% overall, >= 90% core forensic modules):**
   ```bash
   python -m pytest --cov=forensight --cov-report=term-missing
   ```
4. **Dependency Vulnerability Scan:**
   ```bash
   python -m pip_audit --skip-editable
   ```
5. **Performance Regression Verification:**
   ```bash
   python scripts/benchmark.py
   ```

## Architectural Rules

- Keep `src/forensight/forensics/`, `security/`, `persistence/`, `domain/`, and `services/` strictly free of `streamlit` imports.
- Never execute uploaded files or bypass zip-bomb / XML / decompression-bomb limits.
- Never commit secrets, passwords, or private signing keys to the repository.
- Maintain clear forensic disclaimers: hashes do not prove authorship, timestamps do not prove real-world event timing, and FORENSIGHT is not an isolated malware sandbox.
