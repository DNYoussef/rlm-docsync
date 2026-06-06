# Connascence Scan Summary

- Project: `rlm-docsync`
- Path: `D:\Projects\rlm-docsync`
- Git branch: `main`
- Git commit: `b302b193436d8f37689c5062970929c2fc1e1ef3`
- Dirty before scan: `False`
- Scan succeeded: `True`
- Python files staged: `20`

## Commands Run
- `C:\Python312\python.exe -m analyzer C:\Users\17175\Desktop\_SCRATCH\connascence-portfolio-scan-2026-06-06\raw-results\rlm-docsync\mirror --format json --output C:\Users\17175\Desktop\_SCRATCH\connascence-portfolio-scan-2026-06-06\raw-results\rlm-docsync\connascence.raw.json --no-duplication --compliance-threshold 0 --max-god-objects 999999` (exit 0)
- `connascence_portfolio_runner.py generate-sarif-from-json D:\Projects\rlm-docsync\docs\connascence\scan-2026-06-06\connascence.json` (exit 0)
- `C:\Python312\python.exe -m analyzer.ast_engine --path C:\Users\17175\Desktop\_SCRATCH\connascence-portfolio-scan-2026-06-06\raw-results\rlm-docsync\mirror --analyzer god_object --output C:\Users\17175\Desktop\_SCRATCH\connascence-portfolio-scan-2026-06-06\raw-results\rlm-docsync\god-object.raw.json` (exit 0)

## Counts By Severity

- low: 383
- medium: 28
- critical: 3

## Counts By Type

- connascence_of_meaning: 338
- CoV: 48
- connascence_of_convention: 14
- connascence_of_execution: 8
- god_object: 3
- CoP: 3

## Top Files

- `D:\Projects\rlm-docsync\src\rlm_docsync\runner.py`: 142
- `D:\Projects\rlm-docsync\src\rlm_docsync\evidence.py`: 80
- `D:\Projects\rlm-docsync\src\rlm_docsync\sanitization.py`: 77
- `D:\Projects\rlm-docsync\src\rlm_docsync\cli.py`: 35
- `D:\Projects\rlm-docsync\src\rlm_docsync\manifest.py`: 33
- `D:\Projects\rlm-docsync\src\rlm_docsync\claims.py`: 31
- `D:\Projects\rlm-docsync\src\rlm_docsync\adapters\code.py`: 9
- `D:\Projects\rlm-docsync\src\rlm_docsync\adapters\markdown.py`: 5
- `D:\Projects\rlm-docsync\cli\main.py`: 2

## Top 10 Actionable Findings

1. `D:\Projects\rlm-docsync\src\rlm_docsync\sanitization.py:15` - Class 'PIIShieldSanitizer' is a God Object (unknown context): Very low cohesion (0.16)
2. `D:\Projects\rlm-docsync\src\rlm_docsync\runner.py:49` - Class 'NightlyRunner' is a God Object (business_logic context): Low cohesion (0.34) in business logic class
3. `D:\Projects\rlm-docsync\src\rlm_docsync\evidence.py:20` - Class 'DocEvidencePack' is a God Object (data_model context): Very low cohesion (0.36)
4. `D:\Projects\rlm-docsync\src\rlm_docsync\sanitization.py:164` - Complex exception flow coupling: 6 exception handlers
5. `D:\Projects\rlm-docsync\src\rlm_docsync\runner.py:318` - Complex exception flow coupling: 8 exception handlers
6. `D:\Projects\rlm-docsync\src\rlm_docsync\manifest.py:232` - Excessive side effect coupling: 10 side-effect operations
7. `D:\Projects\rlm-docsync\src\rlm_docsync\cli.py:25` - Complex exception flow coupling: 6 exception handlers
8. `D:\Projects\rlm-docsync\src\rlm_docsync\cli.py:59` - Excessive side effect coupling: 14 side-effect operations
9. `D:\Projects\rlm-docsync\src\rlm_docsync\adapters\code.py:37` - Complex exception flow coupling: 18 exception handlers
10. `D:\Projects\rlm-docsync\src\rlm_docsync\runner.py:1` - Inconsistent function naming: mixed snake_case and camelCase

## Tool Limitations

- Connascence currently analyzes Python files only; non-Python coupling is not covered.
- Source-bearing fields and literal values were stripped or redacted before writing artifacts.
- Excluded directories and sensitive data patterns were not staged into the scan mirror.

## Next Cleanup Recommendations

### 1. Quick Wins
- Replace repeated or magic literals with named constants or configuration keys.

### 2. Medium Refactors
- Convert high-parameter functions to keyword-only APIs or parameter objects.
- Start with the top files by violation count and keep each change behavior-preserving.

### 3. Large Architectural Work
- Split god objects into cohesive classes around stable domain responsibilities.
- Use module or service boundaries to isolate recurring high-count hotspots.
