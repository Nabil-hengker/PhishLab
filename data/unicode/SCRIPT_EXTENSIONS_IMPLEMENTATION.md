# Script_Extensions implementation note

PhishLab 2.1 evaluates Unicode `Script_Extensions` through the pinned Python package `regex==2026.5.9`, whose upstream documentation states Unicode 17.0.0 support. This keeps Script_Extensions aligned with the vendored Unicode 17 UTS #39 data.

The resolved-script algorithm is implemented in `homograph_engine.py` and follows UTS #39 section 5.1 augmented script sets and intersection semantics.

Canonical source: Unicode 17 `ScriptExtensions.txt` under `Public/17.0.0/ucd/` on unicode.org.
