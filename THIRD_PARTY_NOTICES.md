# Third-Party Notices

PhishLab menyertakan salinan data Unicode untuk reproducibility penelitian:

- Unicode Security `confusables.txt` version 17.0.0
- Unicode Character Database `Scripts.txt` version 17.0.0
- Unicode Character Database `DerivedCoreProperties.txt` version 17.0.0

Sumber resmi:

- https://www.unicode.org/reports/tr39/
- https://www.unicode.org/Public/security/latest/
- https://www.unicode.org/Public/17.0.0/ucd/

File Unicode memuat notice hak cipta dan tunduk pada Terms of Use Unicode yang tercantum di header masing-masing file. PhishLab tidak mengubah isi sumber data tersebut selain mengubah nama file untuk membekukan versi pada repository penelitian.

## idna
- Pinned dependency: `idna==3.17`
- Purpose: IDNA2008 and UTS #46 compatibility processing.
- License: BSD-3-Clause.

## regex
- Pinned dependency: `regex==2026.5.9`
- Purpose: Unicode 17.0.0 `Script_Extensions` property queries for resolved-script analysis.
- License expression: Apache-2.0 AND CNRI-Python.
