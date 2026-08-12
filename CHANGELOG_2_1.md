# Changelog — PhishLab 2.1.0 Homograph Core

## Added

- `idna_engine.py`: IDNA2008 + UTS #46 non-transitional engine.
- `Script_Extensions` lookup dan UTS #39 resolved script set.
- `POST /api/homograph`: dedicated network-free Homograph-Core.
- `scripts/generate_homograph_dataset.py`: controlled `.test` dataset generator.
- `tests/test_idna_engine.py`: IDNA + resolved-script regression tests.
- IDNA metadata dan resolved-script evidence pada experiment/config output.
- `family_id` leakage validation.

## Changed

- App version menjadi `2.1.0-homograph-core`.
- URL IDNA normalization tidak lagi mengandalkan codec IDNA bawaan Python.
- Mixed-script classification sekarang menggunakan resolved script set.
- Docker image menjadi `phishlab:2.1.0-homograph-core`.

## Safety

Controlled generator hanya menggunakan `.test`, tidak menjalankan DNS/HTTP/WHOIS/VirusTotal, dan tidak membuat/mendaftarkan domain aktif.
