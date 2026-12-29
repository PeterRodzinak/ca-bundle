# ca-bundle

Podpísaný zoznam koreňových certifikátov Mozilly pre zariadenia s ESP-IDF.

Raz za týždeň ho GitHub Actions stiahne z [curl.se](https://curl.se/docs/caextract.html) a z [CCADB](https://wiki.mozilla.org/CA/Included_Certificates). Ponechá certifikáty, ktoré sú v oboch zdrojoch, a výsledok podpíše (ECDSA P-256).

- `dist/manifest.bin`: čas vydania, SHA-256 zoznamu a podpis. Vydáva sa každý týždeň, aj keď sa zoznam nezmenil.
- `dist/bundle.bin`: zoznam pre `esp_crt_bundle_set()`.
- `public_key.pem`: verejný kľúč na overenie podpisu. Súkromný je iba v tajomstve `SIGNING_KEY`.

Formát je popísaný v [build.py](build.py). Certifikáty sú z Mozilla CA Certificate Program (MPL 2.0).
