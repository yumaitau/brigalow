htmx v4.0.1, vendored from https://github.com/bigskysoftware/htmx/tree/v4.0.1/dist .

SHA-256: `a0abb04f2f45a1f89d1d4844023245537e5e6014c87b144553e0607b4cc32130`. Licence retained in htmx-LICENSE. No Node build step. htmx 4 removes eval-dependent features; indicator CSS is disabled. CSP permits same-origin scripts and connections only.

UI SDK `@ui-sdk/core` v0.1.0-beta.6 `dist/web.css`, vendored from https://registry.npmjs.org/@ui-sdk/core/-/core-0.1.0-beta.6.tgz (registry integrity `sha512-4JDArOSaTDRArUs+XXojXVNS1kf1D/aOMan6GIp8J9+cwAdijCypbClApS2jBc4SxgZbJCIDHsMlFOIPyEv8+g==`). Source: https://github.com/vercel-labs/ui.

SHA-256: `8875896ee97567435d260a81428f73cb491f6caf0b9da56b61b831b6e13ec103`. Apache-2.0 licence retained in ui-sdk-LICENSE. Stylesheet only; no UI SDK JavaScript is shipped. Templates opt in with `data-slot` attributes. Its icon masks are `data:` URLs that only load for components Brigalow does not use; CSP blocks them anyway (`img-src 'self'`).

IBM Plex Sans (variable, Latin and Latin Extended) and IBM Plex Mono (Latin, regular), from the npm packages `@fontsource-variable/ibm-plex-sans` 5.3.1 (registry integrity `sha512-q1+RXYULMId4Bi579nef8g5v1frmpfniMguOQrVzENha/xDrXlwP2WNl6hkZuNm0lLfHKHIaxVpZX85TKnaoyw==`) and `@fontsource/ibm-plex-mono` 5.3.2 (`sha512-FTiS2Eikv25AeMo5qslJhEAV4VWzREQE37VzgXCd3ekccNCGaegEhJdj+rPTvAIxNbshImF1GzOcLFQR9d6T/w==`). Served from Brigalow itself, so no page contacts another site; CSP allows `font-src 'self'`. SIL Open Font License 1.1 retained in fonts/OFL.txt.

| File | SHA-256 |
| --- | --- |
| `fonts/plex-sans-latin.woff2` | `e2291e842cf5af167122a22881a740c7f2dda7716f1e8cd76680264f4a859470` |
| `fonts/plex-sans-latin-ext.woff2` | `d160e20920ae4d6556518d352d3af27a74e9b0de3d8fe17b1c1044fc75aa2f81` |
| `fonts/plex-mono-latin.woff2` | `7ced53420784c93cecccb7c27237594f0e41e5a7990581565f0aef8eda9e9d2f` |

The word in the logo (`templates/_logo.html`) is Montserrat Bold drawn as shapes, made from `@fontsource/montserrat` 5.3.1 (SIL Open Font License 1.1). No Montserrat font file is shipped.
