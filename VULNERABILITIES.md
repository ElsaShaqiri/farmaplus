# Lista e cenueshmërive të planifikuara (para testimit)

Opsioni A: aplikacion i ndërtuar me agjentë AI. Kjo listë është shkruar **para testimit me Burp Suite**.
Për secilën pikë kemi shkruar hipotezën dhe rezultatin që presim. Pastaj Burp e konfirmon ose e hedh poshtë secilën pikë
(tabela e testeve T1–T13 në raport). Gjetjet që dolën gjatë testimit dhe që nuk ishin në listë janë veçmas, te
[Gjetjet jashtë listës](#gjetjet-jashtë-listës-u1u3).

Të gjitha rregullimet janë në `app.py`, me komentin `RREGULLIMI Vx`, dhe aktivizohen me `SECURE_MODE=1`.

| ID | Kategoria | OWASP Top 10:2025 / CWE | WSTG | Endpoint-i | Hipoteza (çka presim) | Rregullimi (SECURE_MODE) |
|----|-----------|-------------------------|------|------------|------------------------|--------------------------|
| V1 | Autorizimi | A01 Broken Access Control, CWE-639 | ATHZ-04 | `GET /api/recetat/{id}` | Dafina (klient) e lexon recetën 2402 të Besnikut duke ndryshuar ID-në | Kontrollohet pronari (ose roli farmacist); përndryshe 404 |
| V2 | Logjika e biznesit | A06 Insecure Design, CWE-602, CWE-20 | BUSL-01 | `POST /checkout` | Serveri e pranon `price` nga klienti dhe `quantity` negative ose mbi kufi | Çmimi merret nga DB; sasia 1…`max_qty`, përndryshe 400 |
| V3 | Autorizimi | A01, CWE-639 | ATHZ-04 | `GET /api/porosite/{id}` | Dafina e sheh porosinë 5001 të Besnikut, me adresën dhe telefonin | Kontrollohet pronari; përndryshe 404 |
| V4 | Autorizimi (rol) | A01, CWE-862 | ATHZ-03 | `GET /admin`, `POST /admin/recetat/{id}/aprovo`, `POST /admin/produktet/{id}/cmimi` | Klienti i thërret veprimet e farmacistit (aprovon recetën e vet, sheh të gjitha porositë) | Kontrollohet roli `farmacist`; përndryshe 403 |
| V5 | Logjika e biznesit | A06, CWE-837 | BUSL-05 | `POST /checkout` (`coupon`) | Kuponi njëpërdorimësh `MIRESEVINI10` pranohet më shumë se një herë | Kontrollohet tabela `coupon_uses`; përndryshe 400 |
| V6 | Logjika e biznesit | A06, CWE-841 | BUSL-06 | `POST /checkout` (barna me recetë) | Hapi 1 (verifikimi i recetës) mund të kapërcehet duke dërguar direkt hapin 2 | Hapi 2 kërkon flamurin `rx_verified` në sesion; përndryshe 400 |
| V7 | Sesioni | A02 Security Misconfiguration, CWE-1004, CWE-1275 | SESS-02 | `POST /login` (`Set-Cookie`) | Cookie `session` vjen pa `HttpOnly`, pa `SameSite` dhe pa `Secure` | `HttpOnly`, `SameSite=Lax`, `Secure` me HTTPS, jetëgjatësi 30 min |
| V8 | Sesioni | A07 Authentication Failures, CWE-613 | SESS-06 | `GET /logout` | Cookie i kopjuar para daljes pranohet edhe pas daljes | Sesioni ruhet në DB (`sessions`) dhe fshihet në dalje; pastaj 401 |
| V9 | Validimi i input-it | A05 Injection, CWE-79 | INPV-01 | `GET /shop?q=` | Shenja e padëmshme `test123<b>` kthehet në HTML pa escaping | Jinja autoescape (`{{ q }}` pa `|safe`) + CSP |
| V10 | Validimi i input-it | A05 Injection, CWE-89 | INPV-05 | `GET /shop?q=` | Apostrofi `'` shkakton gabim SQL; `x' OR 1=1 --` shfaq produktin e fshehur (`active=0`) | Query me parametra (`LIKE ?`) |
| V11 | Konfigurimi | A02, CWE-693, CWE-209, CWE-200 | CONF-14, ERRH-01 | të gjitha përgjigjet; faqja e gabimit 500 | Mungojnë CSP / X-Frame-Options / nosniff; `Server` dhe faqja e gabimit zbulojnë Werkzeug, Python dhe query-n SQL | Header-at e sigurisë; `Server: FarmaPlus`; mesazh i përgjithshëm gabimi |
| V12 | API | A01, CWE-915 (OWASP API3:2023) | ATHZ-03 | `PUT /api/profili` (JSON) | Fusha shtesë `"role":"farmacist"` në JSON pranohet (mass assignment) | Lejohen vetëm `name`, `email`, `phone`, `address`; përndryshe 400 |
| V13 | Ngarkimi i skedarëve | A06 Insecure Design, CWE-434 | BUSL-08, BUSL-09 | `POST /recetat/ngarko`, `GET /uploads/{emri}` | Klienti ngarkon `receta.html` (`text/html`) në vend të PDF ose foto; serveri e pranon dhe e kthen si faqe HTML në të njëjtin origin | Lejohen vetëm PDF, JPG, PNG sipas përmbajtjes (magic bytes); kufi 2 MB; emër i rastësishëm në disk; skedari shihet vetëm nga pronari ose farmacisti dhe shkarkohet si attachment |

V13 u shtua më vonë, me prompt-in 4 (shih `PROMPTS.md`), por edhe ajo u shkrua si hipotezë para se të testohej me Burp.

Kategoritë e mbuluara: Autorizimi (4), Logjika e biznesit (3), Sesioni (2), Validimi i input-it (2), Konfigurimi (1),
API (1), Ngarkimi i skedarëve (1). Kërkesa ishte ≥10 cenueshmëri nga ≥3 kategori.

## Gjetjet jashtë listës (U1–U3)

Këto i vumë re gjatë testimit dhe rishikimit të kodit. Nuk ishin në listën e mësipërme, prandaj raportohen veçmas.
Edhe këto janë rregulluar në `SECURE_MODE`.

| ID | Kategoria | OWASP / CWE | Si u gjet | Rregullimi |
|----|-----------|-------------|-----------|------------|
| U1 | Sesioni / CSRF | A01, CWE-352 (WSTG-SESS-05) | Te Proxy: format `POST /checkout`, `/admin/...` nuk kanë asnjë token CSRF | Token CSRF në sesion, në çdo formë dhe në header-in `X-CSRF-Token` për API-në |
| U2 | Autentifikimi | A07, CWE-307 (WSTG-ATHN-03) | Te Intruder: 6+ tentime të gabuara kyçjeje pa asnjë kufizim | Bllokim 5 minuta pas 5 tentimeve të gabuara (429) |
| U3 | Kriptografia | A04 Cryptographic Failures, CWE-321 | Rishikim i kodit: `secret_key` i shkruar në `app.py` dhe në repository; kushdo me repository-n mund ta falsifikojë cookie-n | Çelësi merret nga `FARMAPLUS_SECRET` ose gjenerohet rastësisht në nisje |

## Testet negative (çka u kontrollua dhe nuk u gjet cenueshmëri)

| ID | Testi | Mekanizmi që e ndali |
|----|-------|----------------------|
| N1 | Cookie i dekoduar në Decoder, i ndryshuar (`user_id=2`, `role=farmacist`) dhe i ridërguar | Nënshkrimi HMAC i cookie-t (itsdangerous) nuk përputhet, kështu që sesioni refuzohet (401) |
| N2 | SQLi në kyçje: `password=' OR '1'='1` | Query me parametra dhe krahasim i hash-it të fjalëkalimit |
| N3 | `GET /api/recetat/2401` pa cookie | Kontrolli i autentifikimit në API (401) |
| N4 | `GET /api/recetat/9999` | ID që nuk ekziston kthen 404, pa gabim serveri |
| N5 | A ndryshon cookie i sesionit pas kyçjes (session fixation) | `session.clear()` dhe `sid` i ri në çdo kyçje |
| N6 | Hapi 1 me recetë në pritje (2404) | Serveri kontrollon statusin `aprovuar` dhe barnin e recetës |
| N7 | Sequencer mbi `csrf_token` (SECURE_MODE) | `secrets.token_urlsafe(32)`, gjenerator kriptografik |

Verifikimi automatik i të gjitha rreshtave: `python tests/verify.py` dhe `SECURE_MODE=1 python tests/verify.py`.
