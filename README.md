# FarmaPlus: barnatore online për testim me Burp Suite

**Opsioni A** (aplikacion i ndërtuar me agjentë AI), lënda Siguria në Internet, FIEK.
Aplikacioni është lokal dhe i ndërtuar qëllimisht me cenueshmëri. Dëgjon vetëm në `127.0.0.1`. Mos e hostoni në internet.
Të gjitha të dhënat janë fiktive.

## Nisja

```
pip install -r requirements.txt
python app.py                          # modi i cenueshëm  -> http://127.0.0.1:5000
py app.py                              # i njëjti, në Windows (kur `python` hap Microsoft Store-in)
SECURE_MODE=1 python app.py            # modi i rregulluar (Linux/macOS)
$env:SECURE_MODE=1; py app.py          # modi i rregulluar (Windows PowerShell)
```

Në PowerShell, para se ta ktheni në modin e cenueshëm: `Remove-Item Env:SECURE_MODE`

Udhëzuesi i plotë i testimit me Burp Suite, test për test, është te [`UDHEZUES_TESTIMI.md`](UDHEZUES_TESTIMI.md).

Databaza SQLite `farmaplus.db` krijohet nga e para në **çdo nisje**. Kështu çdo demonstrim fillon nga e njëjta gjendje
(p.sh. V12 e ndryshon rolin e Dafinës; pas rinisjes ajo është përsëri klient).

| Përdoruesi | Fjalëkalimi | Roli | user_id |
|------------|-------------|------|---------|
| `dafina` | `dafina123` | klient | 1 |
| `besnik` | `besnik123` | klient | 2 |
| `vesa` | `vesa123` | farmacist | 3 |

## Rrjedha e biznesit që testohet

Blerja kalon nëpër këto faza: katalogu, hapi 1 (vetëm për barnat me recetë: verifikimi i recetës), `POST /checkout`, konfirmimi dhe në fund lista e porosive.
Sjellja normale:

- çmimi merret nga katalogu
- sasia është 1…`max_qty`
- kuponi `MIRESEVINI10` vlen vetëm një herë për klient
- barnat me recetë shiten vetëm pas verifikimit të një recete të aprovuar nga farmacisti
- secili klient sheh vetëm porositë dhe recetat e veta
- vetëm farmacisti aprovon recetat dhe ndryshon çmimet
- receta e letrës ngarkohet vetëm si PDF, JPG ose PNG

## Faqet dhe API-të

| Rruga | Përshkrimi |
|-------|------------|
| `/login`, `/logout` | Kyçja / dalja |
| `/shop?q=` | Katalogu me kërkim |
| `/produkt/{id}/receta` | Hapi 1 për barnat me recetë |
| `POST /checkout` | Krijimi i porosisë (`product_id`, `price`, `quantity`, `coupon`) |
| `/porosite`, `/porosite/{id}` (të dhënat nga `GET /api/porosite/{id}`) | Porositë |
| `/recetat`, `/recetat/{id}` (të dhënat nga `GET /api/recetat/{id}`) | Recetat elektronike |
| `/recetat/ngarko`, `/uploads/{emri}` | Ngarkimi i recetës së letrës dhe shikimi i skedarit |
| `/profili` (përmes `GET/PUT /api/profili`, JSON) | Profili |
| `/admin`, `POST /admin/recetat/{id}/aprovo`, `POST /admin/produktet/{id}/cmimi` | Paneli i farmacistit |

## Cenueshmëritë

Lista e plotë, e shkruar para testimit, me hipotezat, OWASP/CWE/WSTG dhe rregullimet, është te
**[VULNERABILITIES.md](VULNERABILITIES.md)**. Përmbledhja:

| ID | Ku | Çka |
|----|----|-----|
| V1 | `GET /api/recetat/{id}` | IDOR te recetat |
| V2 | `POST /checkout` | Çmimi dhe sasia nga klienti |
| V3 | `GET /api/porosite/{id}` | IDOR te porositë (adresa, telefoni) |
| V4 | `/admin`, `/admin/...` | Klienti kryen veprime të farmacistit |
| V5 | `POST /checkout` `coupon` | Kuponi njëpërdorimësh përdoret disa herë |
| V6 | `POST /checkout` | Kapërcehet hapi i verifikimit të recetës |
| V7 | `Set-Cookie` | Cookie pa HttpOnly / SameSite / Secure |
| V8 | `/logout` | Cookie i vjetër pranohet pas daljes |
| V9 | `/shop?q=` | Input i reflektuar pa escaping |
| V10 | `/shop?q=` | SQL injection |
| V11 | të gjitha | Mungojnë header-at e sigurisë; gabimet zbulojnë versionet |
| V12 | `PUT /api/profili` | Mass assignment (`"role":"farmacist"`) |
| V13 | `POST /recetat/ngarko` | Pranohet çdo lloj skedari si recetë (p.sh. `receta.html`) |
| U1–U3 | | Gjetjet jashtë listës: CSRF, pa kufizim tentimesh, çelës sekret në kod |

Me `SECURE_MODE=1` rregullohen të gjitha. Shiriti lart në aplikacion tregon modin aktiv.

## Verifikimi dhe shtojca HTTP

```
python tests/verify.py                       # pritet: V1–V13 VULNERABLE, N1–N6 NEGATIVE
$env:SECURE_MODE=1; python tests/verify.py   # pritet: V1–V13 FIXED
python tests/capture_raw.py > docs/raw_http_vuln.txt   # me serverin e nisur; cookie-t maskohen
```

`docs/raw_http_vuln.txt` dhe `docs/raw_http_secure.txt` janë kërkesat dhe përgjigjet reale për shtojcën e raportit.
`PROMPTS.md` përmban prompt-et e agjentit AI.

Fotot e produkteve janë te `static/img/produkte/<id>.png` (p.sh. `1.png` për Paracetamolin). Janë kuti 3D të vizatuara për këtë projekt, me emrat e produkteve fiktive të FarmaPlus, pa marka reale. Kur mungon fotoja, katalogu shfaq ikonën.

## Ndarja e punës

| Anëtari | Pjesa në raport | Testet në Burp (screenshot-e) |
|---------|-----------------|-------------------------------|
| Elsa Shaqiri | Abstrakti, Hyrja, 3.1–3.3, bashkimi final | T7, T11, N5 (Proxy, Site map) |
| Endri Sojeva | 3.4 Konfigurimi dhe Scope, 3.5 Rrjedha e blerjes | T2, T5, T6 (Proxy Intercept, Repeater) |
| Enesa Buja | 3.6 Zinxhirët e moduleve, 3.7 IDOR + Comparer | T1, T3, T4 (Repeater, Comparer) |
| Era Kërçeli | 3.8 Intruder dhe Decoder, 3.9 Testet e tjera | T8, T9, T10, T13, U2 (Intruder, Decoder, Repeater) |
| Era Popova | 3.10–3.13 Rreziku, ritestimi, IV. Konkluzionet | T12, N1, N7 (Decoder, Sequencer), ritestimi |
