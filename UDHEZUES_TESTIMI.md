# Udhëzues testimi: FarmaPlus me Burp Suite

Ky udhëzues tregon hap pas hapi si niset aplikacioni, si konfigurohet Burp Suite dhe si bëhet secili test i raportit (T1–T13, U1–U3, N1–N7), si dhe ritestimi pas rregullimit. Rezultatet e pritura janë ato që i kemi kapur në `docs/raw_http_vuln.txt` dhe `docs/raw_http_secure.txt`. Nëse diçka del ndryshe, shënojeni ashtu siç del, mos e ndryshoni në raport.

Testoni vetëm në kompjuterin tuaj (`127.0.0.1`). Asnjë test nuk bëhet ndaj ndonjë sajti tjetër.

---

## 1. Çka ju duhet

| Vegla | Ku merret |
|---|---|
| Python 3.12 ose më i ri | python.org |
| Burp Suite Community Edition (në raport: v2026.11.2) | portswigger.net/burp/communitydownload |
| Kodi i projektit | `git clone https://github.com/ElsaShaqiri/farmaplus.git` (pasi të jeni ftuar si bashkëpunëtor) |

Llogaritë e testit (të gjitha fiktive):

| Përdoruesi | Fjalëkalimi | Roli |
|---|---|---|
| dafina | dafina123 | klient, user_id 1 |
| besnik | besnik123 | klient, user_id 2 |
| vesa | vesa123 | farmaciste, user_id 3 |

## 2. Nisja e aplikacionit

Në PowerShell, brenda dosjes `farmaplus`. Në Windows përdorni `py` dhe jo `python`: në disa kompjutera `python` hap Microsoft Store-in në vend të Python-it.

Së pari hyni në dosjen e projektit (pa këtë, `py app.py` jep gabimin *can't open file … app.py*):

```powershell
cd "$env:USERPROFILE\Desktop\FarmaPlus\farmaplus"
```

```powershell
py -m pip install -r requirements.txt
```

**Modi i cenueshëm** (për testet T1–T13 dhe U1–U2):

```powershell
py app.py
```

**Modi i rregulluar** (për ritestimin):

```powershell
$env:SECURE_MODE=1; py app.py
```

Kthimi në modin e cenueshëm në të njëjtën dritare PowerShell:

```powershell
Remove-Item Env:SECURE_MODE
```

Shiriti lart në aplikacion tregon modin: **LAB · I CENUESHËM** ose **SECURE_MODE**. Aplikacioni ndalet me `Ctrl+C`.

**Kujdes:** databaza dhe skedarët e ngarkuar krijohen nga e para në çdo nisje. Nëse një test e ndryshon gjendjen (p.sh. T4 e aprovon recetën 2404, T12 e bën Dafinën farmaciste, T5 e përdor kuponin), rinisni aplikacionin dhe gjithçka kthehet si në fillim.

## 3. Konfigurimi i Burp Suite

1. **Projekti:** nisni Burp Suite Community, zgjidhni *Temporary project in memory*, pastaj *Use Burp defaults* dhe **Start Burp**.
2. **Proxy listener:** te **Proxy → Proxy settings → Proxy listeners** duhet të jetë `127.0.0.1:8080` me statusin *Running*.
3. **Shfletuesi:** te **Proxy → Intercept** klikoni **Open browser**. Ky është Burp's browser: proxy-n dhe certifikatën i ka të vendosura vetë, nuk duhet të konfiguroni asgjë.
4. **Intercept:** mbajeni **Intercept off**. E ndizni vetëm kur testi e kërkon (T2).
5. **Scope:** në Burp's browser hapni `http://127.0.0.1:5000`. Te **Target → Site map**, klikoni me të djathtën mbi `http://127.0.0.1:5000` → **Add to scope**, dhe pranoni që trafiku jashtë scope-it të mos ruhet.
6. **Site map:** shfletoni të gjitha faqet me të tri llogaritë:
   - si **dafina** dhe **besnik**: Katalogu, Recetat e mia (hapni një recetë), Porositë (hapni një porosi), Profili, faqja e ngarkimit të recetës (pa blerë asgjë: blerjet bëhen te testet, që numrat e porosive të dalin si në raport);
   - si **vesa**: Paneli i farmacistit.

   Te **Target → Site map**, me filtrin *Show only in-scope items*, duhet të shihen edhe API-të `/api/recetat/{id}`, `/api/porosite/{id}`, `/api/profili` dhe veprimet `/admin/recetat/{id}/aprovo`, `/admin/produktet/{id}/cmimi`. **Screenshot:** `sitemap`.

Shkurtesat që përdoren shpesh: **Ctrl+R** = Send to Repeater, **Ctrl+I** = Send to Intruder. Te Repeater, **Send** e dërgon kërkesën. Për t'i krahasuar dy përgjigje: me të djathtën mbi përgjigje → **Send to Comparer (response)**, pastaj te Comparer → **Words**.

## 4. Kapja e rrjedhës (3.5 në raport)

- **Kyçja:** kyçuni si dafina. Te **Proxy → HTTP history** gjeni `POST /login` dhe përgjigjen `302 FOUND` me `Set-Cookie: session=…`. **Screenshot:** `login_history`.
- **Blerja:** ndizni **Intercept on**, te katalogu klikoni **Bli** te një produkt. Kërkesa `POST /checkout` ndalet. Te **Inspector → Body parameters** shihen `product_id`, `price`, `quantity`, `coupon`. **Screenshot:** `checkout_proxy`. Pastaj **Forward** dhe **Intercept off**.

## 5. Renditja e rekomanduar

Disa teste e ndryshojnë gjendjen, prandaj bëjini në këtë renditje (ose rinisni aplikacionin ndërmjet tyre):

1. N-testet (N1–N6), sidomos **N6 para T4**, sepse N6 ka nevojë që receta 2404 të jetë ende *në pritje*.
2. T1, T3, Intruder, Decoder.
3. T2, T5, T6, T7, T8, T9, T10, T11, T13, U1.
4. T4 dhe T12 (ndryshojnë rolin ose recetën).
5. U2 në fund (në SECURE_MODE e bllokon llogarinë për 5 minuta).

---

## 6. Testet në modin e cenueshëm

Për çdo test: **Hapat** → **Pritet** (çka kemi marrë ne) → **Screenshot** (emri i vendit në raport ku shkon fotoja, te "[VENDOS SCREENSHOT-IN KËTU]").

### T1 (V1): IDOR te recetat, me Comparer
- **Hapat:**
  1. Si dafina, *Recetat e mia* → receta #2401. Te HTTP history gjeni `GET /api/recetat/2401` → **Ctrl+R**.
  2. Në Repeater ndryshoni vetëm `2401` në `2402` (receta e Besnikut) → **Send**.
  3. Dilni, kyçuni si besnik, hapni recetën 2402 dhe dërgojeni edhe këtë kërkesë në Repeater (tab tjetër).
  4. Të dy përgjigjet → Comparer → **Words**.
- **Pritet:** Dafina merr 200 OK me recetën e Besnikut (`"patient":"Besnik Gashi"`, Amlodipinë 5 mg). Comparer: përgjigjet janë të njëjta.
- **Screenshot:** `t1_repeater`, `t1_comparer`.

### T3 (V3): IDOR te porositë
- **Hapat:** si dafina bëni një porosi të vogël dhe hapeni te *Porositë*. `GET /api/porosite/{id}` → Repeater → ndryshoni ID-në në `5001` → **Send**. Si besnik hapni porosinë 5001 dhe krahasoni në Comparer.
- **Pritet:** 200 OK me porosinë e Besnikut: adresa *Rr. Garibaldi 4*, telefoni `+383 44 000 002`, Omega-3, totali 25.0.
- **Screenshot:** `t3_repeater`.

### T4 (V4): klienti kryen veprimet e farmacistit
- **Hapat:**
  1. Kyçuni si vesa dhe hapni panelin (Burp i regjistron `GET /admin` dhe format e aprovimit).
  2. Kyçuni si dafina. Në Repeater dërgoni `GET /admin` me cookie-n e Dafinës. Krahasoni përgjigjen e Vesës dhe të Dafinës në Comparer.
  3. Në Repeater, me cookie-n e Dafinës, bëni kërkesën `POST /admin/recetat/2404/aprovo` me trup bosh (me të djathtën → **Change request method** e kthen GET në POST; pastaj ndryshoni path-in) → **Send**.
- **Pritet:** `GET /admin` jep 200 me *Paneli i farmacistit* (6413 bajt për Dafinën, 6504 për Vesën). Aprovimi jep `302 FOUND` me `Location: /admin?ok=Receta+%232404+u+aprovua`.
- **Screenshot:** `t4_comparer`, `t4_aprovo`.

### Intruder: ID-të e recetave 2398–2407
- **Hapat:**
  1. `GET /api/recetat/2401` (si dafina) → **Ctrl+I**.
  2. Zgjidhni `2401` në path → **Add §** → `GET /api/recetat/§2401§`.
  3. *Attack type:* **Sniper**. *Payloads:* **Numbers**, From 2398, To 2407, Step 1.
  4. **Start attack**, renditni sipas *Status*.
- **Pritet:** 200 për 2401, 2402, 2403, 2404; 404 për të tjerat. 2402 dhe 2403 janë të Besnikut.
- **Screenshot:** `intruder`.

### Decoder (N1): cookie i sesionit
- **Hapat:**
  1. Te HTTP history kopjoni pjesën e parë të cookie-t `session`, deri te pika e parë (fillon me `eyJuYW1lIjoiRGFmaW5hIEJlcmlzaGEi…`).
  2. Decoder → **Decode as → Base64**.
  3. Ndryshoni `"user_id":1` në `2` dhe `"role":"klient"` në `"farmacist"` → **Encode as → Base64**, hiqni `=` nga fundi.
  4. Vendoseni në vend të pjesës së parë të cookie-t te Repeater, në `GET /api/profili` → **Send**.
- **Pritet:** dekodimi jep `{"name":"Dafina Berisha","role":"klient","sid":"…","user_id":1}`. Cookie i ndryshuar jep **401** `{"error":"Unauthorized"}` (N1: nënshkrimi e ndalon).
- **Screenshot:** `decoder`.

### T2 (V2): çmimi dhe sasia nga klienti
- **Hapat:**
  1. **Intercept on**. Te *Aparat për matjen e tensionit (39.90 €)* klikoni **Bli**.
  2. Te kërkesa e ndalur ndryshoni `price=39.90` në `price=0.99` → **Forward**. **Intercept off**.
  3. Nga HTTP history → Repeater: `price=39.90` dhe `quantity=-1` → **Send**.
  4. Provoni `product_id=3` (Vitaminë C, max 3) me `quantity=50`.
- **Pritet:** serveri i pranon të tria (porosi me 0.99 €, me totalin −39.90 €, me 50 pako).
- **Screenshot:** `t2_repeater`.

### T5 (V5): kuponi dy herë
- **Hapat:** te *Omega-3 (12.50 €)* shkruani kuponin `MIRESEVINI10` → **Bli**. Kërkesën `POST /checkout` → Repeater → **Send** edhe një herë. Krahasoni dy përgjigjet në Comparer.
- **Pritet:** dy porosi, secila 11.25 €; përgjigjet dallojnë vetëm te numri i porosisë.
- **Screenshot:** `t5_comparer`.

### T6 (V6): kapërcimi i hapit të recetës
- **Hapat:** si besnik blini Omega-3. `POST /checkout` → Repeater → `product_id=8`, `price=4.20` → **Send** (pa kaluar nga `/produkt/8/receta`).
- **Pritet:** 200, porosi për Amoksicilinë 500 mg, 4.20 €.
- **Screenshot:** `t6_repeater`.

### T7 (V7): atributet e cookie-t
- **Hapat:** HTTP history → `POST /login` → përgjigjja 302 → **Inspector → Response headers → Set-Cookie**.
- **Pritet:** `Set-Cookie: session=…; Path=/`, pa HttpOnly, pa SameSite.
- **Screenshot:** `t7_cookie`.

### T8 (V8): cookie i vjetër pas daljes
- **Hapat:** si dafina hapni *Profili*. `GET /api/profili` → Repeater. Klikoni *Dil* në shfletues. Në Repeater dërgoni përsëri të njëjtën kërkesë me cookie-n e vjetër.
- **Pritet:** 200 me profilin e Dafinës (emri, email, telefoni, adresa).
- **Screenshot:** `t8_repeater`.

### T9 (V9): input i reflektuar
- **Hapat:** te katalogu kërkoni `test123<b>`. `GET /shop?q=test123%3Cb%3E` → Repeater → **Send**; te përgjigjja kërkoni `test123`.
- **Pritet:** `<b>test123<b></b>` në HTML (pa escaping). Përdorni vetëm këtë shenjë të padëmshme, jo skripte.
- **Screenshot:** `t9_repeater`.

### T10 (V10): SQL injection në kërkim
- **Hapat:**
  1. `GET /shop?q=…` → Repeater → `q=%27` → **Send**.
  2. Decoder: `x' OR 1=1 --` → **Encode as → URL**.
  3. Vendoseni te `q` → **Send**.
- **Pritet:** `q='` jep **500** me traceback (`sqlite3.OperationalError: unrecognized token`). `x' OR 1=1 --` jep 200 me **9 produkte**, përfshirë *Kodeinë 30 mg* që nuk shfaqet në katalog.
- **Screenshot:** `t10_or`.

### T11 (V11): header-at dhe gabimet
- **Hapat:** `GET /shop` → **Inspector → Response headers**. Shikoni edhe përgjigjen 500 të T10. Për CORS: në Repeater shtoni `Origin: https://example.com` te `GET /api/recetat/2401` dhe shikoni a ka `Access-Control-Allow-*`.
- **Pritet:** `Server: Werkzeug/3.1.9 Python/3.14.8`, pa CSP, pa X-Frame-Options, pa nosniff. Faqja 500 zbulon versionet dhe rrugën e `app.py`. CORS: asnjë header `Access-Control-Allow-*` (rezultat negativ).
- **Screenshot:** `t11_headers` (bëhet pas ritestimit, me të dy modet).

### T12 (V12): mass assignment
- **Hapat:** te *Profili* ndryshoni telefonin → *Ruaj*. `PUT /api/profili` → Repeater → shtoni `"role": "farmacist"` në JSON → **Send**. Me të njëjtin cookie dërgoni `GET /admin`.
- **Pritet:** 200 me `"role":"farmacist"`; pastaj `GET /admin` jep 200 *Paneli i farmacistit*.
- **Screenshot:** `t12_put`.

### T13 (V13): ngarkimi i skedarit
- **Hapat:**
  1. Si dafina: *Recetat e mia* → *Ngarko recetën e letrës (PDF ose foto)* → zgjidhni një PDF të vogël → **Ngarko recetën**.
  2. `POST /recetat/ngarko` → Repeater.
  3. Te pjesa e skedarit: `filename="receta.html"`, `Content-Type: text/html`, përmbajtja `<b>test123</b> receta` → **Send**.
  4. Dërgoni `GET /uploads/receta.html`.
- **Pritet:** 200 *Receta receta.html u ngarkua*; pastaj 200 me `Content-Type: text/html` dhe trupin `<b>test123</b> receta`.
- **Screenshot:** `t13_repeater`.

### U1: CSRF
- **Hapat:** `POST /checkout` → Repeater. Në modin e cenueshëm nuk ka fare `csrf_token`. **Send**.
- **Pritet:** 200, porosia krijohet.

### U2: kyçja pa kufizim tentimesh
- **Hapat:** `POST /login` → **Ctrl+I**. Zgjidhni vlerën e `password` → **Add §**. *Payloads:* **Simple list** me gjashtë fjalëkalime të gabuara (p.sh. `gabim1` … `gabim6`). Përdorni vetëm llogaritë tona. **Start attack**.
- **Pritet:** të gjashtat 200 me *Emri i përdoruesit ose fjalëkalimi është i pasaktë.*, pa bllokim.
- **Screenshot:** `u2_intruder`.

## 7. Testet negative (N2–N6)

| ID | Si bëhet | Pritet |
|---|---|---|
| N2 | Repeater, `POST /login` me `password=' OR '1'='1` | 200, faqja e kyçjes me *… është i pasaktë* |
| N3 | Repeater, `GET /api/recetat/2401` pa header-in `Cookie` | 401 `{"error":"Unauthorized"}` |
| N4 | Repeater, `GET /api/recetat/9999` | 404 `{"error":"Not found"}` |
| N5 | Krahasoni cookie-n para dhe pas kyçjes (HTTP history) | pas kyçjes vjen cookie i ri, me `sid` të ri |
| N6 | Si dafina, hapi 1 i Amoksicilinës me recetën 2404 (në pritje): `POST /produkt/8/receta` | 400 *Receta nuk është e vlefshme …* |

## 8. Ritestimi në SECURE_MODE

1. Ndalni aplikacionin (`Ctrl+C`) dhe niseni me `$env:SECURE_MODE=1; py app.py`.
2. Në Burp's browser kyçuni përsëri (cookie-t e vjetra nuk vlejnë më).
3. Dërgoni përsëri të njëjtat kërkesa nga Repeater. **Kujdes:** në SECURE_MODE çdo `POST` duhet ta ketë `csrf_token` (merreni nga forma në faqe, te HTTP history), ndërsa `PUT /api/profili` e ka header-in `X-CSRF-Token`. Pa to merrni 403 (kjo është vetë U1).

| Testi | Pritet në SECURE_MODE |
|---|---|
| T1, T3 | 404 për recetën/porosinë e huaj |
| T2 | çmimi i klientit injorohet; sasia jashtë kufirit: 400 |
| T4 | 403 |
| T5 | 400 te përdorimi i dytë |
| T6 | 400 |
| T7 | `HttpOnly; SameSite=Lax` |
| T8 | 401 për cookie-n e vjetër |
| T9 | `test123&lt;b&gt;` |
| T10 | 200, 0 rezultate |
| T11 | `Server: FarmaPlus`, CSP, `X-Frame-Options: DENY`, `nosniff`, gabim pa versione |
| T12 | 400 *Fusha të palejuara: role* |
| T13 | 400 *Lejohen vetëm skedarë PDF, JPG ose PNG.*; `GET /uploads/receta.html` 404 |
| U1 | `POST /checkout` pa `csrf_token`: 403 |
| U2 | tentimi i 6-të: 429 *Shumë tentime të pasakta…* |
| Intruder | 200 vetëm për 2401 dhe 2404 |

**Sequencer (N7), vetëm në SECURE_MODE:**
1. `GET /login` → Repeater → hiqni header-in `Cookie` (që çdo herë të krijohet sesion dhe token i ri) → me të djathtën → **Send to Sequencer**.
2. *Token location within response* → **Custom location** → shënoni vlerën e `value` te fusha `csrf_token`.
3. **Start live capture**, prisni disa qindra token-a, pastaj **Analyze now**.
4. Shënoni në raport numrin e token-ave dhe *Overall result* / *Effective entropy*. **Screenshot:** `sequencer`.

**Screenshot-et e ritestimit:** `retest_u` (U1 403 dhe U2 429), `retest_repeater` (`GET /admin` si dafina: 200 para, 403 pas), `t11_headers`.

## 9. Kontrolli automatik (pa Burp)

```powershell
py tests/verify.py
```

```powershell
$env:SECURE_MODE=1; py tests/verify.py
```

Në të dy rastet pritet `21/21 sipas pritjes`.

## 10. Çka duhet plotësuar në raport pas testimit

- Të 24 screenshot-et te vendet "[VENDOS SCREENSHOT-IN KËTU]" (emrat më lart).
- Numri i token-ave dhe rezultati i Sequencer-it (N7).

Kur bëni screenshot-e, mos e tregoni të plotë vlerën e cookie-t `session`: mbulojeni ose prisni pjesën e saj.

## 11. Puna në GitHub (për çdo anëtar të grupit)

```powershell
git pull
```

Pastaj, pas ndryshimeve:

```powershell
git add -A
```

```powershell
git commit -m "pershkrimi i ndryshimit"
```

```powershell
git push
```

Gjithmonë `git pull` para se të filloni punën, që të mos përplasen ndryshimet.
