# Prompt-et e përdorura për ndërtimin e aplikacionit

FarmaPlus u ndërtua me agjentin AI **Claude** (Anthropic). Kërkesa e Opsionit A është që kodi dhe prompt-et
të jenë në repository. Për secilin prompt shënojmë kërkesën që i dhamë agjentit dhe çka ndryshoi në kod.

## Prompt 1: aplikacioni bazë

```
Ndërto një aplikacion ueb lokal me Python dhe Flask për një barnatore online me emrin FarmaPlus.
Aplikacioni do të përdoret vetëm për demonstrim me Burp Suite në lëndën Siguria në Internet,
prandaj duhet të dëgjojë vetëm në 127.0.0.1:5000 dhe të gjitha të dhënat duhet të jenë fiktive.
Duhet të ketë:
- kyçje me dy përdorues klientë dhe dalje nga llogaria;
- katalog me barna pa recetë, me çmim, paketim, kategori dhe kufi sasie për ofertat;
- blerje përmes POST /checkout dhe faqe me porositë e përdoruesit;
- faqe me recetat elektronike të pacientit dhe një API JSON për secilën recetë.
Dizajni të jetë i pastër dhe i thjeshtë, në shqip.
```

Rezultati:

- `app.py` me të dhënat në memorie, dy përdorues klientë dhe faqet `/login`, `/logout`, `/shop`, `/checkout`,
  `/porosite`, `/recetat`, `/recetat/{id}` dhe API-në `/api/recetat/{id}`.
- Katalogu me barna pa recetë dhe kufi sasie për ofertat (p.sh. Vitaminë C, më së shumti 3 pako).
- Template-t `base.html`, `login.html`, `shop.html`, `confirm.html`, `orders.html`, `prescriptions.html`,
  `prescription.html`, `error.html`, `_icons.html` dhe `static/style.css`.

## Prompt 2: cenueshmëritë dhe modi i sigurt

```
Shto në aplikacion dy cenueshmëri të qëllimshme që mund të demonstrohen me Burp Suite:
1. IDOR te API-ja e recetave: serveri ta kthejë recetën pa kontrolluar nëse i përket përdoruesit të kyçur.
2. Çmimi dhe sasia të merren nga kërkesa e klientit te POST /checkout, pa kontroll në server.
Shto edhe variablën SECURE_MODE=1, që i rregullon të dyja dhe i jep cookie-t të sesionit atributet
HttpOnly dhe SameSite. Në krye të faqes të shfaqet cili mod është aktiv.
```

Rezultati:

- **V1 IDOR:** `GET /api/recetat/{id}` e kthente recetën pa kontrolluar pronarin.
- **V2:** `POST /checkout` e merrte çmimin (`price`) dhe sasinë (`quantity`) nga klienti.
- **`SECURE_MODE=1`:** i rregullon të dyja dhe i shton cookie-t `HttpOnly` dhe `SameSite=Lax`.
  Shiriti lart në faqe tregon modin aktiv.

## Prompt 3: analiza e kërkesave dhe zgjerimi

```
Profesoresha na dërgoi kërkesat e plota të projektit (Web Application Security Testing with Burp Suite).
Krahasoji me aplikacionin dhe trego çka mungon.
Ne zgjedhim Opsionin A, aplikacion të ndërtuar me agjentë AI. Zgjeroje FarmaPlus që t'i plotësojë
të gjitha kërkesat: të paktën dy role, databazë, të paktën 10 cenueshmëri të qëllimshme nga OWASP Top 10,
një rrjedhë biznesi që mund të testohet, dhe për secilën cenueshmëri një rregullim në SECURE_MODE.
Shto edhe skripta që i provojnë automatikisht të gjitha në të dy modet dhe kapin kërkesat HTTP për shtojcën.
```

Rezultati:

- `app.py` u rishkrua: **SQLite** (`farmaplus.db`, krijohet nga e para në çdo nisje), roli **farmacist** (`vesa`),
  paneli `/admin`, profili me API JSON, porositë me API, kuponi, barnat me recetë me rrjedhë me dy hapa,
  kërkimi në katalog, dhe cenueshmëritë **V1–V12**, secila me rregullimin e vet në `SECURE_MODE`.
- Template-t e reja: `admin.html`, `order.html`, `profile.html`, `rx_step.html`. JavaScript-i u zhvendos te `static/js/`,
  që CSP të funksionojë pa `unsafe-inline`.
- `tests/verify.py`: provon automatikisht të gjitha cenueshmëritë dhe testet negative në të dy modet.
- `tests/capture_raw.py`: kap kërkesat dhe përgjigjet HTTP për shtojcën e raportit, me token-at të maskuar.
- `VULNERABILITIES.md` dhe README-ja.

## Prompt 4: ngarkimi i recetës (V13)

```
Shto ngarkimin e recetës së letrës si cenueshmërinë V13: në modin e cenueshëm serveri të pranojë çdo skedar,
ndërsa në SECURE_MODE vetëm PDF, JPG dhe PNG të kontrolluar sipas përmbajtjes, me kufi madhësie dhe emër
të rastësishëm. Ndrysho tekstet në faqen e kyçjes dhe në katalog, dhe shto mundësinë që produktet të kenë foto.
```

Rezultati:

- **V13**: faqja `/recetat/ngarko` dhe `/uploads/{emri}`. Në `SECURE_MODE` pranohen vetëm PDF, JPG, PNG të kontrolluar
  sipas përmbajtjes, deri në 2 MB, me emër të rastësishëm. Paneli i farmacistit tregon recetat e ngarkuara.
  `verify.py` dhe `capture_raw.py` e mbulojnë edhe V13.
- Tekste të reja në faqen e kyçjes dhe në katalog.
- Mbështetje për fotot e produkteve te `static/img/produkte/` (pa foto shfaqet ikona).

## Prompt 5: ritestimi i gjetjeve jashtë listës

```
Kërkesat thonë se gjetjet shtesë që rregullohen dhe ritestohen marrin pikë shtesë, dhe se cenueshmëritë
që nuk ishin në listë raportohen veçmas, rregullohen dhe ritestohen. Kontrollo që gjetjet jashtë listës
(U1–U3) janë rregulluar në SECURE_MODE dhe shto kapjet HTTP që e tregojnë ritestimin para dhe pas.
```

Rezultati:

- `tests/capture_raw.py` kap edhe ritestimin: **U1** (`POST /checkout` pa `csrf_token`: 200 para, 403 pas) dhe
  **U2** (gjashtë kyçje të gabuara: 200 para, 429 pas). `docs/raw_http_*.txt` u kapën përsëri.

## Prompt 6: fotot e produkteve

```
Fotot e produkteve të jenë më estetike dhe të pastra: secili bar të shfaqet si kuti barnash,
me ngjyrë të veçantë për secilin produkt dhe pa marka reale. Barnat me recetë të kenë shenjën Rx.
```

Rezultati:

- `static/img/produkte/1.png`–`9.png`: kuti barnash të vizatuara, një ngjyrë për secilin produkt, pa marka reale.
- `static/style.css`: fotoja e produktit shfaqet në kartelë me sfond të bardhë.

## Prompt 7: udhëzuesi i testimit

```
Shkruaj një udhëzues për grupin: si niset aplikacioni, si lidhet me Burp Suite, si vendoset Scope
dhe si ndërtohet Site map, dhe si bëhet secili test (T1–T13, U1, U2, N1–N7), me rezultatin e pritur
dhe emrin e screenshot-it që shkon në raport.
```

Rezultati: `UDHEZUES_TESTIMI.md`, me hapat për secilin test, renditjen e rekomanduar dhe tabelën e ritestimit
me `SECURE_MODE=1`. Në udhëzues dhe README komandat përdorin `py` dhe hapin `cd` para nisjes.

## Shënim mbi përdorimin e AI-së

Agjenti AI e shkroi kodin dhe skriptat e verifikimit. Testimi me Burp Suite (screenshot-et, Comparer, Intruder,
Decoder, Sequencer) dhe vlerësimi i rezultateve u bënë nga anëtarët e grupit. Kodin e gjeneruar e kemi lexuar dhe e kemi
kontrolluar vetë: gjetjen U3 (çelësi sekret në kod) e gjetëm pikërisht gjatë këtij rishikimi.
