# Kefovy vstupenky

© 2027 KeCl · v1.9

Osobní appka na vstupenky (PDF, obrázky, odkazy). V den akce ukáže nahoře dnešní vstupenku s velkým QR kódem, funguje i bez signálu.

**Repozitář je veřejný: vstupenky, e-maily ani hesla sem nikdy nedávat.** Vstupenky leží jen v úložišti služby na Cloudflare a v přihlášených zařízeních.

- `index.html`: aktuální verze appky, na webu `https://kladivoun.github.io/vstupenky/`
- `Archiv/`: všechny verze. Starší verzi obnovíš zkopírováním zpět do `index.html` (v podadresáři samostatně neběží, chybí jí `lib/`)
- `sw.js`: otevírání bez signálu. S novou verzí appky je potřeba zvýšit i číslo v `CACHE`
- `lib/`: knihovny pdf.js 4.10.38, pdf-lib 1.17.1, jsQR 1.4.0, Tesseract.js 7.0.0 s českým jazykem (`lib/ocr/`, rozpoznání textu z obrázku) a písmo Archivo
- `worker/`: služba s Google přihlášením a úložištěm

## Zapnutí služby (jednou)

1. V [Cloudflare](https://dash.cloudflare.com/) otevři **Workers & Pages → Create application → GitHub** a vyber repozitář `vstupenky`.
2. Název musí být přesně `kefa-vstupenky-auth`, kořenový adresář (root directory) `worker`, větev `main`. Pak **Save and Deploy**. Úložiště se založí samo.
3. Ve službě otevři **Settings → Runtime variables and secrets** (ne sekci v části **Builds**), přidej `ALLOWED_EMAIL` s Google účtem, který smí ke vstupenkám, zaškrtni **Secret** a dej **Deploy**.
4. V **Settings → Build → Build watch paths** nastav `worker/*`.

Kontrola: `https://kefa-vstupenky-auth.kefalin.workers.dev/data` musí bez přihlášení odpovědět „Chybí přihlášení.“ Nasazenou verzi ukáže `/version` a v appce Nastavení → Online služba.

Google Client ID je společné s Předplatnými a Sumarizátorem, v Google se nic nenastavuje.

## Gmail (záložka Gmail v přidání vstupenky)

Používá stejný Google projekt a stejné oprávnění `gmail.readonly` jako Předplatná. Pokud tam hledání v Gmailu funguje, není potřeba nic nastavovat, jinak postupuj podle [návodu Předplatných](https://github.com/Kladivoun/predplatna/blob/main/worker/README.md), část 3.

## Vstupenky z odkazu

Cizí web prohlížeč přečíst nesmí, stránku proto načte služba (jen pro přihlášeného majitele). Appka použije PDF z odkazu nebo PDF ke stažení na stránce. Když tam žádné není, služba stránku vykreslí přes Cloudflare Browser Run (`BROWSER` ve `worker/wrangler.jsonc`, bezplatný tarif 10 minut denně) a appka z ní vyčte QR kódy a udělá z nich PDF. Stránky za přihlášením takto načíst nejde.

## Záloha

Nastavení (ozubené kolečko) umí export a import jednoho souboru JSON se všemi akcemi i PDF. Import jen doplní chybějící. Záloha obsahuje platné vstupenky, do repozitáře nepatří (hlídá to i `.gitignore`).

## Počítadlo návštěv

Číslo v zápatí drží stejná služba (`POST /hit`, `GET /count`), jen pro přihlášeného majitele. Otevření appky je 1 návštěva, obnovení stejné karty se nepočítá. Když služba neodpoví, počítadlo se neukáže.

## Testy

`cd worker && npm test`
