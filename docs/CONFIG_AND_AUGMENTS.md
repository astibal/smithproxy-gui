# Config, drafty a augments

## Kompatibilita se schématem Core

GUI backend čte `*_internal_*.schema` ze stejné odpovědi `/api/config/state`
jako hodnoty a revizi. Vnitřní sekce se v editoru nezobrazuje. Verze
`gui.cfg` a revize transakcí mají samostatný význam.

Verzi GUI určuje `EngineSchema` v `src/backend/config_snapshot.hpp`. První
číslo je epocha a druhé je průběžné číslo schématu. Chybějící
`*_internal_*.schema_epoch` znamená epochu 1. Explicitní nula nebo neplatná
hodnota přihlášení zablokuje.

| Core vůči GUI 1.1059 | Přístup |
|---|---|
| 1.1059 | Běžná oprávnění a dostupnost transakcí |
| Stejná epocha, jiné či neznámé schéma | Konfigurace pouze pro čtení |
| Jiná epocha | Přihlášení zablokováno, aktualizuj starší komponentu |

V režimu pouze pro čtení backend odmítne POST na `/api/v1/config/` včetně
draftů, uložení, publikace GUI a obnovy archivu. Přihlášení, správa
administrátorů a konzole mají vlastní oprávnění.

Volitelná číselná položka `schema_epoch` v `/api/gui/health` umožní včasné
zablokování formuláře. Pokud chybí, GUI předpokládá epochu 1, dokud z
chráněného stavu nezjistí jinou. Při prvním přihlášení bez gateway může
Core ověřit údaje před zjištěním neshody. V takovém případě GUI požádá
Core o odhlášení a nevydá cookie. Po zjištěné neshodě prázdný údaj v health
zámek neruší. Pokud opravený Core epochu v health neuvádí, restartuj GUI.

## Pohledy na konfiguraci

UI musí důsledně rozlišovat:

```text
persistent config
       │
       ├── augment layers
       ▼
effective config

workspace draft ── proposal only; not active
```

U každé hodnoty musí být dostupné:

- persistentní hodnota;
- efektivní hodnota;
- původ efektivní hodnoty;
- aktivní augment a priorita vrstvy;
- informace, zda je hodnota editovatelná;
- validační pravidla a dokumentace;
- reference z ostatních objektů.

GUI nesmí ztratit informaci o původu tím, že efektivní config převede na obyčejný
anonymní JSON strom.

Aktuální frontend vykresluje obecnou provenance sekci ve všech typech editorů.
Podporuje seřazený řetěz více vrstev, hodnotu každé vrstvy, priority, explicitního
aktivního vlastníka, persistentní i efektivní hodnotu a příznak editovatelnosti.
Pokud stejná cesta existuje ve workspace draftu, řetěz ji ukáže jako samostatný
poslední krok `Workspace draft · Not active`; nikdy ji nezamění za effective
hodnotu. Citlivý návrh se zobrazuje pouze v autentizovaném editoru; provenance,
audit a diagnostika jeho hodnotu nepřebírají.
Seznamy policy a objektů označují počet efektivně přepsaných polí ještě před
otevřením editoru. Prioritizovaný řetěz musí mít úplnou a striktně rostoucí
prioritu; řetěz bez priorit používá pouze autoritativní pořadí pole. Smíšené nebo
regresivní pořadí klient odmítne celé.
Všechny typované scalar i list controls v policy, objektech, profilech,
system/capture nastavení a vnořených security/rule editorech se vážou přímo na
persistentní hodnotu a pole vlastněné aktivní vrstvou zobrazují pouze pro čtení.
Listy jsou homogenní, omezené na 256 položek a zachovávají autoritativní pořadí.
Centrální draft pipeline navíc fail-closed odmítne změnu libovolné augment-owned cesty,
takže ochrana nezávisí na konkrétním rendereru ani na nezměněném DOM.

## Coverage model

Úplnost se měří proti strojově čitelnému schema manifestu Smithproxy. Každý uzel
má stabilní identifikátor, typ, omezení, citlivost, schopnosti a podporované akce.
Do doby, než upstream schema poskytne přímo Smithproxy API, je autoritativní
inventurou GUI soubor [`CONFIG_COVERAGE.json`](CONFIG_COVERAGE.json). Explicitně
rozlišuje plné, částečné, metadata-only a nepodporované sekce. Coverage test
hlídá, aby známá mezera nebyla omylem prezentována jako hotová podpora.

```text
schema node
├─ identity and path
├─ value type and constraints
├─ persistent/effective/augment capabilities
├─ secret and permission metadata
├─ references and reverse references
└─ documentation version
```

Generic schema editor může sloužit jako bezpečný fallback, ale důležité domény
dostanou specializované editory. Coverage test selže, pokud nový schema uzel nemá
ani specializovaný editor, ani explicitně schválený generic fallback.

## Společný draft

Všechny změny vzniklé v drawer chainu patří do jednoho serverem evidovaného draftu:

```text
open draft
   ↓
edit policy ── edit referenced address object
   ↓
validate draft
   ↓
impact preview + normalized diff
   ↓
atomic commit
   ↓
runtime apply/reload job
```

Draft obsahuje base revision. Pokud se persistentní config mezitím změní, server
commit odmítne jako konflikt a vrátí strukturovaný rozdíl. GUI nesmí změny tiše
rebasovat ani přepsat.

Přejmenování existujícího adresního, portového, protokolového nebo profilového
objektu se ukládá v jediné reconcile dávce společně se všemi známými policy a
routing referencemi. Výpočet vychází i z již pending hodnot, takže opakované
přejmenování nenechá ve draftu starý mezistupeň. Duplicitní jméno je odmítnuto a
pokud je některá dotčená reference vlastněná aktivním augmentem, nevznikne ani
částečný rename draft.

Frontend udržuje přesný registr čitelných persistentních hodnot všech typed
editorů. Pokud operátor vrátí scalar, seznam nebo celý rename řetěz na live
hodnotu, reconcile změnu z draftu odstraní i v instalaci bez augment provenance.
Registr obsahuje i citlivé persistentní hodnoty, aby návrat na live stav odstranil
odpovídající draft změnu; tento registr neopouští browserovou aplikační paměť.

Base revision se získává dvěma ohraničujícími čteními kanonické SHA-256 revize
před a po načtení všech config sekcí. Draft se na ni naváže pouze při shodě obou
čtení. Změna revize prázdného draftu zvýší jeho verzi; neprázdný draft se nikdy
automaticky nerebasuje.

Aktuální foundation draft poskytuje serverový preflight bez hodnot: ověřenou
verzi draftu, počet změn, počet citlivých změn a počty podle config sekcí.
Lokální schema validace je zobrazena odděleně od Smithproxy doménové validace.
Po zpřístupnění schváleného transaction API a kanonické base revision nabídne
GUI explicitní Smithproxy validaci. Výsledek platí jen pro přesnou verzi draftu,
revizi a počet operací. Commit je dostupný jen nad přesně reviewnutým upstream
kontraktem, po navázané validaci a druhém explicitním potvrzení operátora. GUI
nesmí lokální výsledek prezentovat jako validaci runtime aplikace. Po úspěchu se
draft atomicky uzavře a monitoring vynutí nové čtení configu; apply/reload job je
nadále samostatný stav.

## Validace

Validace má vrstvy:

1. okamžitá klientská validace podle schema;
2. autoritativní serverová strukturální a referenční validace;
3. doménová validace Smithproxy;
4. impact analýza;
5. preflight runtime schopností;
6. atomický commit a samostatně sledovaný apply job.

Neúspěšný apply nesmí být prezentován jako úspěšně dokončená změna. API musí
rozlišit persistentní commit, runtime apply a případný rollback/recovery stav.

## Citlivé hodnoty

Autentizovaný administrátor dostává kompletní konfigurační hodnotu, protože ji
musí umět zkontrolovat, zachovat i změnit. Heslová pole jsou výchozím stavem
maskovaná. Audit, preflight, diagnostický export, chyby a provozní události
zůstávají value-free a nesmí citlivou hodnotu kopírovat.
