# UX a informační architektura

## Hlavní rozložení

```text
┌──────────────┬─────────────────────────────────────────────────────────┐
│ Smithproxy   │ kontext, filtry, hledání, globální akce                │
├──────────────┼─────────────────────────────────────────────────────────┤
│ Dashboard    │                                                         │
│ Network      │                    pracovní plocha                      │
│ Objects      │                                                         │
│ Policy       │                                                         │
│ Monitoring   │                                                         │
│ Logs         │                                                         │
│ System       │                                                         │
├──────────────┴─────────────────────────────────────────────────────────┤
│ core/proxy │ alerts │ probe freshness │ event stream │ config/draft │
└────────────────────────────────────────────────────────────────────────┘
```

Navigace je záměrně doménová, ne kopií struktury konfiguračního souboru.
Konkrétní položky se mohou během coverage mapování změnit.

Networkd interception převádí nativní selektory rozhraní na aktuální názvy z
API-backed interface inventory. Editor nabízí přímé volby pro rozhraní bez
default route (`-`), s default route (`+`) a všechna adresovaná rozhraní (`*`),
ale zachovává i explicitní seznam názvů. Náhled je topologický stav v okamžiku
posledního API vzorku; autoritativní výběr při aplikaci stále provádí Networkd.

Globální hledání pokrývá všechny čitelné konfigurační entity včetně policy,
objektů, profilů, content rules, certifikačních autorit, signatur, System a
Captures. Používá pending hodnoty ze sdíleného draftu a výsledek otevře přímo
ve správné kartě řetězce. Citlivé hodnoty se neindexují, ale autentizovaný
administrátor je může zobrazit v příslušném editoru.

Provozní položky ve stavové liště používají stejné severity barvy jako monitoring
a slouží jako zkratky do detailu. Na úzkém viewportu zůstávají kritické stavy GUI
core a Smithproxy první; celá lišta je fokusovatelná a vodorovně rolovatelná, takže
alerty, čerstvost, event stream, fronta úloh, draft, konfigurace a gateway nezmizí.

Monitoring rozlišuje stav SSE transportu od dostupnosti periodického recovery
snapshotu. Ukazuje poslední otevření spojení, poslední validovaný payload,
poslední přerušení a počet reconnectů. Nevalidní stream se sám bez vědomí
operátora znovu neaktivuje; explicitní retry je přímo v transportní kartě.

## Monitoring → Sessions

**Session activity** ukazuje celkové počty a provoz podle transportu.
**Observed connections** ukazuje omezený vzorek aktivních a nedávno uzavřených
spojení. Obě části se obnovují samostatně. Při rozdílných počtech proto nejdřív
porovnej čas vzorků a nastavené filtry. Při výpadku jedné části zůstává druhá
použitelná. Označení `Last rate` znamená poslední známou rychlost.

- Hledání odpovídá části textu. Dotaz `Policy 1` najde i `Policy 10`.
  Pro jedinou politiku použij `Exact policy`. Výběr se objeví při více názvech
  ve vzorku a zůstane dostupný, dokud je filtr aktivní.
- Filtry se kombinují. Kliknutí na název transportu v souhrnu změní pouze
  transport. Odkaz na aktivní spojení z dashboardu naopak vyčistí předchozí
  filtry a nastaví `Active only`.
- Když poslední odpovídající spojení zmizí, filtr zůstane nastavený.
  Tlačítko `Clear filters` vrátí celý dostupný vzorek.
- Řazení podle rychlosti a objemu přenosu prochází sestupné, vzestupné
  a původní pořadí. Rozbalený detail sleduje stejné spojení i po změně pořadí.

### Mezi spojením a pravidlem

V seznamu **Policy** otevři pravidlo a zvol **Show observed connections**.
GUI vyčistí předchozí filtry a nastaví přesný název pravidla. Uvidíš aktivní
i nedávno uzavřená spojení v dostupném vzorku. Prázdný výsledek proto sám
o sobě neznamená, že pravidlo nikdy nezachytilo provoz.

Odkaz se zobrazí, pokud je monitoring spojení dostupný a uložený název
pravidla je jednoznačný. Při přejmenování v konceptu odkaz zmizí. Před
odchodem z rozpracovaného formuláře změny ulož do konceptu nebo zruš.

Pro opačný směr použij **Monitoring → Sessions → Inspect → Open current policy**.
Vzorek obsahuje pouze název pravidla. GUI nabídne editor, když může číst
konfiguraci a najde právě jednu přesnou shodu. Otevíráš současnou konfiguraci,
která se od vzniku spojení mohla změnit.

Po zavření editoru zůstanou filtry zachované. Klávesnicí pokračuješ na původním
odkazu. Pokud spojení mezitím ze vzorku zmizelo, fokus se vrátí na tabulku.

## Network → Neighborhood

Souhrn známých zařízení se načítá odděleně od tabulky. Pokud vidíš počet
zařízení a hlášení **Could not load endpoint details**, GUI má k dispozici
souhrn, ale nedokázalo zobrazit jednotlivé záznamy. Po návratu ze seznamu
rozhraní zůstávají filtry sousedů zachované.

## Logs → Management audit

Když hledáš konflikt při změně pravidla, vyber v **Authentication** způsob
přihlášení, v **Outcome** konflikt a do hledání zadej cestu k nastavení,
například `policy.[2].action`. Všechny tři podmínky platí současně pro celou
načtenou historii. Po změně filtru se zobrazí první stránka výsledků.

Starší záznamy otevřeš přes **Older**. Pokud nic neodpovídá, **Clear filters**
zruší všechny tři podmínky a vrátí kurzor do hledání. Při chybě načítání
zkontroluj čas poslední úspěšné aktualizace, než vyvodíš závěr o posledních
změnách.

## Drawer chain

První editor se vysune zprava přes přibližně 75–80 % pracovní plochy. Seznam
zůstane částečně viditelný jako kontext. Editor využívá téměř celou výšku mezi
horním panelem a stavovou lištou.

```text
list
  └─ policy editor
       └─ address object editor
            └─ referenced object editor
```

Další editor překryje většinu předchozí karty. Předchozí karta zůstane viditelná
úzkým levým okrajem s názvem. Při hlubším řetězení se starší úrovně sloučí do
breadcrumbů, aby se aktivní editor nezmenšoval.

### Pravidla editoru

- sticky hlavička s typem, názvem, stavem draftu a zavřením;
- patička se zobrazí, když má zprávu nebo dostupnou akci;
- skupiny polí používají více sloupců tam, kde je to čitelné;
- dlouhé pokročilé sekce jsou sbalitelné;
- interní scroll vzniká až při skutečně delším obsahu;
- focus mode může editor roztáhnout přes celou pracovní plochu;
- znovu otevřený editor načte běžné pending hodnoty ze sdíleného draftu;
- kompletní pending hodnoty se znovu otevřou ze sdíleného draftu bez re-entry;
- každý známý řádek review otevře přímo odpovídající editor nebo vnořený editor;
- referenční pole průběžně rozlišují známé otevíratelné objekty od literálů nebo
  nerozpoznaných názvů; upozornění neblokuje legitimní Smithproxy výraz;
- editor umí po explicitním potvrzení atomicky odebrat všechny své draft změny;
- policy a object listy i globální hledání používají pending hodnoty; listy je
  označují výrazným `Pending` badge;
- System a Captures souhrny používají stejné pending hodnoty jako editory a
  výslovně odlišují draft konfiguraci od dosud nezměněného runtime stavu;
- při neuložených změnách otevře `Esc` dotaz na jejich zahození. Další
  `Esc` nebo `Keep editing` zachová změny a vrátí fokus do původního pole,
  pokud je stále dostupné;
- po výběru sekce systémových nastavení klávesou Enter nebo mezerníkem
  přejde Tab na první dostupný ovládací prvek této sekce;
- browser Back a opuštění stránky používají stejnou ochranu rozepsaných změn;
- stav řetězce je reprezentován v URL a lze jej obnovit po reloadu.

## Sdílené objekty a dopad změny

Editor sdíleného objektu vždy ukáže známá použití a před uložením impact preview:

```text
⚠ address object office-net používají:
  3 policies · 1 routing rule

  [Zobrazit dopad]                         [Uložit do draftu]
```

## Responzivita

- desktop: levá navigace, pracovní plocha a překrývající se drawery;
- menší notebook: kompaktní navigace a větší relativní šířka editoru;
- tablet/mobil: editor jako celá obrazovka, breadcrumb místo viditelných hran;
- stavová lišta řadí na úzké obrazovce nejdůležitější indikátory první a zachovává
  všechny další stavy ve vodorovně rolovatelném pruhu.

## Vložení do Saslik Tools

V embedded režimu Saslik vlastní globální navigaci, autentizaci a vnější stránku.
Smithproxy GUI si ponechá svou doménovou navigaci a drawer chain uvnitř přidělené
pracovní plochy. Samostatný a vložený režim používají stejné komponenty, stavové
modely a testovací scénáře; liší se pouze hostitelským adaptérem a rámcem stránky.

## Přístupnost

- ovládání celé aplikace z klávesnice;
- správný focus trap pouze v aktivním draweru;
- návrat focusu na prvek, který drawer otevřel;
- čitelné popisky, chybové souhrny a `aria-live` pro stav úloh;
- respektování `prefers-reduced-motion`;
- minimálně WCAG 2.2 AA pro kontrast a interakce.

## Saslik appearance contract v1

GUI používá přímo distribuované `saslik-theme.css`, `saslik-theme.js` a
`saslik-palettes.json` s `data-app="smithproxy-gui"`. Komponenty používají
kanonické proměnné `--st-*`, včetně stavových a grafových barev. Nevznikne druhý
paletový systém.

Typografie, rozměry, spacing a density zatím nejsou součástí Saslik palet a
zůstávají lokálními design tokeny GUI.

## NetworkD

Přehled zachytávání provozu čte sekci `network` z připojeného `network.cfg`.
Bez ní GUI nenabízí editaci. Náhled zohledňuje i rozpracované změny listenerů
TPROXY a redirect. Alespoň jeden z nich musí být povolený, aby se NetworkD spustil.
Přehled ukazuje konfiguraci. Skutečný stav ověříš v konzoli přes `diag network status`,
kontrolu pravidel přes `diag network rules check`.
