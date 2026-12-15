---
title: Macierz zaufania
slug: macierz-zaufania
seoTitle: Macierz zaufania - które magazyny na tej maszynie odmawiają
description: "Cert Doctor pyta każdy magazyn zaufania na maszynie - Windows, Linux, JDK, git, curl, node, npm, Python, pip, .NET, PowerShell - i wypisuje naprawę dla każdego."
lead: "Przeglądarka działa, curl działa, aplikacja nie. To kilka magazynów zaufania, które się nie zgadzają, a macierz zaufania pokazuje które."
---

## Dlaczego odpowiedzi jest więcej niż jedna

Każde środowisko ma własne zdanie o tym, komu ufać. Java trzyma plik `cacerts` w każdej instalacji, a maszyna programisty często ma kilka JDK, z których ktoś naprawił jeden. Git for Windows ma własny pakiet certyfikatów. Node.js jest zbudowany z własną listą, a npm ufa tej liście, chyba że jego konfiguracja daje mu własną. Python i pip czytają listę, z którą je skonfigurowano. .NET i PowerShell na Windowsie pytają magazyn Windows. Certyfikat, który firma dodała do magazynu Windows, trafia do części z nich, a do reszty nie, i dlatego jeden program się łączy, a następny nie.

Macierz zaufania zadaje każdemu z nich to samo pytanie o ten sam łańcuch: czy ten magazyn ufa temu, co pokazał serwer?

## Magazyny, które pyta

Jeden wiersz na magazyn, a nie na środowisko:

| Wiersz | Który magazyn |
|---|---|
| `system-store` na Windowsie | magazyn certyfikatów Windows, dwa razy: tak, jak widzi go twoje konto (`CurrentUser`), i tak, jak widzą go usługi (`LocalMachine`) |
| `system-store` na Linuksie | pakiet certyfikatów CA dystrybucji |
| `java` | `cacerts` każdego JDK i JRE, jakie znajdzie, każdy jako osobny wiersz |
| `git` | każdy `git`, jaki znajdzie, i pakiet, który czyta każdy z nich |
| `curl` | każdy `curl`, jaki znajdzie, i magazyn, który czyta każdy z nich |
| `node` | każdy `node` w PATH, według listy, której ufa ta binarka |
| `npm` | każdy `npm` w PATH, według listy node'a, na którym działa, albo listy, którą daje mu jego konfiguracja |
| `python` | każdy Python w PATH, według listy, której ufa jego moduł `ssl` |
| `pip` | `pip` każdego Pythona, według jego własnej reguły |
| `dotnet`, `pwsh`, `powershell` | na Windowsie każdy `dotnet`, PowerShell 7 i Windows PowerShell w PATH, według magazynu Windows tego konta |

Raport wymienia rodziny, o które pytał, więc brakujący wiersz zawsze znaczy, że nikt nie patrzył, a nigdy, że magazyn się zgodził. Na maszynie, na której powstał Cert Doctor, jeden przebieg w listopadzie 2026 przeczytał siedemnaście magazynów, w tym osiem środowisk Javy.

## Polecenie dla każdego magazynu

Magazyn, który odmawia, bo nie zna urzędu certyfikacji, dostaje polecenie, które dodaje do niego certyfikat. Polecenia tylko dodają: żadne nie usuwa ani nie zastępuje tego, co magazyn już ma.

| Magazyn | Polecenie, w postaci, w jakiej wypisuje je wiersz |
|---|---|
| Windows, `LocalMachine` | `certutil -addstore Root "<certificate.pem>"`, wymaga uprawnień administratora |
| Windows, `CurrentUser` | `certutil -user -addstore Root "<certificate.pem>"`, po którym Windows prosi o potwierdzenie |
| JDK albo JRE | `keytool -importcert` tej samej instalacji do jej własnego `cacerts`, z prawdziwymi ścieżkami |
| git, curl, pakiet Linuksa, plik CA czytany przez Pythona albo pipa | dopisanie certyfikatu na koniec dokładnie tego pliku: `cat` na Linuksie i macOS, `cmd /c copy /b` na Windowsie |
| node | `NODE_USE_SYSTEM_CA=1`, gdy własna lista systemu domknęłaby łańcuch, w przeciwnym razie dopisanie do pliku wskazanego przez `NODE_EXTRA_CA_CERTS` albo ustawienie tej zmiennej |
| Python na Windowsie | magazyn Windows tego konta, bo stamtąd pochodzi jego lista |

Wiersz mówi, kiedy jego polecenie wymaga uprawnień administratora albo roota, i dlaczego. Mówi też, na co uważać: menedżer pakietów albo aktualizacja środowiska może przepisać pakiet i zgubić dopisany certyfikat, a nowszy JDK przynosi własny `cacerts`.

Cert Doctor wypisuje te polecenia. Nigdy ich nie uruchamia. Każde ma miejsca do podstawienia, wymienione w linii `replace first:` wiersza.

## Zapis korzenia dla poleceń

Gdy jeden magazyn na tej maszynie ufa łańcuchowi, a inny nie, `--save-ca <plik>` zapisuje korzeń, który trzyma ufający magazyn, do pliku o podanej nazwie:

```
certdoctor https://api.example.com/ --save-ca company-root.pem
```

Polecenia niosą wtedy pełną ścieżkę tego pliku zamiast `<certificate.pem>`, a keytool nazwę złożoną z nazwy urzędu i jego odcisku zamiast `<alias>`, na przykład `corp-root-ca-3f2a1b9c`. Cert Doctor zapisuje wyłącznie certyfikat, któremu magazyn na tej maszynie już ufa, nigdy ten, który przysłał serwer, więc przenosi zaufanie, które maszyna już daje, zamiast tworzyć nowe. Gdy żaden magazyn nie ufa łańcuchowi, nic nie jest zapisywane, a przebieg mówi dlaczego. Istniejący plik jest zastępowany tylko wtedy, gdy sam jest jednym certyfikatem, na przykład plikiem zapisanym przez wcześniejszy przebieg.

## Gdy wiersz wskazuje inny

Program, który ocenia według innego magazynu, mówi to, zamiast go powtarzać. curl zbudowany na Schannel, bibliotece TLS Windows, ufa temu, czemu ufa magazyn Windows tego konta, więc jego wiersz wskazuje wiersz tego magazynu i jego polecenie. Tak samo robią .NET, PowerShell 7 i Windows PowerShell na Windowsie. W odróżnieniu od curla nie sprawdzają, czy certyfikat unieważniono, dlatego `Invoke-WebRequest` potrafi się połączyć tam, gdzie curl zatrzymuje się na sprawdzaniu unieważnienia. Na Linuksie `curl` albo `git` z pakietów dystrybucji, który czyta pakiet certyfikatów dystrybucji, wskazuje wiersz tego pakietu. `npm` bez własnej listy ufa temu, czemu ufa node, na którym działa, więc jego wiersz wskazuje wiersz tego node'a i jego polecenie.

## Jak czytana jest konfiguracja npm

Cert Doctor czyta konfigurację npm tak, jak czyta ją npm 8 i nowsze: domyślne ustawienia npm, plik `npmrc` wewnątrz npm, globalny `npmrc`, twój `.npmrc` i zmienne `npm_config_`, przy czym późniejsze miejsce wygrywa z wcześniejszym. Lista, którą dostaje npm, zastępuje każdą listę, której ufałby jego node, łącznie z `NODE_EXTRA_CA_CERTS`, więc npm z ustawionym `cafile` albo `ca` jest oceniany wyłącznie według tej listy. Przy `cafile` wiersz podaje polecenie, które dopisuje certyfikat do wskazanego pliku, a npm czyta ten plik przy każdym starcie. Lista wpisana do `.npmrc` jako `ca` nie dostaje polecenia, bo plik certyfikatu dopisany do `.npmrc` nie zostałby przeczytany jako certyfikat.

Plik `.npmrc` projektu nie jest czytany, bo to, którego npm użyje, zależy od katalogu, w którym go uruchomiono. npm starszy niż 8, `ca` ustawione w zmiennej `npm_config_ca` albo konfiguracja, której Cert Doctor nie umie przeczytać tak jak npm, daje wiersz, który mówi, dlaczego nie został oceniony.

## Gdy program niczego nie sprawdza

Program można ustawić tak, żeby przyjmował każdy certyfikat, jaki wyśle serwer. Jego połączenie działa wtedy także przez podrobiony serwer, więc nie jest to magazyn, który się zgadza. Wiersz takiego programu mówi `checks no certificate`, nazywa ustawienie i miejsce, w którym je ustawiono, i nie niesie polecenia, bo żaden magazyn niczego za niego nie rozstrzyga. Cert Doctor czyta te ustawienia:

| Program | Ustawienie |
|---|---|
| git | `GIT_SSL_NO_VERIFY` z dowolną wartością albo `http.sslVerify` ustawione na false w konfiguracji gita |
| node | `NODE_TLS_REJECT_UNAUTHORIZED=0`. Kod, który sam prosi o sprawdzenie, nadal je dostaje |
| npm | `strict-ssl` ustawione na false w pliku `.npmrc` albo w zmiennej `npm_config_strict_ssl`. `NODE_TLS_REJECT_UNAUTHORIZED=0` nie dociera do npm, który sam prosi o sprawdzenie |
| pip | `trusted-host` w pliku konfiguracji pipa albo `PIP_TRUSTED_HOST`, gdy nazywa serwer, który diagnozujesz |
| curl | `insecure` w pliku konfiguracji curla, na przykład `.curlrc`, gdy nic innego w tym pliku nie może tego zmienić |

Zdanie warstwy liczy te programy osobno od magazynów. Gdy nic innego nie jest źle, zdanie na górze raportu nazywa pierwszy z nich po „but”.

## Jak pytany jest magazyn Windows

Magazyn Windows jest pytany z wyłączonym każdym pobieraniem z sieci. Windows pobrałby inaczej brakujący certyfikat spod adresu wpisanego w certyfikat przez serwer, który właśnie diagnozujesz, a Cert Doctor łączy się tylko tam, gdzie go skierujesz. Publiczny certyfikat główny, którego Windows po prostu jeszcze nie pobrał, jest odróżniany od urzędu, którego nikt nie zainstalował, na podstawie kopii listy programu certyfikatów głównych Microsoftu, którą ma ta maszyna.

## Kto podpisał certyfikat

Nad wierszami macierz mówi, kto podpisał certyfikat serwera i ile magazynów na tej maszynie ma ten urząd. Gdy podpisujący jest urzędem, który część magazynów ma, a część nie, to zwykle firmowy certyfikat główny albo produkt do inspekcji TLS, który trafił tylko do części maszyny. [Inspekcja TLS](/guides/tls-inspection-corporate-proxy/) mówi, jak to czytać.
