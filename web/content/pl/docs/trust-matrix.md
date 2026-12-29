---
title: Macierz zaufania
slug: macierz-zaufania
seoTitle: Macierz zaufania - które magazyny na tej maszynie odmawiają
description: "Cert Doctor pyta każdy magazyn zaufania na maszynie - Windows, Linux, JDK, git, curl, node, npm, Python, pip, .NET, WSL - i wypisuje naprawę dla każdego."
lead: "Przeglądarka działa, curl działa, aplikacja nie. To kilka magazynów zaufania, które się nie zgadzają, a macierz zaufania pokazuje które."
---

## Dlaczego odpowiedzi jest więcej niż jedna

Każde środowisko ma własne zdanie o tym, komu ufać. Java trzyma plik `cacerts` w każdej instalacji, a maszyna programisty często ma kilka JDK, z których ktoś naprawił jeden. Git for Windows ma własny pakiet certyfikatów. Node.js jest zbudowany z własną listą, a npm, yarn i pnpm do wersji 11 ufają tej liście, chyba że ich konfiguracja daje im własną. Python i pip czytają listę, z którą je skonfigurowano. Azure CLI, gcloud, Conda i AWS CLI przynoszą własne listy. .NET i PowerShell na Windowsie pytają magazyn Windows. Certyfikat, który firma dodała do magazynu Windows, trafia do części z nich, a do reszty nie, i dlatego jeden program się łączy, a następny nie.

Macierz zaufania zadaje każdemu z nich to samo pytanie o ten sam łańcuch: czy ten magazyn ufa temu, co pokazał serwer?

## Magazyny, które pyta

Jeden wiersz na magazyn, a nie na środowisko:

| Wiersz | Który magazyn |
|---|---|
| `system-store` na Windowsie | magazyn certyfikatów Windows, dwa razy: tak, jak widzi go twoje konto (`CurrentUser`), i tak, jak widzą go usługi (`LocalMachine`) |
| `system-store` na Linuksie | pakiet certyfikatów CA dystrybucji |
| `wsl` | na Windowsie pakiet certyfikatów CA każdej uruchomionej dystrybucji WSL, po jednym wierszu na dystrybucję |
| `java` | `cacerts` każdego JDK i JRE, jakie znajdzie, każdy jako osobny wiersz |
| `git` | każdy `git`, jaki znajdzie, i pakiet, który czyta każdy z nich |
| `curl` | każdy `curl`, jaki znajdzie, i magazyn, który czyta każdy z nich |
| `openssl` | każdy `openssl` w PATH, według listy, z którą go zbudowano, albo tej, którą wskazują `SSL_CERT_FILE` i `SSL_CERT_DIR` |
| `node` | każdy `node` w PATH, według listy, której ufa ta binarka |
| `npm`, `yarn` | każdy `npm` i `yarn` w PATH, według listy node'a, na którym działa, albo listy, którą daje mu jego konfiguracja |
| `pnpm` | każdy `pnpm` w PATH, tak samo do pnpm 11. pnpm 12 nie potrzebuje node'a i jest oceniany według magazynu tej maszyny |
| `python` | każdy Python w PATH, według listy, której ufa jego moduł `ssl` |
| `pip` | `pip` każdego Pythona, według jego własnej reguły |
| `azure-cli`, `gcloud`, `conda`, `aws-cli` | każdy Azure CLI, Google Cloud CLI, Conda i AWS CLI w wersji 2 w PATH, według listy, którą ze sobą przynosi, albo pliku wskazanego przez jego ustawienia lub zmienną |
| `dotnet`, `pwsh`, `powershell` | na Windowsie każdy `dotnet`, PowerShell 7 i Windows PowerShell w PATH, według magazynu Windows tego konta |

Raport wymienia rodziny, o które pytał, więc brakujący wiersz zawsze znaczy, że nikt nie patrzył, a nigdy, że magazyn się zgodził. Na maszynie, na której powstał Cert Doctor, jeden przebieg w listopadzie 2026 przeczytał siedemnaście magazynów, w tym osiem środowisk Javy.

## Polecenie dla każdego magazynu

Magazyn, który odmawia, bo nie zna urzędu certyfikacji, dostaje polecenie, które dodaje do niego certyfikat. Polecenia tylko dodają: żadne nie usuwa ani nie zastępuje tego, co magazyn już ma.

| Magazyn | Polecenie, w postaci, w jakiej wypisuje je wiersz |
|---|---|
| Windows, `LocalMachine` | `certutil -addstore Root "<certificate.pem>"`, wymaga uprawnień administratora |
| Windows, `CurrentUser` | `certutil -user -addstore Root "<certificate.pem>"`, po którym Windows prosi o potwierdzenie |
| JDK albo JRE | `keytool -importcert` tej samej instalacji do jej własnego `cacerts`, z prawdziwymi ścieżkami |
| git, curl, openssl, pakiet Linuksa, lista Azure CLI, gcloud, Condy albo AWS CLI, plik CA czytany przez Pythona, pipa, npm, yarna albo pnpm | dopisanie certyfikatu na koniec dokładnie tego pliku: `cat` na Linuksie i macOS, `cmd /c copy /b` na Windowsie |
| dystrybucja WSL | jedna linia uruchamiana w Windowsie, która dodaje certyfikat do pakietu dystrybucji i zostawia kopię w folderze, z którego ten pakiet jest odbudowywany |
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

Program, który ocenia według innego magazynu, mówi to, zamiast go powtarzać. curl zbudowany na Schannel, bibliotece TLS Windows, ufa temu, czemu ufa magazyn Windows tego konta, więc jego wiersz wskazuje wiersz tego magazynu i jego polecenie. Tak samo robią .NET, PowerShell 7 i Windows PowerShell na Windowsie. W odróżnieniu od curla nie sprawdzają, czy certyfikat unieważniono, dlatego `Invoke-WebRequest` potrafi się połączyć tam, gdzie curl zatrzymuje się na sprawdzaniu unieważnienia. Na Linuksie `curl` albo `git` z pakietów dystrybucji, który czyta pakiet certyfikatów dystrybucji, wskazuje wiersz tego pakietu. `npm`, `yarn` albo `pnpm` bez własnej listy ufa temu, czemu ufa node, na którym działa, więc jego wiersz wskazuje wiersz tego node'a i jego polecenie. pnpm 12 ufa zamiast tego magazynowi tej maszyny i tam wskazuje jego wiersz.

## Openssl bez listy

OpenSSL zainstalowany osobno w Windows nie przynosi żadnych urzędów. Tak samo jest z openssl w kontenerze bez pakietu `ca-certificates`. Taki openssl odmawia każdemu serwerowi, więc jego odmowa nic nie mówi o tym, o który pytasz. Jego wiersz mówi, że nie ma listy i jak mu ją dać, a kod wyjścia się przez to nie zmienia. Strona [OpenSSL i jego certyfikaty CA](/guides/openssl-ca-certificates/) mówi, którą listę czyta każdy openssl.

## Jak czytana jest dystrybucja WSL

Dystrybucja WSL to osobny Linux. Jej `curl` i `git` czytają pakiet certyfikatów CA, który jest w niej, i niczego nie biorą z magazynów Windows, więc korzeń firmy zainstalowany w Windowsie do nich nie trafia. Na Windowsie Cert Doctor czyta ten pakiet przez `wsl.exe` i niczego w dystrybucji nie zmienia.

Dystrybucja, która nie działa, nie jest uruchamiana, bo samo zajrzenie do niej by ją uruchomiło. Jej wiersz to mówi: uruchom dystrybucję, na przykład otwierając jej terminal, i uruchom Cert Doctora jeszcze raz. Dystrybucje samego Docker Desktop nie mają wiersza, bo nie działa w nich żaden twój program.

Polecenie uruchamia się w Windowsie, w Wierszu polecenia albo w PowerShellu, i nie wymaga uprawnień administratora. Działa jako root wewnątrz dystrybucji, na co WSL pozwala twojemu kontu bez hasła. Programy, które czytają ten pakiet, ufają certyfikatowi od następnego uruchomienia. W Fedorze i dystrybucjach zbudowanych z Red Hata OpenSSL i Python widzą go dopiero po uruchomieniu tam `update-ca-trust`, i wiersz to mówi.

Jeden wiersz obejmuje jeden pakiet. Java, Node.js i pip wewnątrz dystrybucji mogą mieć własne listy, a o nie z Windowsa nikt nie pyta. Żeby je ocenić, uruchom w dystrybucji Cert Doctora dla Linuksa.

## Jak czytana jest konfiguracja npm

Cert Doctor czyta konfigurację npm tak, jak czyta ją npm 8 i nowsze: domyślne ustawienia npm, plik `npmrc` wewnątrz npm, globalny `npmrc`, twój `.npmrc` i zmienne `npm_config_`, przy czym późniejsze miejsce wygrywa z wcześniejszym. Lista, którą dostaje npm, zastępuje każdą listę, której ufałby jego node, łącznie z `NODE_EXTRA_CA_CERTS`, więc npm z ustawionym `cafile` albo `ca` jest oceniany wyłącznie według tej listy. Przy `cafile` wiersz podaje polecenie, które dopisuje certyfikat do wskazanego pliku, a npm czyta ten plik przy każdym starcie. Lista wpisana do `.npmrc` jako `ca` nie dostaje polecenia, bo plik certyfikatu dopisany do `.npmrc` nie zostałby przeczytany jako certyfikat.

Plik `.npmrc` projektu nie jest czytany, bo to, którego npm użyje, zależy od katalogu, w którym go uruchomiono. npm starszy niż 8, `ca` ustawione w zmiennej `npm_config_ca` albo konfiguracja, której Cert Doctor nie umie przeczytać tak jak npm, daje wiersz, który mówi, dlaczego nie został oceniony.

## Jak czytana jest konfiguracja yarna i pnpm

yarn i pnpm zaglądają w inne miejsca niż npm, a każda linia wydań ma własne. Cert Doctor odczytuje z zainstalowanych plików, którą wersję uruchamia dany program. Nigdy nie uruchamia yarna ani pnpm, żeby zapytać, bo każdy z nich może przy starcie pobrać inną wersję.

| Program | Skąd bierze własną listę | Co wyłącza sprawdzanie |
|---|---|---|
| yarn 1 | `cafile` albo `ca` w `.yarnrc` lub `.npmrc` albo zmienna `yarn_cafile` lub `npm_config_cafile` | `strict-ssl false` w `.yarnrc` albo `YARN_STRICT_SSL=false`. To samo ustawienie w `.npmrc` nic tu nie robi |
| yarn 4 | `httpsCaFilePath` w twoim `.yarnrc.yml` albo `YARN_HTTPS_CA_FILE_PATH`. Nie czyta `.npmrc` | `enableStrictSsl: false` w `.yarnrc.yml` albo `YARN_ENABLE_STRICT_SSL=false` |
| pnpm 8, 9 i 10 | `cafile` albo `ca` w `.npmrc`, `ca` we własnym pliku `rc` pnpm albo zmienna `npm_config_cafile` | `strict-ssl=false` w tych samych plikach albo `npm_config_strict_ssl=false` |
| pnpm 11 | `cafile` albo `ca` w `.npmrc` lub we własnym `auth.ini` pnpm, `cafile` w jego `config.yaml` albo zmienna `pnpm_config_cafile` | `strict-ssl=false` w tych samych dwóch plikach, `strictSsl: false` w `config.yaml` albo `pnpm_config_strict_ssl=false` |
| pnpm 12 | `cafile` i `ca` w `.npmrc` lub `auth.ini`, a gdy ustawiono oba, liczą się oba | to samo co w pnpm 11 |

Własna lista zastępuje każdą listę, której ufałby node, łącznie z `NODE_EXTRA_CA_CERTS`. Wyjątkiem jest pnpm 12: jego lista zastępuje magazyn tej maszyny, a certyfikaty wskazane przez `NODE_EXTRA_CA_CERTS` są dodawane do tej, której używa.

pnpm 12 odrzuca też serwer, którego własny certyfikat mówi, że jest urzędem certyfikacji, a tak bywa z certyfikatem podpisanym przez samego siebie, zrobionym dla serwera deweloperskiego. Żaden certyfikat dodany do magazynu tego nie zmieni, więc wiersz nazywa regułę i nie podaje polecenia. Naprawą jest certyfikat serwera, który nie jest oznaczony jako urząd.

Część z nich dostaje wiersz, który mówi, dlaczego nie zostały ocenione: yarn 2 i 3, pnpm uruchamiany przez Corepack, bo ten uruchamia wersję wskazaną przez każdy projekt, pnpm z listą ustawioną tylko dla rejestru, który diagnozujesz, oraz każdy z nich, którego `ca` ustawiono tam, gdzie Cert Doctor go nie czyta, na przykład w zmiennej albo w `config.yaml` pnpm 11. yarn uruchamiany przez Corepack jest oceniany, gdy nic ustawionego na tej maszynie nie sprawiłoby, że jego wersje odpowiedzą różnie. Pliki projektu nie są czytane z tego samego powodu co w npm.

## Jak czytane są Azure CLI, gcloud, Conda i AWS CLI

Każdy z tych programów przynosi własnego Pythona i listę urzędów w swojej instalacji, a magazynu tej maszyny sam z siebie nie pyta. Cert Doctor znajduje instalację po programie z PATH, czyta jej pliki i ustawienia i żadnego z nich nie uruchamia. Plik wskazany przez jedno z tych ustawień zastępuje listę programu, a gdy ustawiono kilka, wygrywa pierwsze w wierszu:

| Program | Co wskazuje inną listę |
|---|---|
| Azure CLI | `REQUESTS_CA_BUNDLE`, potem `CURL_CA_BUNDLE` |
| gcloud | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, potem właściwość `core/custom_ca_certs_file`. Gdy proxy ustawiono we właściwościach samego gcloud, te dwie zmienne nic nie robią |
| Conda | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, potem `ssl_verify` z `CONDA_SSL_VERIFY` albo z pliku `.condarc` |
| AWS CLI w wersji 2 | `AWS_CA_BUNDLE`, `ca_bundle` używanego profilu, potem `REQUESTS_CA_BUNDLE` |

Conda z `ssl_verify` ustawionym na `truststore` pyta system operacyjny obok swojej listy, a jej wiersz mówi `truststore`. Na Windowsie, gdy jej własna lista odmawia, wiersz wskazuje magazyn Windows tego konta.

Polecenie dopisuje certyfikat do pliku, który czyta program. Gdy to jego własna lista, aktualizacja programu zapisuje ją od nowa bez certyfikatu, i wiersz to mówi. Strona [Certyfikaty Azure CLI, gcloud, Condy i AWS CLI](/guides/azure-cli-gcloud-conda-aws-certificates/) mówi, jak utrzymać tę zmianę.

Część z nich dostaje wiersz, który mówi, dlaczego nie zostały ocenione: Azure CLI z pipa albo z Homebrew, AWS CLI w wersji 1 i każdy z nich z pakietem, przez który jego Python pyta system operacyjny, na przykład `pip-system-certs`. Plik z danymi logowania AWS też może wskazać `ca_bundle`. Cert Doctor nigdy go nie otwiera, bo są w nim tajne klucze, i polecenie w wierszu to mówi.

## Gdy program niczego nie sprawdza

Program można ustawić tak, żeby przyjmował każdy certyfikat, jaki wyśle serwer. Jego połączenie działa wtedy także przez podrobiony serwer, więc nie jest to magazyn, który się zgadza. Wiersz takiego programu mówi `checks no certificate`, nazywa ustawienie i miejsce, w którym je ustawiono, i nie niesie polecenia, bo żaden magazyn niczego za niego nie rozstrzyga. Cert Doctor czyta te ustawienia:

| Program | Ustawienie |
|---|---|
| git | `GIT_SSL_NO_VERIFY` z dowolną wartością albo `http.sslVerify` ustawione na false w konfiguracji gita |
| node | `NODE_TLS_REJECT_UNAUTHORIZED=0`. Kod, który sam prosi o sprawdzenie, nadal je dostaje |
| npm | `strict-ssl` ustawione na false w pliku `.npmrc` albo w zmiennej `npm_config_strict_ssl`. `NODE_TLS_REJECT_UNAUTHORIZED=0` nie dociera do npm, który sam prosi o sprawdzenie |
| yarn, pnpm | ustawienia z ostatniej kolumny tabeli wyżej. `NODE_TLS_REJECT_UNAUTHORIZED=0` do nich też nie dociera |
| pip | `trusted-host` w pliku konfiguracji pipa albo `PIP_TRUSTED_HOST`, gdy nazywa serwer, który diagnozujesz |
| Azure CLI | `AZURE_CLI_DISABLE_CONNECTION_VERIFICATION` z dowolnym tekstem, także `0` i `false` |
| gcloud | właściwość `auth/disable_ssl_validation` albo `CLOUDSDK_AUTH_DISABLE_SSL_VALIDATION`, gdy nie ustawiono ani `REQUESTS_CA_BUNDLE`, ani `CURL_CA_BUNDLE` |
| Conda | `ssl_verify` ustawione na false albo `CONDA_SSL_VERIFY`, gdy nie ustawiono żadnej z tych dwóch zmiennych |
| curl | `insecure` w pliku konfiguracji curla, na przykład `.curlrc`, gdy nic innego w tym pliku nie może tego zmienić |

Zdanie warstwy liczy te programy osobno od magazynów. Gdy nic innego nie jest źle, zdanie na górze raportu nazywa pierwszy z nich po „but”.

## Jak pytany jest magazyn Windows

Magazyn Windows jest pytany z wyłączonym każdym pobieraniem z sieci. Windows pobrałby inaczej brakujący certyfikat spod adresu wpisanego w certyfikat przez serwer, który właśnie diagnozujesz, a Cert Doctor łączy się tylko tam, gdzie go skierujesz. Publiczny certyfikat główny, którego Windows po prostu jeszcze nie pobrał, jest odróżniany od urzędu, którego nikt nie zainstalował, na podstawie kopii listy programu certyfikatów głównych Microsoftu, którą ma ta maszyna.

## Kto podpisał certyfikat

Nad wierszami macierz mówi, kto podpisał certyfikat serwera i ile magazynów na tej maszynie ma ten urząd. Gdy podpisujący jest urzędem, który część magazynów ma, a część nie, to zwykle firmowy certyfikat główny albo produkt do inspekcji TLS, który trafił tylko do części maszyny. [Inspekcja TLS](/guides/tls-inspection-corporate-proxy/) mówi, jak to czytać.
