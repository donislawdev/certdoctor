---
title: Proxy i skrypt PAC
slug: proxy-i-pac
seoTitle: Którego proxy używa ten adres? Diagnoza proxy i PAC
description: "Przez które proxy naprawdę idzie adres i które programy je omijają: zmienne środowiskowe, ustawienia Windows, skrypt PAC, git, npm, pip, Java i odpowiedź 407."
lead: "Na jednej maszynie o proxy decyduje kilka miejsc naraz, a różne programy słuchają różnych."
---

## Gdzie zapada decyzja o proxy

Warstwa proxy, `L2`, czyta każde miejsce, które może wskazać proxy, i pokazuje je obok siebie:

- **zmienne środowiskowe** - `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` i `NO_PROXY`, każda w obu pisowniach, którymi kierują się narzędzia wiersza poleceń i większość środowisk,
- **ustawienia internetowe Windows** - którymi kierują się Edge, Chrome i programy .NET, razem z adresem skryptu PAC,
- **ustawienia WinHTTP** - którymi kierują się usługi Windows, osobne od powyższych i często od nich różne.

Gdy się nie zgadzają, raport mówi, który program kieruje się którym, więc przeglądarka, która się łączy, i usługa, która nie, przestają być zagadką.

## Które programy używają proxy

Proxy w ustawieniach Windows nie znaczy, że używa go każdy program. Przeglądarka używa, `git` i `npm` w ogóle nie czytają tych ustawień, a programy w Pythonie przestają je czytać, gdy ustawiona jest dowolna zmienna z końcówką `_PROXY`. Dlatego strona się otwiera, a `git clone` kończy się błędem.

O każdym z tych programów, który jest w PATH, raport mówi, czy do tego adresu idzie przez proxy, czy prosto do serwera, i co o tym decyduje: git, curl, Node.js, npm, Yarn, pnpm, Python, pip, Azure CLI, gcloud, Conda, AWS CLI i Java, a w Windows także PowerShell 7 i Windows PowerShell. Odpowiedź pochodzi z własnych ustawień programu, ze zmiennych i z ustawień twojego konta. Żaden program nie jest w tym celu uruchamiany.

Program, który omija proxy wskazane na tej maszynie, dostaje komendę, która go przez nie skieruje:

```
git config --global http.https://api.example.com.proxy http://proxy.example.com:8080
```

Gdy komenda by nie zadziałała albo pokazałaby sekret, zdanie mówi, dlaczego jej nie ma: proxy żąda hasła, nie odpowiedziało albo jego adres zawiera nazwę użytkownika i hasło. Program, któremu ktoś kazał pomijać proxy dla tego adresu, przez `NO_PROXY` albo jego własne ustawienie, nie omija go przez pomyłkę i nie dostaje komendy.

Gdy jakiś program omija proxy, `L2` mówi `WARN` i podaje jego nazwę. Samo ostrzeżenie nie zmienia [kodu wyjścia](/docs/exit-codes/).

## Skrypt PAC

Skrypt automatycznej konfiguracji proxy to mały program w JavaScripcie, który adres po adresie decyduje, którego proxy użyć. Wiele firm puszcza jeden host obok proxy, przez które idzie cała reszta, a jedynym sposobem, żeby wiedzieć, co skrypt robi z twoim adresem, jest jego uruchomienie.

Cert Doctor pobiera skrypt wskazany przez maszynę i uruchamia go w piaskownicy, żeby zobaczyć, dokąd kieruje ten adres. Odpowiedź jest podawana dla samego skryptu, a nie dla ustawienia, które go wskazało, więc dwa ustawienia wskazujące dwa niezgodne skrypty są pokazane oba.

Skrypt działa w osobnym procesie, oddzielnie od diagnozy. Skrypt, który nigdy nie kończy pracy albo żąda więcej pamięci, niż potrzeba do wyboru proxy, zostaje zatrzymany bez zatrzymywania diagnozy: jego wiersz mówi `UNKNOWN`, a reszta raportu jest kompletna.

Skrypt, który nie odpowiada niczym użytecznym, jest raportowany jako `UNKNOWN`, nigdy jako połączenie bezpośrednie: zgadywanie „bez proxy” kazałoby ci szukać w złym miejscu.

## Skrypt PAC, którego maszyna nie wskazuje

`--pac-url` pyta o skrypt po jego adresie, niezależnie od tego, czy cokolwiek na maszynie go wskazuje. Na Linuksie, gdzie nie ma systemowego ustawienia PAC, to jest sposób, żeby zapytać:

```
certdoctor https://api.example.com/ --pac-url http://wpad.example.com/proxy.pac
```

## Czy proxy chce poświadczeń

Gdy proxy ma zastosowanie, Cert Doctor pyta je, czy przyjmie połączenie bez poświadczeń. Proxy, które odpowiada `407 Proxy Authentication Required`, jest wskazane razem z metodami uwierzytelniania, które oferuje. Co z tym zrobić, mówi strona [407 Proxy Authentication Required](/errors/407-proxy-authentication-required/).

## Hasła w adresach proxy

Adres proxy może zawierać nazwę użytkownika i hasło, jak w `http://user:secret@proxy:8080`. Hasło jest odcinane w miejscu, w którym adres jest czytany, więc nigdy nie trafia do raportu ani do dziennika, z `--redact` i bez.
