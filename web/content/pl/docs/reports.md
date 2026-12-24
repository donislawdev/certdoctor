---
title: Raporty i formaty
slug: raporty
seoTitle: Raporty Cert Doctor - Markdown, HTML, JSON i maskowanie
description: "Zapisz raport Cert Doctor jako Markdown do zgłoszenia, samodzielną stronę HTML albo JSON, zamaskuj nazwy hostów przez --redact i zrób stronę z JSON-a."
lead: "Jeden przebieg, cztery sposoby na zachowanie tego, co znalazł, krótki tekst do zgłoszenia i maska na to, co nie powinno wyjść poza firmę."
---

## Cztery formaty

| Format | Flaga | Co to jest |
|---|---|---|
| terminal | domyślny | raport tak, jak go czytasz, na 100 kolumn, w kolorze, gdy wyjściem jest terminal |
| Markdown | `--format md` | ten sam raport jako załącznik do zgłoszenia |
| HTML | `--format html` | jedna samodzielna strona, bez żadnego skryptu i bez pobierania czegokolwiek |
| JSON | `--format json` albo `--json` | raport jako dane, sprawdzony ze schematem, zanim zostanie wypisany |

Wszystkie cztery niosą te same ustalenia. Raport w jednym z nich nie pomija niczego, co ma inny.

## Krótki tekst do zgłoszenia

Cały raport jest długi i w większości mówi o Twojej maszynie. `--format ticket` wypisuje wyciąg do wklejenia w zgłoszeniu albo e-mailu do tego, kto prowadzi serwer:

```
certdoctor https://api.example.com/ --redact --format ticket
```

Zawiera werdykt, każdą warstwę, która nie przeszła, razem z powodem, nazwy warstw, które przeszły, oraz certyfikaty wysłane przez serwer: ich nazwy, daty i odciski palca. Pomija magazyny zaufania, ustawienia proxy i zmienne środowiskowe Twojej maszyny, i mówi o tym w ostatnim akapicie. Gdy ktoś o nie poprosi, wyślij cały raport.

Tekst jest w Markdownie i dobrze się czyta także tam, gdzie Markdown nie jest formatowany. W oknie ten sam tekst kopiuje do schowka przycisk **Kopiuj do zgłoszenia** (po angielsku **Copy for a ticket**) obok werdyktu.

> Zdania w wyciągu mogą zawierać nazwę wewnętrznego hosta albo proxy. Dodaj `--redact`, gdy zgłoszenie wychodzi poza firmę, i przeczytaj tekst przed wysłaniem.

## Zapis do pliku

`--out` zapisuje raport pod podaną ścieżką, zamiast go wypisywać:

```
certdoctor https://api.example.com/ --format html --out report.html
```

Poza certyfikatem, który na twoją prośbę zapisuje `--save-ca` ([macierz zaufania](/docs/trust-matrix/)), to jedyny plik, jaki Cert Doctor kiedykolwiek zapisuje. Jeśli nie da się go zapisać - brak miejsca, brak uprawnień - przebieg kończy się kodem wyjścia `6` i mówi dlaczego.

## Maskowanie wewnętrznych nazw

Raport zawiera wewnętrzne nazwy hostów i ścieżki w systemie plików, a ścieżka do czyjegoś katalogu domowego ma w sobie nazwę konta. To czyni raport przydatnym w zgłoszeniu. `--redact` zastępuje każdą nazwę hosta i nazwę konta w każdej ścieżce etykietą, na przykład `[host-1]` albo `[name-1]`. Reszta ścieżki zostaje, bo mówi, który plik czyta program:

```
certdoctor https://api.example.com/ --redact --format md --out report.md
```

Z poświadczeniami jest inaczej. Hasła do proxy, nagłówki autoryzacji i ciasteczka są maskowane zawsze, z `--redact` i bez, bo maska zależna od flagi jest o jedną zapomnianą flagę od wycieku.

> Przeczytaj raport, zanim wkleisz go w publiczne miejsce. Maskowanie to filtr, a nie gwarancja.

## Strona z zapisanego raportu

`--from` bierze raport zapisany wcześniej z `--json` i zapisuje go jeszcze raz w innym formacie, niczego nie uruchamiając:

```
certdoctor https://api.example.com/ --json --out report.json
certdoctor --from report.json --format html --out report.html
```

Pojedynczy myślnik czyta JSON ze standardowego wejścia. `--from` kończy się kodem wyjścia `0`, gdy strona jest zapisana, cokolwiek znalazł raport, a własny werdykt przebiegu zostaje w raporcie.

## Schemat JSON

`certdoctor --version` wypisuje wersję narzędzia i schematu raportu, który wytwarza, więc plik JSON sprzed pół roku nadal mówi, co go wytworzyło:

```
certdoctor --version
```
