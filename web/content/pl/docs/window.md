---
title: Okno
slug: okno
seoTitle: certdoctor-gui - diagnoza certyfikatów w oknie
description: "certdoctor-gui pokazuje ten sam raport w oknie na Windowsie, Linuksie i macOS: wpisz adres, naciśnij Diagnozuj, przeczytaj raport i zapisz go."
lead: "Ta sama diagnoza bez terminala, dla każdego, kto woli wpisać adres w pole."
---

## Co robi

Wpisz adres, który nie działa, naciśnij **Diagnozuj** i przeczytaj raport: zdanie z przyczyną na górze, warstwy po lewej, dowody każdej z nich obok. Zapisz raport jako HTML, Markdown albo JSON albo naciśnij **Kopiuj do zgłoszenia** (po angielsku **Copy for a ticket**) obok werdyktu: w schowku znajdzie się [krótki tekst](/docs/reports/), gotowy do wklejenia w zgłoszeniu albo e-mailu.

Okno uruchamia wiersz poleceń, który leży obok niego, i pokazuje to, co on zgłasza, więc nie wie niczego, czego nie wie wiersz poleceń, i oba nigdy się nie różnią. Opcje, które oferuje, to flagi wiersza poleceń.

## Po naprawie

Wykonaj komendę z raportu, a potem naciśnij **Uruchom ponownie** (po angielsku **Run again**). Pod nowym werdyktem okno powie, co się różni od poprzedniego przebiegu: czy zmienił się wynik, ile magazynów zaufania zaczęło ufać serwerowi, a ile przestało. **Co się zmieniło** (po angielsku **What changed**), nad warstwami, wymienia każdą różnicę z odpowiedzią wtedy i teraz. Gdy nic się nie zmieniło, okno też to powie.

- Porównuje dwa przebiegi z tym samym adresem i tymi samymi opcjami. Pierwszy przebieg dla danego adresu nie ma się z czym porównać.
- Poprzedni raport zostaje w pamięci do zamknięcia okna. Nie trafia na dysk.
- Na Windowsie okno przed każdą diagnozą czyta od nowa zmienne środowiskowe Twojego konta, więc naprawę komendą `setx` widać od razu po naciśnięciu **Uruchom ponownie**. Terminal, który był już otwarty, ma nadal starą wartość. Jeśli okno uruchomiono z terminala, w którym ta zmienna ma własną wartość, okno dalej używa tamtej wartości.
- Komenda `export` na Linuksie i macOS działa tylko w terminalu, w którym ją wpisano. Żeby sprawdzić taką naprawę, uruchom w nim `certdoctor`.

## Ustawienia

Zakładka **Ustawienia** (po angielsku **Settings**), obok Diagnozy i Narzędzi, zawiera to, z czym okno startuje. Zmiana działa od razu, więc nie ma czego zapisywać.

- **Język** (po angielsku **Language**) - angielski albo polski, albo ten, którego używa system. Raport i odpowiedzi narzędzi zostają po angielsku, bo to tekst, który wypisuje wiersz poleceń.
- **Rozmiar tekstu** - od 100% do 150%. Razem z tekstem rośnie wszystko w oknie.
- **Rozmiar okna** - czy okno ma się otwierać w takim rozmiarze, w jakim je zamknięto.
- **Nowa diagnoza** - skrypt PAC, limity czasu i maskowanie, z którymi zaczyna się każda diagnoza. Nadal można je zmienić dla jednego uruchomienia.
- **Folder** - ten, który okno proponuje przy zapisie raportu.
- **Adresy** - czy okno ma podpowiadać dziesięć ostatnio sprawdzonych adresów. Wyłączone, dopóki tego nie włączysz.

Te ustawienia dotyczą tylko okna. Polecenie `certdoctor` ich nie czyta, więc skrypt daje ten sam wynik na każdej maszynie.

## Gdzie działa

{{< downloads "certdoctor-gui" >}}

Każde archiwum zawiera też wiersz poleceń. [Strona pobierania](/download/) ma je wszystkie.

## Trzymaj jego pliki razem

Okno uruchamia `certdoctor`, który leży obok niego, więc trzymaj pliki archiwum w jednym folderze.

Na Windowsie folder `opengl` zawiera renderer programowy. Na maszynie, której sterownik grafiki nie oferuje OpenGL 2.1 - na maszynie wirtualnej bez akceleracji 3D albo w sesji Pulpitu zdalnego - okno samo uruchamia się z nim ponownie.

Na macOS trzymaj pakiet i dowiązania obok niego razem. Podpis i notaryzacja Apple należą do pakietu, więc program skopiowany z niego osobno nie jest programem, który Apple sprawdził.

Na Linuksie okno potrzebuje sesji pulpitu z OpenGL. Ładuje `libGL.so.1` i `libwayland-client.so.0`, które ma instalacja z pulpitem. Potrzebuje też biblioteki GNU C, glibc, w wersji 2.38 lub nowszej - `ldd --version` pokazuje, którą masz.

## Co zachowuje

Swoje ustawienia, w jednym pliku `settings.json` w folderze użytkownika - `AppData\Roaming\fyne\dev.donislaw.certdoctor` na Windowsie, `~/.config/fyne/dev.donislaw.certdoctor` na Linuksie i `~/Library/Preferences/fyne/dev.donislaw.certdoctor` na macOS. Plik zawiera to, co wybrano w zakładce Ustawienia, folder, do którego ostatnio zapisano raport, i rozmiar, w jakim zamknięto okno. Nie ma w nim żadnego raportu.

Sprawdzane adresy są zapamiętywane tylko wtedy, gdy to włączysz: dziesięć ostatnich, każdy bez ścieżki i bez hasła. **Zapomnij** w zakładce Ustawienia usuwa adresy, ostatni folder i rozmiar okna.

Fyne, biblioteka, w której zbudowano okno, tworzy ten folder, gdy okno startuje, a także pusty folder o tej samej nazwie w folderze pamięci podręcznej użytkownika. Usuń oba, gdy usuwasz okno.

**Wybierz** w okienku zapisu pliku otwiera okno wyboru folderu Twojego systemu: okno Eksploratora na Windowsie, panel otwierania na macOS, okno pulpitu na Linuksie. System może coś o nim zapamiętać. Windows na przykład zapisuje w rejestrze, osobno dla każdego programu, ostatni folder i rozmiar tego okna. Cert Doctor tego zapisu ani nie czyta, ani nie zmienia.
