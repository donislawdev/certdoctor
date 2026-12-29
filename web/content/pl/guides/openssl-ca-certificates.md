---
title: OpenSSL i jego certyfikaty CA
linkTitle: Certyfikaty CA w OpenSSL
slug: openssl-certyfikaty-ca
seoTitle: "openssl verify error 20: przyczyna i naprawa"
description: "Napraw verify error:num=20 w openssl s_client i openssl verify: który cert.pem czyta każdy openssl, co zmienia SSL_CERT_FILE i jakie polecenie uruchomić."
lead: "Każdy openssl czyta listę, z którą go zbudowano. Na jednej maszynie bywa ich kilka, a w Windows ten zainstalowany osobno nie ma żadnej listy."
---

## Którą listę czyta openssl

`openssl version -d` wypisuje folder, dla którego zbudowano dany openssl. Szuka w nim pliku `cert.pem` i katalogu `certs`, i używa obu. W katalogu liczy się tylko plik nazwany skrótem podmiotu certyfikatu, na przykład `4a6481c9.0`. Certyfikat skopiowany tam pod własną nazwą jest niewidoczny.

`SSL_CERT_FILE` wskazuje inny plik zamiast `cert.pem`, a `SSL_CERT_DIR` inny katalog zamiast `certs` ([dokumentacja OpenSSL](https://docs.openssl.org/master/man7/openssl-env/)). Każda z tych zmiennych zastępuje tylko swoją połowę.

| Skąd pochodzi openssl | Co czyta |
|---|---|
| Debian 13, Ubuntu 26.04, Alpine, Arch, Red Hat | pakiet certyfikatów CA dystrybucji |
| Fedora 44, Ubuntu 22.04 | katalog z nazwami ze skrótów, bez pliku |
| openSUSE, SLES | `/var/lib/ca-certificates/ca-bundle.pem`, choć `openssl version -d` wypisuje `/etc/ssl` |
| Git for Windows | plik `cert.pem` w instalacji Gita |
| OpenSSL zainstalowany osobno w Windows | nic, więc odmawia każdemu serwerowi |
| macOS | własny plik, a potem pyta sam system macOS |

## Zobacz, którą listę czyta każdy z nich

```
certdoctor https://adres-ktory-nie-dziala/
```

Każdy openssl w PATH dostaje wiersz w macierzy zaufania. Cert Doctor pyta każdy z nich, dla jakiego folderu go zbudowano, czyta tamtejszą listę i każe temu openssl sprawdzić certyfikat z tej listy. Dzięki temu wiersz podaje listę, której ten openssl naprawdę używa, a nie tę, której powinien.

## Dodaj certyfikat główny

Polecenie z wiersza dopisuje certyfikat dokładnie do tego pliku, który czyta ten openssl:

```
cat '<certificate.pem>' >> '/etc/ssl/certs/ca-certificates.crt'
```

Każdy inny program, który czyta ten plik, też zaufa temu certyfikatowi. Aktualizacja certyfikatów dystrybucji może zapisać plik od nowa, już bez niego. Trwały sposób pokazuje strona [Pakiet CA Linuksa](/guides/linux-ca-bundle/).

Openssl, który czyta tylko katalog, dostaje zdanie zamiast polecenia, bo certyfikat liczy się tam wyłącznie pod nazwą ze skrótu. Pod właściwą nazwą umieszcza go tam `update-ca-certificates` w Debianie i Ubuntu oraz `update-ca-trust` w Fedorze.

## Openssl bez listy

OpenSSL zainstalowany osobno w Windows nie przynosi żadnych urzędów. Wypisuje `verify error:num=20` dla każdego serwera, także zdrowego. Jego wiersz mówi to wprost i nie liczy się jako odmowa wobec serwera, o który pytasz. Od wersji 3.2 OpenSSL może użyć magazynów Windows:

```
openssl s_client -connect example.com:443 -CAstore org.openssl.winstore://
```

W kontenerze ten sam błąd dla każdego serwera zwykle oznacza, że nie zainstalowano pakietu `ca-certificates`.

## Czego nie robić

- **Nie bierz połączenia za zaufanie.** `openssl s_client` wypisuje błąd i mimo to się łączy. Dodaj `-verify_return_error`, żeby się zatrzymał, tak jak inne programy.
- **Nie ustawiaj `SSL_CERT_FILE` dla całego konta na plik z jednym certyfikatem.** Tę zmienną czytają też Python, curl i programy napisane w Go, więc zaczęłyby odmawiać każdej innej stronie.
