---
title: Certyfikaty Azure CLI, gcloud, Condy i AWS CLI
linkTitle: Azure CLI, gcloud, Conda, AWS CLI
slug: azure-cli-gcloud-conda-aws-certyfikaty
seoTitle: "Azure CLI, gcloud, Conda, AWS CLI: certificate verify failed"
description: "Napraw CERTIFICATE_VERIFY_FAILED w Azure CLI, gcloud, Condzie i AWS CLI za firmowym proxy: który plik CA czyta każdy z nich i co go zastępuje."
lead: "Każdy z tych programów przynosi własnego Pythona i własną listę urzędów certyfikacji. Firmowy certyfikat główny w magazynie systemu do nich nie dociera."
---

## Którą listę czyta każdy z nich

Żaden z tej czwórki sam z siebie nie pyta magazynu Windows ani pakietu Linuksa. Każdy ma w swojej instalacji plik z urzędami głównymi, a ustawienie może wskazać inny plik:

| Program | Własna lista | Plik wskazany zamiast niej, pierwszy z ustawionych |
|---|---|---|
| Azure CLI | `certifi/cacert.pem` obok jego Pythona | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE` |
| gcloud | `lib/third_party/certifi/cacert.pem` w SDK | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, właściwość `core/custom_ca_certs_file` |
| Conda | `ssl/cacert.pem` w instalacji albo `certifi/cacert.pem` w tej od Anacondy | `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `ssl_verify` w `.condarc` albo `CONDA_SSL_VERIFY` |
| AWS CLI w wersji 2 | `awscli/botocore/cacert.pem` | `AWS_CA_BUNDLE`, `ca_bundle` profilu, `REQUESTS_CA_BUNDLE` |

**Wskazany w ten sposób plik zastępuje własną listę programu, a nie dokłada się do niej.** Z plikiem, w którym jest tylko certyfikat główny firmy, program odmówi każdej stronie, która nie idzie przez firmowe proxy. Włóż do niego także urzędy publiczne, na przykład kopiując własną listę programu i dopisując swój certyfikat na końcu.

`SSL_CERT_FILE` niczego w nich nie zmienia, poza Condą ustawioną na `ssl_verify: truststore`.

## Zobacz, czego potrzebuje każdy z nich

```
certdoctor https://management.azure.com/
```

Każdy Azure CLI, gcloud, Conda i AWS CLI w wersji 2 w PATH dostaje wiersz w macierzy zaufania, o nazwie `azure-cli`, `gcloud`, `conda` i `aws-cli`. Wiersz mówi, który plik program czyta na tej maszynie, które ustawienie go wybrało i czy ten plik ufa temu, co przysłał serwer. Cert Doctor czyta pliki i ustawienia. Nie uruchamia żadnego z tych programów.

## Dodaj certyfikat główny

Polecenie z wiersza dopisuje certyfikat dokładnie do tego pliku, który czyta program:

```
cat '<certificate.pem>' >> '/opt/az/lib/python3.14/site-packages/certifi/cacert.pem'
```

**Aktualizacja programu zapisuje jego własną listę od nowa, bez twojego certyfikatu.** Po aktualizacji uruchom polecenie jeszcze raz albo trzymaj własny plik, z urzędami publicznymi i swoim certyfikatem, i wskaż go w ustawieniu z tabeli. Tego pliku aktualizacja nie rusza.

Condzie można też kazać pytać system operacyjny obok jej własnej listy: `conda config --set ssl_verify truststore` ([dokumentacja Condy](https://docs.conda.io/projects/conda/en/latest/user-guide/configuration/settings.html)). Na Windowsie firmowy certyfikat główny, który dział IT włożył do magazynu Windows, dociera wtedy do Condy.

## Czego nie robić

`AZURE_CLI_DISABLE_CONNECTION_VERIFICATION`, `gcloud config set auth/disable_ssl_validation true` i `conda config --set ssl_verify false` wyłączają sprawdzanie, a program wysyła wtedy twoje dane logowania do każdego serwera, który odpowie. Azure CLI czyta swoją zmienną jak przełącznik: dowolny tekst, także `0` i `false`, wyłącza sprawdzanie. Gdy któreś z tych ustawień jest włączone, wiersz w macierzy zaufania mówi `checks no certificate`.
