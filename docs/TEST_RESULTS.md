# Протокол проверки Secure File Transfer

## Повторная проверка от 15.12.2026

- [GitHub Actions](https://github.com/c0ffem1n/secure-file-transfer/actions/runs/49636764237): сборка на JDK 21, проверка байткода Java 16 и выгрузка JAR прошли. В локальной сборке того же Java-кода Gradle 8.10.2 выполнил 13 тестов JUnit, без ошибок и пропусков.
- На Linux с Temurin 16.0.2 готовый JAR запустился. При переносе файлов по `127.0.0.1` проверены все четыре пары алгоритмов: два алгоритма шифрования и два алгоритма подписи. Во всех случаях исходный и полученный файлы совпали побайтно.
- Сервер отклонил отправителя, ключу которого не доверяет, и файл, зашифрованный не для того получателя. В обоих случаях файл не сохранился. При повторном имени прежний файл не был перезаписан.
- После отказов сервер принял файл размером ровно 100 МиБ при `-Xmx1g` на клиенте и сервере, содержимое совпало. Нагрузочный тест и проверка между отдельными машинами не проводились.

## Проверка от 14.12.2026

Дата проверки: 14.12.2026. Среда: Linux, OpenJDK 21.0.12. Компиляция выполнена с `javac --release 16`; сервер и клиент запускались отдельными JVM-процессами на `127.0.0.1`.

## Подтверждённые проверки

| ID | Сценарий | Результат | Статус |
|---|---|---|---|
| INT-01 | AES-GCM + RSA-PSS | Полученный файл побайтно совпал с исходным (`cmp`) | PASS |
| INT-02 | AES-GCM + Ed25519 | Полученный файл побайтно совпал с исходным | PASS |
| INT-03 | ChaCha20-Poly1305 + RSA-PSS | Полученный файл побайтно совпал с исходным | PASS |
| INT-04 | ChaCha20-Poly1305 + Ed25519 | Полученный файл побайтно совпал с исходным | PASS |
| INT-05 | Пустой файл | Файл размером 0 байт принят корректно | PASS |
| INT-06 | Бинарный файл 1 МиБ | Полученный файл побайтно совпал с исходным | PASS |
| INT-07 | Кириллическое имя с пробелами | Успех при `LC_ALL=C.UTF-8`; пробелы заменены на `_` | PASS |
| SEC-01 | Недоверенная подпись | Сервер отклонил пакет; клиент получил отказ | PASS |
| SEC-02 | Неверный ключ получателя | RSA-OAEP не восстановил ключ; файл не сохранён | PASS |
| SEC-03 | Повторное имя | Перезапись не произошла; клиент получил отказ | PASS |
| SEC-04 | Повтор идентичного подписанного пакета | Повторный вызов `TransferServer.receive` отклонён журналом `.replay` | PASS |
| SEC-05 | Изменённый ciphertext | AES-GCM и ChaCha20-Poly1305 отклонили изменение | PASS |
| SEC-06 | Некорректный nonce (8 байт) | Криптографическая операция отклонена | PASS |
| NET-01 | Неверный magic | Сервер отклонил соединение и остался работоспособен | PASS |
| NET-02 | Длина поля 1 000 000 000 байт | Отрицательный ACK; сервер остался работоспособен | PASS |
| NET-03 | Лишний байт после пакета | Парсер отклонил пакет | PASS |
| FILE-01 | Файл 100 МиБ + 1 байт | Клиент отклонил файл до TCP-соединения | PASS |
| KEY-01 | Права закрытого ключа в Linux | Файл создан с правами `0600` | PASS |
| BUILD-01 | Компиляция | `javac --release 16 -encoding UTF-8 -Xlint:all` завершилась успешно | PASS |
| BUILD-02 | Байткод | `javap` показал major version `60` (Java 16) | PASS |

## Не выполнено в первом прогоне

- `gradle clean test build`: Gradle отсутствовал; JUnit 5 тесты добавлены, но их фактический запуск не подтверждён.
- Запуск на реальной JRE 16: установлена только JDK 21. `--release 16` не заменяет запуск на JRE 16.
- End-to-end передача файла ровно 100 МиБ: в этом прогоне проверен отказ для 100 МиБ + 1 байт.
- Windows и передача между двумя физическими компьютерами не проверялись.

## Повторение локальной проверки

```bash
javac --release 16 -encoding UTF-8 -Xlint:all -d build/classes $(find src/main/java -name '*.java')
jar --create --file build/secure-file-transfer.jar --main-class ru.spbgut.securetransfer.Main -C build/classes .
java -jar build/secure-file-transfer.jar keygen keys recipient
java -jar build/secure-file-transfer.jar keygen keys sender
java -Xmx1g -jar build/secure-file-transfer.jar server 5050 keys/recipient-enc-private.der keys/sender-sign-rsa-public.der keys/sender-sign-ed25519-public.der received
java -Xmx1g -jar build/secure-file-transfer.jar send 127.0.0.1 5050 ./document.pdf keys/recipient-enc-public.der keys/sender-sign-rsa-private.der keys/sender-sign-ed25519-private.der AES_GCM ED25519
```

Сравнение файлов выполняется командой `cmp source-file received/source-file`. Для кириллических путей в Linux задайте `LC_ALL=C.UTF-8`.
