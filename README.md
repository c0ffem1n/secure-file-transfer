# Secure File Transfer — курсовая работа, тема №25

Клиент-серверное Java-приложение для безопасной передачи файлов по TCP с прикладным шифрованием, проверкой цифровой подписи и выбором криптографических алгоритмов.

## Совместимость

- Для запуска готового приложения: Java 16 или новее.
- Для сборки Gradle 8.10.2: JDK 17 или новее (байткод приложения нацелен на Java 16).
- Максимальный размер файла: 100 МиБ.

## Криптографическая схема

1. Для каждого файла генерируется случайный 256-битный ключ.
2. Файл шифруется AES-256-GCM или ChaCha20-Poly1305.
3. Ключ файла оборачивается RSA-OAEP с SHA-256 открытым ключом получателя.
4. Метаданные, обёрнутый ключ и шифротекст подписываются RSA-PSS/SHA-256 или Ed25519.
5. Сервер проверяет подпись до расшифрования и сохранения.
6. Идентификатор принятого пакета сохраняется в постоянном каталоге `.replay`; точный повтор отклоняется.

Открытые ключи необходимо сверять по отпечатку и передавать по независимому доверенному каналу. Самостоятельная передача открытого ключа вместе с файлом не защищает от MITM.

## Сборка и тестирование

```bash
gradle clean test build
```

Сборка создаёт `build/libs/secure-file-transfer-1.0.0.jar`.

Ручная проверка компиляции без Gradle:

```bash
mkdir -p build/classes
javac --release 16 -encoding UTF-8 -Xlint:all -d build/classes $(find src/main/java -name '*.java')
jar --create --file build/secure-file-transfer.jar --main-class ru.spbgut.securetransfer.Main -C build/classes .
```

`--release 16` проверяет уровень API и формат байткода, но не заменяет запуск на реальной JRE 16. CI workflow выполняет `gradle clean test build` на JDK 21.

## Быстрый запуск

Сгенерируйте ключи отдельно у получателя и отправителя:

```bash
java -jar build/libs/secure-file-transfer-1.0.0.jar keygen keys recipient
java -jar build/libs/secure-file-transfer-1.0.0.jar keygen keys sender
```

Передайте отправителю `recipient-enc-public.der`, а получателю — `sender-sign-rsa-public.der` и `sender-sign-ed25519-public.der`. Закрытые ключи не передавайте.

Получатель:

```bash
java -Xmx1g -jar build/libs/secure-file-transfer-1.0.0.jar server 5050 keys/recipient-enc-private.der keys/sender-sign-rsa-public.der keys/sender-sign-ed25519-public.der received
```

Отправитель:

```bash
java -Xmx1g -jar build/libs/secure-file-transfer-1.0.0.jar send 127.0.0.1 5050 ./document.pdf keys/recipient-enc-public.der keys/sender-sign-rsa-private.der keys/sender-sign-ed25519-private.der AES_GCM ED25519
```

Поддерживаются `AES_GCM`/`CHACHA20_POLY1305` и `RSA_PSS`/`ED25519`. Без аргументов запускается интерактивное меню. Для кириллических путей используйте UTF-8 locale/кодировку консоли.

## Ограничения безопасности

- Нет TLS; метаданные и факт соединения видны наблюдателю.
- Нет forward secrecy.
- Ответ сервера не подписан криптографически.
- Файлы до 100 МиБ обрабатываются в памяти; для крупных файлов нужен запас heap и потоковая реализация.
- Сервер последовательно обрабатывает соединения; тайм-аут чтения 30 секунд, общий срок соединения 120 секунд.
- `.replay` растёт; автоматическая ротация не реализована.
- Закрытые ключи DER не зашифрованы паролем. Защищайте их средствами ОС и не включайте в Git.

## Структура

- `src/main/java` — исходный код;
- `src/test/java` — модульные тесты JUnit 5;
- `docs` — диаграммы, состояние исправлений и протокол проверки;
- `.github/workflows/gradle.yml` — автоматическая сборка и тестирование.
