# Secure File Transfer — курсовая работа, тема №25

Клиент-серверное Java-приложение для безопасной передачи одного файла по TCP. Содержимое шифруется, ключ содержимого защищается RSA-OAEP, метаданные и шифротекст подписываются. Минимальная версия Java — **16**.

## Криптографическая схема

1. Для каждого файла генерируется случайный 256-битный ключ.
2. Файл шифруется AES-256-GCM или ChaCha20-Poly1305.
3. Ключ содержимого шифруется открытым RSA-ключом получателя (OAEP, SHA-256, MGF1-SHA-256).
4. Метаданные, защищённый ключ и шифротекст подписываются RSA-PSS/SHA-256 или Ed25519.
5. Сервер проверяет подпись до расшифрования и сохранения.
6. Отпечаток принятого пакета сохраняется в постоянном каталоге \`.replay\`; повтор идентичного подписанного пакета отклоняется.

Открытые ключи необходимо сверять по отпечатку и передавать по независимому доверенному каналу. Самостоятельная передача открытого ключа вместе с файлом не защищает от MITM.

## Требования

- JDK/JRE 16 или новее.
- Gradle 8.x для сборки и запуска тестов.
- Свободный TCP-порт и права на чтение ключей/файла и запись в каталог получателя.

## Сборка и тестирование

\`\`\`bash
gradle clean test build
\`\`\`

Исполняемый JAR создаётся в \`build/libs/secure-file-transfer-1.0.0.jar\`.

Сборка вручную без Gradle (JDK 16+):

\`\`\`bash
mkdir -p build/classes
javac --release 16 -encoding UTF-8 -Xlint:all -d build/classes $(find src/main/java -name '*.java')
jar --create --file build/secure-file-transfer.jar --main-class ru.spbgut.securetransfer.Main -C build/classes .
\`\`\`

В проверочной среде исходники скомпилированы на OpenJDK 21 с \`--release 16\`; major version байткода — 60. Это подтверждает совместимость с Java SE API 16, но не заменяет запуск на реальной JRE 16. Для кириллических путей в Linux требуется UTF-8 locale, например \`LC_ALL=C.UTF-8\`.

## Быстрый запуск

Сгенерируйте ключи отдельно у получателя и отправителя:

\`\`\`bash
java -jar build/libs/secure-file-transfer-1.0.0.jar keygen keys recipient
java -jar build/libs/secure-file-transfer-1.0.0.jar keygen keys sender
\`\`\`

Передайте отправителю \`recipient-enc-public.der\`, а получателю — \`sender-sign-rsa-public.der\` и \`sender-sign-ed25519-public.der\`. Закрытые ключи не передавайте.

На стороне получателя:

\`\`\`bash
java -Xmx1g -jar build/libs/secure-file-transfer-1.0.0.jar server 5050 keys/recipient-enc-private.der keys/sender-sign-rsa-public.der keys/sender-sign-ed25519-public.der received
\`\`\`

На стороне отправителя:

\`\`\`bash
java -Xmx1g -jar build/libs/secure-file-transfer-1.0.0.jar send 127.0.0.1 5050 ./document.pdf keys/recipient-enc-public.der keys/sender-sign-rsa-private.der keys/sender-sign-ed25519-private.der AES_GCM ED25519
\`\`\`

Поддерживаются \`AES_GCM\` / \`CHACHA20_POLY1305\` и \`RSA_PSS\` / \`ED25519\`. Без аргументов запускается интерактивное меню.

## Ограничения безопасности

- Максимальный размер файла — 100 МиБ; обработка выполняется в памяти. Для верхней границы нужен запас heap; потоковая передача не реализована.
- Сервер последовательно обрабатывает соединения; тайм-аут чтения — 30 секунд, общий срок соединения — 120 секунд.
- Один TCP-сеанс передаёт один файл. Сервер возвращает однобайтовый ACK; он не подписан и не защищён MAC.
- TLS и forward secrecy отсутствуют. Метаданные и факт соединения видны наблюдателю.
- Каталог \`.replay\` растёт со временем и требует контролируемой ротации.
- Закрытые ключи DER не защищены паролем. На POSIX-системах файлы создаются с правами \`0600\`; ключи и журналы исключены из Git.
- В Linux для Unicode-путей используйте UTF-8 locale.

## Структура

- \`src/main/java\` — исходный код приложения;
- \`src/test/java\` — модульные тесты JUnit 5;
- \`docs\` — протокол тестирования и список исправлений;
- \`.github/workflows\` — CI для JDK 16 и 21.

## Проверки

В GitHub Actions настроен запуск \`gradle clean test build\` на JDK 16 и 21. Локально подтверждены компиляция \`--release 16\` и интеграционные сценарии; JUnit/Gradle и запуск на реальной JRE 16 в локальной среде подготовки не подтверждались. Подробности и ограничения — в [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).
