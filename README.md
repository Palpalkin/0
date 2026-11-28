# VPS Assistant — начальный каркас

Это не готовый продукт и не установщик. Созданы минимальное окно WPF, локальная проверка компьютера и создание отдельного ключа Ed25519 без парольной фразы после предупреждения. Код ещё не проверен на Windows. VPN, Kill Switch, SSH-подключение с подтверждением отпечатка, установка сервера, мониторинг, резервное копирование и защищённый запуск Claude не реализованы. Не используйте этот каркас как средство защиты подключения.

Анализ материалов: [docs/SOURCE-AUDIT.md](docs/SOURCE-AUDIT.md). Ветка workflow `Windows experimental build` позволяет вручную собрать предварительный portable-бинарник в GitHub Actions на Windows с .NET 10; артефакт не является проверенным установщиком. Локальная сборка: `dotnet publish VPSAssistant/VPSAssistant.App/VPSAssistant.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true`. Требуются Windows-тесты до распространения.
