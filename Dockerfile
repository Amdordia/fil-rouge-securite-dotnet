# Image de l'API sécurisée : build multi-étapes, image finale « chiseled » (sans shell ni gestionnaire de paquets),
# utilisateur non root. Épingler l'image par digest (@sha256:...) en production ; Dependabot la met à jour.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY securise/Api.csproj securise/packages.lock.json securise/
RUN dotnet restore securise --locked-mode
COPY securise/ securise/
RUN dotnet publish securise -c Release --no-restore -o /app

FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled
WORKDIR /app
COPY --from=build /app .
USER $APP_UID
ENV ASPNETCORE_ENVIRONMENT=Production DOTNET_EnableDiagnostics=0
ENTRYPOINT ["dotnet", "Api.dll"]
