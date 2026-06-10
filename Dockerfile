FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
WORKDIR /src
COPY SqlXmlMonitor/SqlXmlMonitor.csproj SqlXmlMonitor/
RUN dotnet restore SqlXmlMonitor/SqlXmlMonitor.csproj
COPY SqlXmlMonitor/ SqlXmlMonitor/
RUN dotnet publish SqlXmlMonitor/SqlXmlMonitor.csproj -c Release -o /app/publish

FROM mcr.microsoft.com/dotnet/aspnet:8.0 AS final
WORKDIR /app
COPY --from=build /app/publish .
EXPOSE 8080
ENV ASPNETCORE_URLS=http://+:8080
ENTRYPOINT ["dotnet", "SqlXmlMonitor.dll"]
