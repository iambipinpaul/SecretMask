FROM mcr.microsoft.com/devcontainers/dotnet:11.0-resolute
USER root
RUN apt-get update && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*
USER vscode
RUN python3 -I -c "from http.client import HTTPSConnection; import ssl"
