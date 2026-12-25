# Disposable detonation sandbox. Run it with no route out and no cloud identity attached.
# Signatures are baked in because the sandbox has no network: rebuild daily for fresh ones.
FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc AS powershell
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates
RUN case "$(dpkg --print-architecture)" in \
      amd64) arch=x64 sum=8c0150127a24e1d2058b725d205fde9c64217934f9ff7bb1b5e14ccc68a2d798 ;; \
      arm64) arch=arm64 sum=92e565d57588b625d3f086b94101bc5b1250cc22d07f50b02b1f7313fee7ebb0 ;; \
      *) exit 1 ;; \
    esac \
    && curl --fail --silent --show-error --location "https://github.com/PowerShell/PowerShell/releases/download/v7.6.11/powershell-7.6.11-linux-$arch.tar.gz" -o /pwsh.tar.gz \
    && echo "$sum  /pwsh.tar.gz" | sha256sum --check \
    && mkdir -p /opt/powershell && tar -xzf /pwsh.tar.gz -C /opt/powershell && chmod 0755 /opt/powershell/pwsh

FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 strace procps util-linux libicu72 libssl3 zlib1g libgssapi-krb5-2 clamav clamav-freshclam ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 20001 --user-group --no-create-home --home-dir /home/sample --shell /usr/sbin/nologin sample
COPY --from=powershell /opt/powershell /opt/powershell
RUN ln -s /opt/powershell/pwsh /usr/local/bin/pwsh && pwsh -NoLogo -NoProfile -Command '$PSVersionTable.PSVersion.ToString()'
RUN freshclam --stdout && ls -l /var/lib/clamav && rm -rf /var/log/clamav/*
COPY supervisor.py analyse.ps1 again.ps1 /sandbox/
RUN chmod -R go-rwx /sandbox
EXPOSE 8088
CMD ["python3", "-I", "/sandbox/supervisor.py"]
