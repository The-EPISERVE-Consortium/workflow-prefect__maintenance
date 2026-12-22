FROM prefecthq/prefect:3.7.1-python3.12

# The base image lags behind Debian's security updates (Kerberos libraries)
RUN apt-get update \
 && apt-get install -y --only-upgrade libgssapi-krb5-2 libkrb5-3 libk5crypto3 libkrb5support0 \
 && rm -rf /var/lib/apt/lists/*

ARG GITLEAKS=8.30.1
ADD --checksum=sha256:551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb \
    https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS}/gitleaks_${GITLEAKS}_linux_x64.tar.gz /tmp/gitleaks.tar.gz
RUN tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks && rm /tmp/gitleaks.tar.gz

ARG TRIVY=0.77.0
ADD --checksum=sha256:c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 \
    https://github.com/aquasecurity/trivy/releases/download/v${TRIVY}/trivy_${TRIVY}_Linux-64bit.tar.gz /tmp/trivy.tar.gz
RUN tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy && rm /tmp/trivy.tar.gz

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
