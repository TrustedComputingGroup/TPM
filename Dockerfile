# Build the TPM simulator using cmake from a regular Ubuntu container
FROM ubuntu:26.10
ARG DEBIAN_FRONTEND=noninteractive
ARG TARGETARCH

# Install some basic tools we're going to need to build the simulator.
# Put this first so local docker will cache this step before copying in the code that
# will get built.  This saves a lot of time on Windows development hosts.
# Install OpenSSH (useful for GitHub Actions that need to authenticate to
# private Git repositories) and gcovr (for generating code coverage reports)
# Install zip so we can zip up coverage reports.
RUN apt-get update && apt-get install -y \
  build-essential \
  cmake \
  curl \
  gcc \
  git \
  libssl-dev \
  openssh-client \
  pipx \
  pkg-config \
  wget \
  zip \
  && rm -rf /var/lib/apt/lists/*
RUN pipx install gcovr

# pipx installs gcovr to this directory. Add it to the PATH.
# Note that using ${PATH} may break things: https://stackoverflow.com/a/65119275
ENV PATH="$PATH:/root/.local/bin"

# Install .NET 10
RUN apt-get update && apt-get install -y dotnet-sdk-10.0

# Install Rust
RUN curl https://sh.rustup.rs -sSf | bash -s -- -y
ENV PATH="$PATH:/root/.cargo/bin"

# copy the source tree into a temporary build tree. The argument TPM_SOURCES
# allows downstream users to refer to this Dockerfile to build the TPM
# simulator. By default, it copies the local directory (i.e. the TPM repo) into
# the container to build the simulator. Downstream users could set TPM_SOURCES
# to https://github.com/TrustedComputingGroup/TPM.git to obtain the latest
# published sources.
WORKDIR /build
ARG TPM_SOURCES="./"
ADD ${TPM_SOURCES} ./

# enable building with code coverage
ENV CFLAGS=--coverage

################################################################################
# OpenSSL-based simulators
################################################################################

# Ubuntu 26.10 comes with OpenSSL 4.0.x

# After the build, delete everything but the files needed for coverage analysis
# Limit non-amd64 builds to --parallel 2 to avoid OOM issues on ARM64 under QEMU emulation and ensure stable, resource-friendly builds.
RUN mkdir -p /simulators/openssl4 && \
  cd /simulators/openssl4 && \
  cp -r /build/TPMCmd /simulators/openssl4 && \
  cp -r /build/external /simulators/openssl4 && \
  cd /simulators/openssl4/TPMCmd && \
  cmake -S . -B DebugLinuxOpenSSL4 && \
  if [ "$TARGETARCH" = "amd64" ]; then \
    cmake --build DebugLinuxOpenSSL4 --parallel; \
  else \
    cmake --build DebugLinuxOpenSSL4 --parallel 2; \
  fi && \
  find . -type f -not -regex '.*Simulator\|.*\.gcno\|.*\.c\|.*\.h' -exec rm {} \; && \
  ln -s ./DebugLinuxOpenSSL4/Simulator/Simulator tpm2-simulator

# Symlink /tpm2-simulator to the openssl4 one, for convenience of users who just want "a" simulator.
RUN ln -s /simulators/openssl4/TPMCmd/tpm2-simulator /tpm2-simulator

# Change the working directory for downstream users. It is intended for
# downstream users to mount their code as a volume to this directory, so their
# sources are visible inside the container.
WORKDIR /tpm
