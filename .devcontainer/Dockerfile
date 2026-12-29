FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS go

# The full image already ships compiler, Git and OpenSSL.
FROM python:3.13-trixie@sha256:c755b9da2bbf247d2ee0b9ea65436657f28b6e16fe086a8f5a3db99eea1d46de
COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:$PATH PIP_ROOT_USER_ACTION=ignore
# On Windows the project folder belongs to a different user.
RUN git config --system --add safe.directory '*'
