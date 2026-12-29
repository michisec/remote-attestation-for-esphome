FROM golang:1.27.5-trixie AS go

# The full image already ships compiler, Git and OpenSSL.
FROM python:3.13-trixie
COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:$PATH PIP_ROOT_USER_ACTION=ignore
# On Windows the project folder belongs to a different user.
RUN git config --system --add safe.directory '*'
