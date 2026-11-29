# CI image that creates an SBOM with syft and uploads it to Faultline (see DOCS.md).
FROM anchore/syft:v1.57.2 AS syft

FROM alpine:3.22
RUN apk add --no-cache ca-certificates curl jq
COPY --from=syft /syft /usr/local/bin/syft
COPY faultline-sbom /usr/local/bin/faultline-sbom
CMD ["faultline-sbom", "--help"]
