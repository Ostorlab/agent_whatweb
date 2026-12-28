##
# MinIO fingerprint for the asset inventory and vulnerable-component matching.
#
# MinIO is an S3-compatible object store. Its API listener sets a `Server`
# header naming the product on every response, including the unauthenticated
# S3 root (`403 AccessDenied`) and `/minio/health/live`. The open-source
# server reports `Server: MinIO`; the commercial AIStor build reports
# `Server: MinIO AIStor`. The landing carries no release string, so version
# extraction is a recorded gap; the Asteroid CVE-2026-55815 rule reads the
# site-replication endpoint behaviour itself.
#
# A fronting proxy may prepend or append its own value (Net::HTTP joins
# repeated Server headers with a comma), so the marker is matched as a
# comma/whitespace-delimited token anywhere in the header value.
##
Plugin.define do
  name "MinIO"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies MinIO and MinIO AIStor from the product token in the Server header its API listener emits on the landing response."
  website "https://min.io/"

  matches [
    {
      :search => "headers[server]",
      :regexp => /(?:^|[\s,])minio(?:[\s,]|$)/i,
      :name => "MinIO Server header",
    },
  ]
end
