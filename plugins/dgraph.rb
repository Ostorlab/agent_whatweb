Plugin.define do
  name "Dgraph"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Dgraph Alpha HTTP landing (Dgraph is a distributed graph database). The landing exposes no release; the installed version is served from /health?all, which default WhatWeb aggression does not fetch, so version extraction is a gap recorded against the CVE rule."
  website "https://dgraph.io"

  matches [
    {
      :search => "body",
      :regexp => /Dgraph browser is available for running separately using the dgraph-ratel binary/i,
      :name => "Dgraph Alpha landing",
    },
  ]
end
