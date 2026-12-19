Plugin.define do
  name "Apache Jena Fuseki"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the Apache Jena Fuseki web administration UI from its landing document: the exact Apache Jena Fuseki UI title together with the shipped Vite static-index bundle. The landing carries no release, so version extraction is a gap; the CVE-2026-150738 rule reads /$/server and the SHACL validation behaviour itself."
  website "https://jena.apache.org/documentation/fuseki2/"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Apache Jena Fuseki UI\s*<\/title>)(?=.*<script[^>]+src\s*=\s*["'][^"']*\/static\/index-[^"']+\.js)/mi,
      :name => "Apache Jena Fuseki UI title and static-index bundle",
    },
  ]
end
