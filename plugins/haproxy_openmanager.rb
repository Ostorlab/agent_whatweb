##
# HAProxy OpenManager fingerprint for the asset inventory and
# vulnerable-component matching.
#
# HAProxy OpenManager serves a Create React App shell from its frontend. The
# shell carries the exact product title and the product description meta tag in
# the landing response:
#
#   <meta name="description"
#         content="HAProxy Multi-Cluster Load Balancer Management" />
#   <title>HAProxy OpenManager</title>
#
# The landing does not carry the backend release; the backend's /openapi.json
# reports it, but WhatWeb at default aggression does not fetch that path, so
# version extraction is a recorded gap. The companion CVE-2026-92696 rule is
# behavioural and reads the OpenAPI version itself.
#
# Require both the product title and the product description so a page that
# only mentions HAProxy in prose does not match.
##
Plugin.define do
  name "HAProxy OpenManager"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies the HAProxy OpenManager frontend landing from its exact product title and management-description meta tag. The landing carries no release, so version extraction is a gap."
  website "https://github.com/taylanbakircioglu/haproxy-openmanager"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*HAProxy OpenManager\s*<\/title>)(?=.*content="HAProxy Multi-Cluster Load Balancer Management")/mi,
      :name => "HAProxy OpenManager title and description",
    },
  ]
end
